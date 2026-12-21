//! Build tool for checked programs.
//!
//! Takes a guest linked by `just build-checked-guest`, moves its code to [`CODE_BASE`] and writes
//! a risc0 program binary. For now the rewrite adds nothing, or with `--pad` a `nop` before every
//! instruction.

#![expect(clippy::print_stdout, reason = "It's normal in this small cli")]

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use elf::{ElfBytes, abi, endian::LittleEndian};
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;

mod rewrite;

const CODE_BASE: u32 = 0x2000_0000;
const EHDR_SIZE: u32 = 52;
const PHDR_SIZE: u32 = 32;
const USAGE: &str = "usage: checked_build <elf> <out.bin> [--pad]";

struct Segment {
    vaddr: u32,
    flags: u32,
    bytes: Vec<u8>,
    mem_size: u32,
}

/// Writes an executable with one loadable segment each and no sections.
fn write_elf(entry: u32, flags: u32, segments: &[Segment]) -> Result<Vec<u8>> {
    let count = u16::try_from(segments.len())?;
    let mut out = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend(abi::ET_EXEC.to_le_bytes());
    out.extend(abi::EM_RISCV.to_le_bytes());
    // version, entry, program headers, section headers, flags
    for field in [1, entry, EHDR_SIZE, 0, flags] {
        out.extend(field.to_le_bytes());
    }
    // header size, program header size and count, section header size, count and names
    for field in [u16::try_from(EHDR_SIZE)?, u16::try_from(PHDR_SIZE)?, count, 0, 0, 0] {
        out.extend(field.to_le_bytes());
    }

    let mut offset = PHDR_SIZE
        .checked_mul(count.into())
        .and_then(|headers| headers.checked_add(EHDR_SIZE))
        .context("too many segments")?;
    for segment in segments {
        let file_size = u32::try_from(segment.bytes.len())?;
        // type, offset, address, physical address, file size, memory size, flags, alignment
        for field in [
            abi::PT_LOAD,
            offset,
            segment.vaddr,
            segment.vaddr,
            file_size,
            segment.mem_size,
            segment.flags,
            1,
        ] {
            out.extend(field.to_le_bytes());
        }
        offset = offset.checked_add(file_size).context("image too large")?;
    }
    for segment in segments {
        out.extend(&segment.bytes);
    }
    Ok(out)
}

fn rewrite_elf(data: &[u8], pad: bool) -> Result<Vec<u8>> {
    let file = ElfBytes::<LittleEndian>::minimal_parse(data)?;
    let (text, others): (Vec<_>, Vec<_>) = file
        .segments()
        .context("no program headers")?
        .iter()
        .filter(|segment| segment.p_type == abi::PT_LOAD)
        .partition(|segment| segment.p_flags & abi::PF_X != 0);
    let [text] = text.as_slice() else {
        anyhow::bail!("expected one executable segment, found {}", text.len());
    };
    let text_bytes = file.segment_data(text)?;
    anyhow::ensure!(
        text.p_filesz == text.p_memsz && text_bytes.len().is_multiple_of(4),
        "executable segment is not whole instructions"
    );

    // Addresses the linker wrote: in instructions, by address, and as whole words in data.
    let mut absolute = BTreeMap::new();
    let mut pointers = Vec::new();
    let sections = file.section_headers().context("no section headers")?;
    let (symbols, _) = file.symbol_table()?.context("no symbol table")?;
    for section in sections
        .iter()
        .filter(|section| section.sh_type == abi::SHT_RELA)
    {
        let target = sections.get(usize::try_from(section.sh_info)?)?;
        if target.sh_flags & u64::from(abi::SHF_ALLOC) == 0 {
            continue;
        }
        let in_code = target.sh_flags & u64::from(abi::SHF_EXECINSTR) != 0;
        for rela in file.section_data_as_relas(&section)? {
            let site = u32::try_from(rela.r_offset)?;
            let symbol = symbols.get(usize::try_from(rela.r_sym)?)?;
            let value = u32::try_from(symbol.st_value)?
                .wrapping_add_signed(i32::try_from(rela.r_addend)?);
            match (in_code, rela.r_type) {
                (true, abi::R_RISCV_HI20 | abi::R_RISCV_LO12_I | abi::R_RISCV_LO12_S) => {
                    absolute.insert(site, value);
                }
                // Relative to the instruction, which already holds the distance.
                (
                    true,
                    abi::R_RISCV_CALL
                    | abi::R_RISCV_CALL_PLT
                    | abi::R_RISCV_PCREL_HI20
                    | abi::R_RISCV_PCREL_LO12_I
                    | abi::R_RISCV_PCREL_LO12_S,
                ) => {}
                (false, abi::R_RISCV_32) => pointers.push((site, value)),
                (_, other) => anyhow::bail!("unsupported relocation type {other} at {site:#x}"),
            }
        }
    }
    anyhow::ensure!(
        !absolute.is_empty() || !pointers.is_empty(),
        "no relocations, the guest must be linked with --emit-relocs"
    );

    let code = rewrite::Code {
        base: u32::try_from(text.p_vaddr)?,
        words: text_bytes
            .chunks_exact(4)
            .map(|word| Ok(u32::from_le_bytes(word.try_into()?)))
            .collect::<Result<_>>()?,
        absolute,
    };
    let rewritten = rewrite::rewrite(&code, CODE_BASE, pad)?;

    let code_bytes: Vec<u8> = rewritten
        .words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let mut segments = vec![Segment {
        vaddr: CODE_BASE,
        flags: abi::PF_R | abi::PF_X,
        mem_size: u32::try_from(code_bytes.len())?,
        bytes: code_bytes,
    }];
    let mut patched = 0_usize;
    for segment in &others {
        let vaddr = u32::try_from(segment.p_vaddr)?;
        let mut bytes = file.segment_data(segment)?.to_vec();
        for &(site, value) in &pointers {
            let Some(slot) = site
                .checked_sub(vaddr)
                .and_then(|offset| usize::try_from(offset).ok())
                .and_then(|offset| bytes.get_mut(offset..offset.checked_add(4)?))
            else {
                continue;
            };
            anyhow::ensure!(
                *slot == value.to_le_bytes(),
                "relocation at {site:#x} does not match its data"
            );
            slot.copy_from_slice(&rewritten.labels.moved(value)?.to_le_bytes());
            patched = patched.saturating_add(1);
        }
        segments.push(Segment {
            vaddr,
            flags: segment.p_flags,
            bytes,
            mem_size: u32::try_from(segment.p_memsz)?,
        });
    }
    anyhow::ensure!(
        patched == pointers.len(),
        "a data relocation is outside every segment"
    );

    let entry = rewritten.labels.code(u32::try_from(file.ehdr.e_entry)?)?;
    write_elf(entry, file.ehdr.e_flags, &segments)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let input = args.next().context(USAGE)?;
    let output = args.next().context(USAGE)?;
    let pad = match args.next().as_deref() {
        None => false,
        Some("--pad") => true,
        Some(other) => anyhow::bail!("unknown argument {other}\n{USAGE}"),
    };

    let data = std::fs::read(&input).with_context(|| format!("reading {input}"))?;
    let elf = rewrite_elf(&data, pad)?;
    let binary = ProgramBinary::new(&elf, V1COMPAT_ELF);
    let image_id = binary.compute_image_id()?;
    std::fs::write(&output, binary.encode()).with_context(|| format!("writing {output}"))?;

    println!("{output}: {} bytes of ELF, image id {image_id}", elf.len());
    Ok(())
}
