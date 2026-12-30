//! Build tool for checked programs.
//!
//! Takes a guest linked by `just build-checked-guest`, moves its code and data to where checked
//! programs keep them, adds the guards, gas counters, exits and the run-start table, runs the
//! checker and writes a risc0 program binary with our kernel, the only one that starts a checked
//! program. With `--pad`, a `nop` goes before every instruction.

#![expect(clippy::print_stdout, reason = "It's normal in this small cli")]

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use elf::{ElfBytes, abi, endian::LittleEndian};
use risc0_binfmt::ProgramBinary;

use crate::layout::{CODE, GLOBALS, RUN_STARTS};

mod check;
mod guards;
#[cfg(test)]
mod interpreter;
mod layout;
mod rewrite;
mod riscv;

const EHDR_SIZE: u32 = 52;
const PHDR_SIZE: u32 = 32;
const USAGE: &str = "usage: checked_build <elf> <kernel elf> <out.bin> [--pad]";

struct Segment {
    vaddr: u32,
    flags: u32,
    bytes: Vec<u8>,
    mem_size: u32,
}

/// Writes an executable with the given loadable segments and no sections.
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
    for field in [
        u16::try_from(EHDR_SIZE)?,
        u16::try_from(PHDR_SIZE)?,
        count,
        0,
        0,
        0,
    ] {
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
        // The segment at offset 0 holds only the file's own headers.
        .filter(|segment| segment.p_type == abi::PT_LOAD && segment.p_offset != 0)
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
            let value =
                u32::try_from(symbol.st_value)?.wrapping_add_signed(i32::try_from(rela.r_addend)?);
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

    // All data becomes one segment that starts on a 4 KB boundary, as the linked data's page does.
    let data_base = others
        .iter()
        .map(|segment| segment.p_vaddr)
        .min()
        .context("no data segment")?
        & !0xfff;
    let data_end = others
        .iter()
        .map(|segment| segment.p_vaddr.saturating_add(segment.p_memsz))
        .max()
        .context("no data segment")?;
    let mut data_bytes = Vec::new();
    for segment in &others {
        let bytes = file.segment_data(segment)?;
        let start = usize::try_from(segment.p_vaddr.saturating_sub(data_base))?;
        let end = start.saturating_add(bytes.len());
        if data_bytes.len() < end {
            data_bytes.resize(end, 0);
        }
        data_bytes[start..end].copy_from_slice(bytes);
    }

    let data_size = u32::try_from(data_end.saturating_sub(data_base))?;
    let data_base = u32::try_from(data_base)?;
    let code = rewrite::Code {
        base: u32::try_from(text.p_vaddr)?,
        words: text_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect(),
        entry: u32::try_from(file.ehdr.e_entry)?,
        absolute,
        pointers: pointers.iter().map(|&(_, value)| value).collect(),
        data: data_base..=u32::try_from(data_end)?,
        data_shift: GLOBALS.wrapping_sub(data_base),
    };
    let rewrite::Rewritten {
        words,
        entry,
        labels,
        run_starts,
    } = rewrite::rewrite(&code, CODE.start, pad)?;

    for (site, value) in pointers {
        let slot = site
            .checked_sub(data_base)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| data_bytes.get_mut(offset..offset.checked_add(4)?))
            .with_context(|| format!("relocation at {site:#x} is outside the data"))?;
        anyhow::ensure!(
            *slot == value.to_le_bytes(),
            "relocation at {site:#x} does not match its data"
        );
        slot.copy_from_slice(&labels.moved(value)?.to_le_bytes());
    }

    let table: Vec<_> = (CODE.start..)
        .step_by(4)
        .zip(&words)
        .map(|(addr, _)| u8::from(run_starts.contains(&addr)))
        .collect();
    let code_bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let elf = write_elf(
        entry,
        file.ehdr.e_flags,
        &[
            Segment {
                vaddr: CODE.start,
                flags: abi::PF_R | abi::PF_X,
                mem_size: u32::try_from(code_bytes.len())?,
                bytes: code_bytes,
            },
            Segment {
                vaddr: RUN_STARTS.start,
                flags: abi::PF_R,
                mem_size: u32::try_from(table.len())?,
                bytes: table,
            },
            Segment {
                vaddr: GLOBALS,
                flags: abi::PF_R | abi::PF_W,
                mem_size: data_size,
                bytes: data_bytes,
            },
        ],
    )?;
    check::check(&elf).context("the checker rejects the rewritten program")?;
    Ok(elf)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let input = args.next().context(USAGE)?;
    let kernel_path = args.next().context(USAGE)?;
    let output = args.next().context(USAGE)?;
    let pad = match args.next().as_deref() {
        None => false,
        Some("--pad") => true,
        Some(other) => anyhow::bail!("unknown argument {other}\n{USAGE}"),
    };

    let kernel = std::fs::read(&kernel_path).with_context(|| format!("reading {kernel_path}"))?;
    let data = std::fs::read(&input).with_context(|| format!("reading {input}"))?;
    let elf = rewrite_elf(&data, pad)?;
    let binary = ProgramBinary::new(&elf, &kernel);
    let image_id = binary.compute_image_id()?;
    std::fs::write(&output, binary.encode()).with_context(|| format!("writing {output}"))?;

    println!("{output}: {} bytes of ELF, image id {image_id}", elf.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        guards::{OUT_OF_GAS, counter, exit_code},
        riscv::{JAL, set_b, set_j},
    };

    /// A program that jumps to itself, with its segments at the given addresses.
    fn program(addrs: [u32; 3], data_size: u32) -> Vec<u8> {
        let [code, run_starts, data] = addrs;
        let segment = |vaddr, bytes: Vec<u8>, mem_size| Segment {
            vaddr,
            flags: abi::PF_R,
            bytes,
            mem_size,
        };
        // A counter whose branch goes to the exit after the jump, and the jump back to it.
        let [charge, branch] = counter(1).map(|step| step.word);
        let mut words = vec![charge, set_b(branch, 8), set_j(JAL, 0_u32.wrapping_sub(8))];
        words.extend(exit_code(OUT_OF_GAS));
        let code_bytes = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let segments = [
            segment(code, code_bytes, 24),
            segment(run_starts, vec![1, 0, 0, 0, 0, 0], 6),
            segment(data, vec![0; 4], data_size),
        ];
        write_elf(CODE.start, 0, &segments).unwrap()
    }

    #[test]
    fn kernel_and_build_tool_agree() {
        assert_eq!(layout::DATA, lez_kernel::DATA);
        assert_eq!(layout::STACK_TOP, lez_kernel::STACK_TOP);
        let exits = [
            (guards::OUT_OF_GAS, lez_kernel::OUT_OF_GAS),
            (guards::STACK_OVERFLOW, lez_kernel::STACK_OVERFLOW),
            (guards::BAD_STACK, lez_kernel::BAD_STACK),
            (guards::BAD_JUMP, lez_kernel::BAD_JUMP),
            (guards::TRAP, lez_kernel::TRAP),
        ];
        for (ours, kernel) in exits {
            assert_eq!(ours, u32::from(kernel));
        }
    }

    #[test]
    fn checker_enforces_the_layout() {
        let good = [CODE.start, RUN_STARTS.start, GLOBALS];
        assert!(check::check(&program(good, 8)).is_ok());
        for (addrs, data_size) in [
            // Code, table or data in the wrong place, and unaligned data.
            ([0x2000_0400, RUN_STARTS.start, GLOBALS], 8),
            ([CODE.start, 0x3000_0400, GLOBALS], 8),
            ([CODE.start, RUN_STARTS.start, 0x8000_0000], 8),
            ([CODE.start, RUN_STARTS.start, 0x4010_1004], 8),
            // Data past the window, a file larger than its memory, and too much memory.
            ([CODE.start, RUN_STARTS.start, 0x7fff_fc00], 0x800),
            (good, 2),
            (good, layout::MAX_LOADED),
        ] {
            assert!(check::check(&program(addrs, data_size)).is_err());
        }
        // A shared object, which risc0 does not load: `e_type` is at byte 16.
        let mut shared = program(good, 8);
        shared[16] = 3;
        assert!(check::check(&shared).is_err());
    }
}
