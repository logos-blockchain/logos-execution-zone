//! Build tool for checked programs.
//!
//! For now it only inspects a guest linked by `just build-checked-guest`: the reserved registers
//! are unused, relocations are kept and calls are not relaxed.

#![expect(clippy::print_stdout, reason = "It's normal in this small cli")]

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail, ensure};
use elf::{ElfBytes, abi, endian::LittleEndian};

/// `s7`, `s8` and `s10`.
const RESERVED: [u32; 3] = [23, 24, 26];
const GP: u32 = 3;
const TP: u32 = 4;

const OPCODE_MASK: u32 = 0x7f;
const AUIPC: u32 = 0x17;
const JALR: u32 = 0x67;

/// Registers an RV32IM instruction names, as `[rd, rs1, rs2]`. `None` for an unknown instruction.
fn registers(insn: u32) -> Option<[Option<u32>; 3]> {
    let rd = Some((insn >> 7_u32) & 0x1f);
    let rs1 = Some((insn >> 15_u32) & 0x1f);
    let rs2 = Some((insn >> 20_u32) & 0x1f);
    Some(match insn & OPCODE_MASK {
        // lui, auipc, jal
        0x37 | AUIPC | 0x6f => [rd, None, None],
        // jalr, loads, register-immediate
        JALR | 0x03 | 0x13 => [rd, rs1, None],
        // branches, stores
        0x63 | 0x23 => [None, rs1, rs2],
        // register-register, with M
        0x33 => [rd, rs1, rs2],
        // ecall, ebreak, unimp
        0x73 if matches!(insn, 0x0000_0073 | 0x0010_0073 | 0xc000_1073) => [None; 3],
        _ => return None,
    })
}

fn main() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("usage: checked_build <elf>")?;
    let data = std::fs::read(&path).with_context(|| format!("reading {path}"))?;
    let file = ElfBytes::<LittleEndian>::minimal_parse(&data)?;
    let sections = file.section_headers().context("no section headers")?;

    let mut code = BTreeMap::new();
    for section in sections
        .iter()
        .filter(|section| section.sh_flags & u64::from(abi::SHF_EXECINSTR) != 0)
    {
        let (bytes, _) = file.section_data(&section)?;
        for (addr, word) in (section.sh_addr..).step_by(4).zip(bytes.chunks_exact(4)) {
            code.insert(addr, u32::from_le_bytes(word.try_into()?));
        }
    }

    let mut named = Vec::new();
    for (&addr, &insn) in &code {
        let regs = registers(insn)
            .with_context(|| format!("unknown instruction {insn:#010x} at {addr:#x}"))?;
        named.extend(regs.into_iter().flatten().map(|reg| (addr, reg)));
    }
    if let Some((addr, reg)) = named.iter().find(|(_, reg)| RESERVED.contains(reg)) {
        bail!("reserved register x{reg} is used at {addr:#x}");
    }
    let uses = |reg| named.iter().filter(|&&(_, other)| other == reg).count();

    let opcode = |addr| code.get(&addr).map(|insn| insn & OPCODE_MASK);
    let mut calls = Vec::new();
    for section in sections
        .iter()
        .filter(|section| section.sh_type == abi::SHT_RELA)
    {
        for rela in file.section_data_as_relas(&section)? {
            if matches!(rela.r_type, abi::R_RISCV_CALL | abi::R_RISCV_CALL_PLT) {
                calls.push(rela.r_offset);
            }
        }
    }
    ensure!(
        !calls.is_empty(),
        "no call relocations, the guest must be linked with --emit-relocs"
    );
    for call in &calls {
        ensure!(
            opcode(*call) == Some(AUIPC) && opcode(call.wrapping_add(4)) == Some(JALR),
            "call at {call:#x} is relaxed, the guest must be linked with --no-relax"
        );
    }

    println!(
        "{path}: {} instructions, {} calls, gp named {} times, tp {} times",
        code.len(),
        calls.len(),
        uses(GP),
        uses(TP),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_of_known_instructions() {
        // and s7, s0, s10
        assert_eq!(
            registers(0x01a4_7bb3),
            Some([Some(23), Some(8), Some(26)])
        );
        // unimp
        assert_eq!(registers(0xc000_1073), Some([None; 3]));
        // csrrw s7, cycle, s8
        assert_eq!(registers(0xc00c_1bf3), None);
    }
}
