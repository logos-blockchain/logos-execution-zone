//! Rewriter core: lifts linked RV32IM code, lays it out again at a new base and re-encodes every
//! code address in it.
//!
//! Opcodes and instruction formats follow the RISC-V unprivileged ISA manual, chapter "RV32/64G
//! Instruction Set Listings". An opcode constant is the low 7 bits of an instruction; the other
//! bits hold registers (`rd` is written, `rs1` and `rs2` are read), the exact operation and an
//! immediate.

use std::{collections::BTreeMap, ops::RangeInclusive};

use anyhow::{Context as _, Result};

/// "Add upper immediate to pc": `rd = pc + (imm << 12)`. The instruction after it adds the low 12
/// bits, so the pair reaches any address relative to itself.
const AUIPC: u32 = 0x17;
/// Conditional branches: `beq`, `bne`, `blt`, `bge`, `bltu` and `bgeu`. Bits 12 to 14 tell them
/// apart, and flipping bit 12 gives the opposite condition.
const BRANCH: u32 = 0x63;
/// A branch holds a signed 13-bit byte offset: 4 KB backwards, two bytes less forwards.
const BRANCH_REACH: u32 = 0x1000;
/// "Jump and link": jumps to `pc + offset` and puts the return address in `rd`. With `rd = x0` it
/// is a plain jump.
const JAL: u32 = 0x6f;
/// "Jump and link register": like [`JAL`], but jumps to `rs1 + imm`. Used for returns, calls
/// through pointers, and calls through an [`AUIPC`] pair.
const JALR: u32 = 0x67;
/// A `jal` holds a signed 21-bit byte offset: 1 MB backwards, two bytes less forwards.
const JAL_REACH: u32 = 0x0010_0000;
/// Loads from `rs1 + imm`: `lb`, `lh`, `lw`, `lbu` and `lhu`.
const LOAD: u32 = 0x03;
/// "Load upper immediate": `rd = imm << 12`. A later instruction adds the low 12 bits to complete
/// an absolute address.
const LUI: u32 = 0x37;
/// The whole instruction `addi x0, x0, 0`, the standard `nop`. Every field but the opcode is zero,
/// so it equals [`OP_IMM`].
const NOP: u32 = 0x13;
/// The low 7 bits of an instruction are its opcode.
const OPCODE_MASK: u32 = 0x7f;
/// Arithmetic on a register and a 12-bit immediate: `addi`, `andi`, `slli` and so on.
const OP_IMM: u32 = 0x13;
/// Registers the compiler leaves for the guards: `s7`, `s8` and `s10`, which are `x23`, `x24` and
/// `x26`.
const RESERVED: [u32; 3] = [23, 24, 26];
/// Stores to `rs1 + imm`: `sb`, `sh` and `sw`.
const STORE: u32 = 0x23;

/// Code as the linker left it.
pub struct Code {
    /// Address of the first instruction.
    pub base: u32,
    pub words: Vec<u32>,
    /// Values of the absolute relocations (`HI20`, `LO12_I`, `LO12_S`), by instruction address.
    pub absolute: BTreeMap<u32, u32>,
}

/// The address an instruction refers to, before the rewrite.
#[derive(Clone, Copy)]
enum Fixup {
    None,
    Branch(u32),
    Jal(u32),
    /// On an `auipc` and on the instruction after it, which adds the low part.
    Pcrel(u32),
    Absolute(u32),
}

struct Item {
    word: u32,
    fixup: Fixup,
    /// Old address that now leads here.
    label: Option<u32>,
    /// A branch that no longer reaches, emitted as the opposite branch over a `jal`.
    long: bool,
}

/// Where the old code went.
pub struct Labels {
    /// The end is included so that an address one past the code is an error, not data.
    old: RangeInclusive<u32>,
    new: BTreeMap<u32, u32>,
}

impl Labels {
    /// New address of an old instruction.
    pub fn code(&self, addr: u32) -> Result<u32> {
        self.new
            .get(&addr)
            .copied()
            .with_context(|| format!("{addr:#x} is not an instruction"))
    }

    /// New value of an old address: code moves, everything else stays.
    pub fn moved(&self, addr: u32) -> Result<u32> {
        if self.old.contains(&addr) {
            self.code(addr)
        } else {
            Ok(addr)
        }
    }
}

pub struct Rewritten {
    pub words: Vec<u32>,
    pub labels: Labels,
}

const fn fits(offset: u32, reach: u32) -> bool {
    offset.wrapping_add(reach) < reach.wrapping_mul(2)
}

const fn imm_b(word: u32) -> u32 {
    ((word.cast_signed() >> 31_u32) << 12_u32).cast_unsigned()
        | (((word >> 7_u32) & 1) << 11_u32)
        | (((word >> 25_u32) & 0x3f) << 5_u32)
        | (((word >> 8_u32) & 0xf) << 1_u32)
}

const fn imm_i(word: u32) -> u32 {
    (word.cast_signed() >> 20_u32).cast_unsigned()
}

const fn imm_j(word: u32) -> u32 {
    ((word.cast_signed() >> 31_u32) << 20_u32).cast_unsigned()
        | (word & 0x000f_f000)
        | (((word >> 20_u32) & 1) << 11_u32)
        | (((word >> 21_u32) & 0x3ff) << 1_u32)
}

const fn imm_s(word: u32) -> u32 {
    ((word.cast_signed() >> 25_u32) << 5_u32).cast_unsigned() | ((word >> 7_u32) & 0x1f)
}

const fn imm_u(word: u32) -> u32 {
    word & 0xffff_f000
}

const fn set_b(word: u32, offset: u32) -> u32 {
    (word & 0x01ff_f07f)
        | (((offset >> 12_u32) & 1) << 31_u32)
        | (((offset >> 5_u32) & 0x3f) << 25_u32)
        | (((offset >> 1_u32) & 0xf) << 8_u32)
        | (((offset >> 11_u32) & 1) << 7_u32)
}

/// Sets the low 12 bits of `value`.
const fn set_i(word: u32, value: u32) -> u32 {
    (word & 0x000f_ffff) | ((value & 0xfff) << 20_u32)
}

const fn set_j(word: u32, offset: u32) -> u32 {
    (word & 0xfff)
        | (((offset >> 20_u32) & 1) << 31_u32)
        | (((offset >> 1_u32) & 0x3ff) << 21_u32)
        | (((offset >> 11_u32) & 1) << 20_u32)
        | (offset & 0x000f_f000)
}

/// Sets the low 12 bits of `value`.
const fn set_s(word: u32, value: u32) -> u32 {
    (word & 0x01ff_f07f) | (((value >> 5_u32) & 0x7f) << 25_u32) | ((value & 0x1f) << 7_u32)
}

/// Sets the high 20 bits of `value`, rounded so that a sign-extended low part completes it.
const fn set_u(word: u32, value: u32) -> u32 {
    (word & 0xfff) | (value.wrapping_add(0x800) & 0xffff_f000)
}

/// Registers an RV32IM instruction names, as `[rd, rs1, rs2]`. `None` for an unknown instruction.
const fn registers(word: u32) -> Option<[Option<u32>; 3]> {
    let rd = Some((word >> 7_u32) & 0x1f);
    let rs1 = Some((word >> 15_u32) & 0x1f);
    let rs2 = Some((word >> 20_u32) & 0x1f);
    Some(match word & OPCODE_MASK {
        LUI | AUIPC | JAL => [rd, None, None],
        JALR | LOAD | OP_IMM => [rd, rs1, None],
        BRANCH | STORE => [None, rs1, rs2],
        // register-register, with M
        0x33 => [rd, rs1, rs2],
        // ecall, ebreak, unimp
        0x73 if matches!(word, 0x0000_0073 | 0x0010_0073 | 0xc000_1073) => [None; 3],
        _ => return None,
    })
}

/// The address an `auipc` and the instruction after it compute together.
fn pcrel_target(addr: u32, auipc: u32, next: u32) -> Result<u32> {
    let low = match next & OPCODE_MASK {
        JALR | LOAD | OP_IMM => imm_i(next),
        STORE => imm_s(next),
        _ => anyhow::bail!("auipc at {addr:#x} is not followed by its use"),
    };
    anyhow::ensure!(
        (next >> 15_u32) & 0x1f == (auipc >> 7_u32) & 0x1f,
        "auipc at {addr:#x} is not followed by its use"
    );
    Ok(addr.wrapping_add(imm_u(auipc)).wrapping_add(low))
}

/// Turns the code into items. With `pad`, a `nop` goes before every instruction and takes its
/// label, except inside an `auipc` pair.
fn lift(code: &Code, pad: bool) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut previous = None::<(u32, u32)>;
    let following = code.words.iter().skip(1).copied().map(Some).chain([None]);
    for ((addr, &word), next) in (code.base..).step_by(4).zip(&code.words).zip(following) {
        let regs = registers(word)
            .with_context(|| format!("unknown instruction {word:#010x} at {addr:#x}"))?;
        if let Some(reg) = regs.into_iter().flatten().find(|reg| RESERVED.contains(reg)) {
            anyhow::bail!("reserved register x{reg} is used at {addr:#x}");
        }

        let opcode = word & OPCODE_MASK;
        let auipc_before = previous.filter(|&(_, before)| before & OPCODE_MASK == AUIPC);
        let fixup = if let Some((auipc_addr, auipc)) = auipc_before {
            Fixup::Pcrel(pcrel_target(auipc_addr, auipc, word)?)
        } else if opcode == AUIPC {
            let next = next.with_context(|| format!("auipc at {addr:#x} ends the code"))?;
            Fixup::Pcrel(pcrel_target(addr, word, next)?)
        } else if let Some(&value) = code.absolute.get(&addr) {
            Fixup::Absolute(value)
        } else {
            match opcode {
                BRANCH => Fixup::Branch(addr.wrapping_add(imm_b(word))),
                JAL => Fixup::Jal(addr.wrapping_add(imm_j(word))),
                _ => Fixup::None,
            }
        };

        let mut label = Some(addr);
        if pad && auipc_before.is_none() {
            items.push(Item { word: NOP, fixup: Fixup::None, label: label.take(), long: false });
        }
        items.push(Item { word, fixup, label, long: false });
        previous = Some((addr, word));
    }
    Ok(items)
}

fn addresses(items: &[Item], base: u32) -> Vec<u32> {
    items
        .iter()
        .scan(base, |next, item| {
            let addr = *next;
            *next = addr.wrapping_add(if item.long { 8 } else { 4 });
            Some(addr)
        })
        .collect()
}

/// Lays the code out at `base` and re-encodes every address in it.
pub fn rewrite(code: &Code, base: u32, pad: bool) -> Result<Rewritten> {
    let mut items = lift(code, pad)?;
    let old_end = code
        .base
        .wrapping_add(u32::try_from(code.words.len())?.wrapping_mul(4));

    // Widening a branch moves everything after it, which can put other branches out of reach.
    let (addrs, labels) = loop {
        let addrs = addresses(&items, base);
        let labels = Labels {
            old: code.base..=old_end,
            new: items
                .iter()
                .zip(&addrs)
                .filter_map(|(item, &addr)| Some((item.label?, addr)))
                .collect(),
        };
        let mut widened = false;
        for (item, &addr) in items.iter_mut().zip(&addrs) {
            if let Fixup::Branch(target) = item.fixup
                && !item.long
                && !fits(labels.code(target)?.wrapping_sub(addr), BRANCH_REACH)
            {
                item.long = true;
                widened = true;
            }
        }
        if !widened {
            break (addrs, labels);
        }
    };

    let mut words = Vec::new();
    for (item, &addr) in items.iter().zip(&addrs) {
        let opcode = item.word & OPCODE_MASK;
        match item.fixup {
            Fixup::None => words.push(item.word),
            Fixup::Branch(target) => {
                let target = labels.code(target)?;
                if item.long {
                    let jal_addr = addr.wrapping_add(4);
                    let offset = target.wrapping_sub(jal_addr);
                    // Farther jumps wait for the jump guard.
                    anyhow::ensure!(fits(offset, JAL_REACH), "branch at {addr:#x} is too far");
                    words.push(set_b(item.word ^ 0x1000, 8));
                    words.push(set_j(JAL, offset));
                } else {
                    words.push(set_b(item.word, target.wrapping_sub(addr)));
                }
            }
            Fixup::Jal(target) => {
                let offset = labels.code(target)?.wrapping_sub(addr);
                anyhow::ensure!(fits(offset, JAL_REACH), "jal at {addr:#x} is too far");
                words.push(set_j(item.word, offset));
            }
            Fixup::Pcrel(target) => {
                let target = labels.moved(target)?;
                words.push(match opcode {
                    AUIPC => set_u(item.word, target.wrapping_sub(addr)),
                    STORE => set_s(item.word, target.wrapping_sub(addr.wrapping_sub(4))),
                    _ => set_i(item.word, target.wrapping_sub(addr.wrapping_sub(4))),
                });
            }
            Fixup::Absolute(value) => {
                let value = labels.moved(value)?;
                words.push(match opcode {
                    LUI => set_u(item.word, value),
                    JALR | LOAD | OP_IMM => set_i(item.word, value),
                    STORE => set_s(item.word, value),
                    _ => anyhow::bail!("relocation on an unexpected instruction at {addr:#x}"),
                });
            }
        }
    }
    Ok(Rewritten { words, labels })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: u32 = 0x0020_0800;
    const NEW: u32 = 0x2000_0000;

    /// A branch, a `jal`, a call through an `auipc` pair and a `lui` pair holding a code address.
    fn sample() -> Code {
        let words = vec![
            // beq x0, x0, +8
            set_b(BRANCH, 8),
            // jal x0, -4
            set_j(JAL, 0_u32.wrapping_sub(4)),
            // auipc ra, 0; jalr ra, -8(ra)
            0x97,
            set_i(0x0000_80e7, 0_u32.wrapping_sub(8)),
            // lui a0, hi; addi a0, a0, lo
            set_u(0x537, OLD.wrapping_add(4)),
            set_i(0x0005_0513, OLD.wrapping_add(4)),
        ];
        let absolute = [16, 20]
            .into_iter()
            .map(|offset| (OLD.wrapping_add(offset), OLD.wrapping_add(4)))
            .collect();
        Code { base: OLD, words, absolute }
    }

    #[test]
    fn same_base_without_padding_changes_nothing() {
        let code = sample();
        assert_eq!(rewrite(&code, OLD, false).unwrap().words, code.words);
    }

    #[test]
    fn padded_code_at_a_new_base_keeps_its_targets() {
        let words = rewrite(&sample(), NEW, true).unwrap().words;
        // A nop before each instruction, none inside the auipc pair.
        assert_eq!(words.len(), 11);
        // beq at +4 to the nop of old +8, now at +16.
        assert_eq!(imm_b(words[1]), 12);
        // jal at +12 to the nop of old +0.
        assert_eq!(imm_j(words[3]), 0_u32.wrapping_sub(12));
        // auipc at +20 calls the nop of old +0.
        assert_eq!(
            imm_u(words[5]).wrapping_add(imm_i(words[6])),
            0_u32.wrapping_sub(20)
        );
        // lui pair holds the nop of old +4, now at +8.
        assert_eq!(
            imm_u(words[8]).wrapping_add(imm_i(words[10])),
            NEW.wrapping_add(8)
        );
    }

    #[test]
    fn branch_out_of_reach_becomes_opposite_branch_over_jal() {
        let mut words = vec![NOP; 514];
        // beq x0, x0 to the last instruction
        words[0] = set_b(BRANCH, 0x804);
        let code = Code { base: OLD, words, absolute: BTreeMap::new() };
        let words = rewrite(&code, NEW, true).unwrap().words;
        // bne x0, x0, +8
        assert_eq!(words[1], set_b(BRANCH ^ 0x1000, 8));
        // jal at +8 to the nop of the last instruction, at +4108.
        assert_eq!(words[2] & OPCODE_MASK, JAL);
        assert_eq!(imm_j(words[2]), 0x1004);
    }

    #[test]
    fn registers_of_known_instructions() {
        // and s7, s0, s10
        assert_eq!(registers(0x01a4_7bb3), Some([Some(23), Some(8), Some(26)]));
        // unimp
        assert_eq!(registers(0xc000_1073), Some([None; 3]));
        // csrrw s7, cycle, s8
        assert_eq!(registers(0xc00c_1bf3), None);
    }
}
