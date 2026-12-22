//! Rewriter core: lifts linked RV32IM code, lays it out again at a new base, re-encodes every
//! address in it and finds the run starts.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
};

use anyhow::{Context as _, Result};

use crate::{
    check::{TRAP, exit_code},
    layout::STACK_TOP,
    riscv::{
        AUIPC, BRANCH, BRANCH_REACH, JAL, JAL_REACH, JALR, LOAD, LUI, NOP, OP, OP_IMM, OPCODE_MASK,
        STORE, UNIMP, fits, imm_b, imm_i, imm_j, imm_u, is_allowed, rd, rs1, rs2, set_b, set_i,
        set_j, set_s, set_u,
    },
};

/// `lui sp, STACK_TOP`. Stands in for our kernel, which will set `sp` before the program starts.
const LOAD_STACK_TOP: u32 = set_u(LUI | (2 << 7_u32), STACK_TOP);
/// Registers the compiler leaves for the guards: `s7`, `s8` and `s10`, which are `x23`, `x24` and
/// `x26`.
const RESERVED: [u32; 3] = [23, 24, 26];

/// Code as the linker left it.
pub struct Code {
    /// Address of the first instruction.
    pub base: u32,
    pub words: Vec<u32>,
    pub entry: u32,
    /// Values of the absolute relocations (`HI20`, `LO12_I`, `LO12_S`), by instruction address.
    pub absolute: BTreeMap<u32, u32>,
    /// Old addresses of the data. The end is included, because the heap starts there.
    pub data: RangeInclusive<u32>,
    /// How far the data moves. A multiple of 4 KB keeps the halves of an address consistent.
    pub data_shift: u32,
}

/// The address an instruction refers to, before the rewrite.
#[derive(Clone, Copy)]
enum Fixup {
    None,
    Branch(u32),
    Jal(u32),
    /// A `jal` to the trap exit.
    Trap,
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

/// Where the old code and data went.
pub struct Labels {
    /// The end is included so that an address one past the code is an error, not data.
    code: RangeInclusive<u32>,
    new: BTreeMap<u32, u32>,
    data: RangeInclusive<u32>,
    data_shift: u32,
    run_starts: BTreeSet<u32>,
}

impl Labels {
    /// New address of an old instruction something jumps to, which makes it a run start.
    pub fn target(&mut self, addr: u32) -> Result<u32> {
        let new = lookup(&self.new, addr)?;
        self.run_starts.insert(new);
        Ok(new)
    }

    /// New value of an address the program stores. Code it points to can be jumped to.
    pub fn moved(&mut self, addr: u32) -> Result<u32> {
        if self.code.contains(&addr) {
            return self.target(addr);
        }
        anyhow::ensure!(
            self.data.contains(&addr),
            "{addr:#x} is neither code nor data"
        );
        Ok(addr.wrapping_add(self.data_shift))
    }

    /// New addresses of the run starts found so far.
    pub const fn run_starts(&self) -> &BTreeSet<u32> {
        &self.run_starts
    }
}

pub struct Rewritten {
    pub words: Vec<u32>,
    pub entry: u32,
    pub labels: Labels,
}

fn lookup(new: &BTreeMap<u32, u32>, addr: u32) -> Result<u32> {
    new.get(&addr)
        .copied()
        .with_context(|| format!("{addr:#x} is not an instruction"))
}

/// Registers an instruction names, as `[rd, rs1, rs2]`.
const fn registers(word: u32) -> [Option<u32>; 3] {
    match word & OPCODE_MASK {
        LUI | AUIPC | JAL => [Some(rd(word)), None, None],
        JALR | LOAD | OP_IMM => [Some(rd(word)), Some(rs1(word)), None],
        BRANCH | STORE => [None, Some(rs1(word)), Some(rs2(word))],
        OP => [Some(rd(word)), Some(rs1(word)), Some(rs2(word))],
        _ => [None; 3],
    }
}

/// risc0's `_start` up to its call: `la gp, __global_pointer$`, `la sp, STACK_TOP` and
/// `lw sp, 0(sp)`.
fn is_start_up(words: &[u32]) -> bool {
    matches!(words, [la_gp, add_gp, la_sp, add_sp, 0x0001_2103, ..]
        if la_gp & 0xfff == 0x197
            && add_gp & 0x000f_ffff == 0x0001_8193
            && la_sp & 0xfff == 0x117
            && add_sp & 0x000f_ffff == 0x0001_0113)
}

/// Turns the code into items: replaces the start-up code, makes every `auipc` and `jalr` call a
/// `jal`, and every `unimp` a jump to the trap exit. With `pad`, a `nop` goes before every item
/// and takes its label.
fn lift(code: &Code, pad: bool) -> Result<Vec<Item>> {
    for (addr, &word) in (code.base..).step_by(4).zip(&code.words) {
        anyhow::ensure!(
            is_allowed(word) || word == UNIMP,
            "unsupported instruction {word:#010x} at {addr:#x}"
        );
        if let Some(reg) = registers(word)
            .into_iter()
            .flatten()
            .find(|reg| RESERVED.contains(reg))
        {
            anyhow::bail!("reserved register x{reg} is used at {addr:#x}");
        }
    }

    let mut items = Vec::new();
    let mut addr = code.base;
    let mut rest = code.words.as_slice();
    while let Some((&word, after)) = rest.split_first() {
        let opcode = word & OPCODE_MASK;
        let mut taken = 1_u32;
        let (new_word, fixup) = if addr == code.entry {
            anyhow::ensure!(
                is_start_up(rest),
                "the entry point {addr:#x} is not risc0's start-up code"
            );
            taken = 5;
            (LOAD_STACK_TOP, Fixup::None)
        } else if opcode == AUIPC {
            let jalr = after
                .first()
                .copied()
                .filter(|&next| next & OPCODE_MASK == JALR && rs1(next) == rd(word))
                .with_context(|| format!("auipc at {addr:#x} is not part of a call"))?;
            taken = 2;
            let target = addr.wrapping_add(imm_u(word)).wrapping_add(imm_i(jalr));
            (JAL | (rd(jalr) << 7_u32), Fixup::Jal(target))
        } else if word == UNIMP {
            (JAL, Fixup::Trap)
        } else if let Some(&value) = code.absolute.get(&addr) {
            (word, Fixup::Absolute(value))
        } else {
            let fixup = match opcode {
                BRANCH => Fixup::Branch(addr.wrapping_add(imm_b(word))),
                JAL => Fixup::Jal(addr.wrapping_add(imm_j(word))),
                _ => Fixup::None,
            };
            (word, fixup)
        };

        let mut label = Some(addr);
        if pad {
            items.push(Item {
                word: NOP,
                fixup: Fixup::None,
                label: label.take(),
                long: false,
            });
        }
        items.push(Item {
            word: new_word,
            fixup,
            label,
            long: false,
        });
        addr = addr.wrapping_add(taken.wrapping_mul(4));
        rest = rest
            .get(usize::try_from(taken)?..)
            .context("the code ends inside a replaced sequence")?;
    }
    Ok(items)
}

/// Address of every item, then the end of the code.
fn addresses(items: &[Item], base: u32) -> Vec<u32> {
    let mut next = base;
    let mut addrs = vec![base];
    for item in items {
        next = next.wrapping_add(if item.long { 8 } else { 4 });
        addrs.push(next);
    }
    addrs
}

/// Lays the code out at `base`, followed by the trap exit, and re-encodes every address in it.
pub fn rewrite(code: &Code, base: u32, pad: bool) -> Result<Rewritten> {
    let mut items = lift(code, pad)?;

    // Widening a branch moves everything after it, which can put other branches out of reach.
    let (addrs, new) = loop {
        let addrs = addresses(&items, base);
        let new: BTreeMap<_, _> = items
            .iter()
            .zip(&addrs)
            .filter_map(|(item, &addr)| Some((item.label?, addr)))
            .collect();
        let mut widened = false;
        for (item, &addr) in items.iter_mut().zip(&addrs) {
            if let Fixup::Branch(target) = item.fixup
                && !item.long
                && !fits(lookup(&new, target)?.wrapping_sub(addr), BRANCH_REACH)
            {
                item.long = true;
                widened = true;
            }
        }
        if !widened {
            break (addrs, new);
        }
    };
    let trap = addrs.last().copied().context("no code")?;

    let old_end = code
        .base
        .wrapping_add(u32::try_from(code.words.len())?.wrapping_mul(4));
    let mut labels = Labels {
        code: code.base..=old_end,
        new,
        data: code.data.clone(),
        data_shift: code.data_shift,
        run_starts: BTreeSet::new(),
    };
    let entry = labels.target(code.entry)?;

    let mut words = Vec::new();
    for ((item, &addr), &next) in items.iter().zip(&addrs).zip(addrs.iter().skip(1)) {
        let opcode = item.word & OPCODE_MASK;
        match item.fixup {
            Fixup::None => words.push(item.word),
            Fixup::Branch(target) => {
                let target = labels.target(target)?;
                if item.long {
                    let jal_addr = addr.wrapping_add(4);
                    let offset = target.wrapping_sub(jal_addr);
                    // Farther jumps wait for the jump guard.
                    anyhow::ensure!(fits(offset, JAL_REACH), "branch at {addr:#x} is too far");
                    words.push(set_b(item.word ^ 0x1000, 8));
                    words.push(set_j(JAL, offset));
                    labels.run_starts.insert(jal_addr);
                } else {
                    words.push(set_b(item.word, target.wrapping_sub(addr)));
                }
            }
            Fixup::Jal(_) | Fixup::Trap => {
                let target = if let Fixup::Jal(target) = item.fixup {
                    labels.target(target)?
                } else {
                    trap
                };
                let offset = target.wrapping_sub(addr);
                anyhow::ensure!(fits(offset, JAL_REACH), "jal at {addr:#x} is too far");
                words.push(set_j(item.word, offset));
            }
            Fixup::Absolute(value) => {
                let value = labels.moved(value)?;
                words.push(match opcode {
                    LUI => set_u(item.word, value),
                    LOAD | OP_IMM => set_i(item.word, value),
                    STORE => set_s(item.word, value),
                    _ => anyhow::bail!("relocation on an unexpected instruction at {addr:#x}"),
                });
            }
        }
        // A run ends at every branch and jump, so the next one starts right after.
        if matches!(opcode, BRANCH | JAL | JALR) && next != trap {
            labels.run_starts.insert(next);
        }
    }
    words.extend(exit_code(TRAP));
    Ok(Rewritten {
        words,
        entry,
        labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        check::check_code,
        layout::{CODE, GLOBALS},
    };

    const NEW: u32 = CODE.start;
    const OLD: u32 = 0x0020_0800;
    const OLD_DATA: u32 = 0x0021_d000;
    /// `jalr x0, 0(ra)`.
    const RET: u32 = 0x8067;
    const START_UP: [u32; 5] = [0x197, 0x0001_8193, 0x117, 0x0001_0113, 0x0001_2103];

    fn code(body: &[u32], absolute: &[(u32, u32)]) -> Code {
        Code {
            base: OLD,
            words: START_UP.iter().chain(body).copied().collect(),
            entry: OLD,
            absolute: absolute
                .iter()
                .map(|&(offset, value)| (OLD.wrapping_add(offset), value))
                .collect(),
            data: OLD_DATA..=OLD_DATA.wrapping_add(0x100),
            data_shift: GLOBALS.wrapping_sub(OLD_DATA),
        }
    }

    /// Start-up code, a call, `unimp`, and a function that loads a data and a code address.
    fn sample() -> Code {
        let data = OLD_DATA.wrapping_add(4);
        let function = OLD.wrapping_add(32);
        code(
            &[
                // +20: auipc ra, 0; jalr ra, 12(ra)
                0x97,
                set_i(0x0000_80e7, 12),
                UNIMP,
                // +32: lui a0, hi; addi a0, a0, lo
                set_u(0x537, data),
                set_i(0x0005_0513, data),
                // +40: beq x0, x0, -8
                set_b(BRANCH, 0_u32.wrapping_sub(8)),
                // +44: lui a1, hi; addi a1, a1, lo
                set_u(0x5b7, function),
                set_i(0x0005_8593, function),
                RET,
            ],
            &[(32, data), (36, data), (44, function), (48, function)],
        )
    }

    /// The checker's verdict on rewritten code.
    fn accepted(rewritten: &Rewritten) -> bool {
        let table: Vec<_> = (NEW..)
            .step_by(4)
            .zip(&rewritten.words)
            .map(|(addr, _)| u8::from(rewritten.labels.run_starts().contains(&addr)))
            .collect();
        check_code(&rewritten.words, &table, rewritten.entry).is_ok()
    }

    #[test]
    fn rewrites_calls_unimp_and_addresses() {
        let rewritten = rewrite(&sample(), NEW, false).unwrap();
        let function = NEW.wrapping_add(12);
        let data = GLOBALS.wrapping_add(4);
        let mut expected = vec![
            LOAD_STACK_TOP,
            // +4: jal ra, function
            set_j(0xef, 8),
            // +8: jal x0, trap
            set_j(JAL, 28),
            // +12: the function
            set_u(0x537, data),
            set_i(0x0005_0513, data),
            set_b(BRANCH, 0_u32.wrapping_sub(8)),
            set_u(0x5b7, function),
            set_i(0x0005_8593, function),
            RET,
        ];
        expected.extend(exit_code(TRAP));
        assert_eq!(rewritten.words, expected);
        assert_eq!(rewritten.entry, NEW);
        let run_starts = [0, 8, 12, 24].map(|offset| NEW.wrapping_add(offset));
        assert_eq!(*rewritten.labels.run_starts(), BTreeSet::from(run_starts));
    }

    #[test]
    fn checker_accepts_rewritten_code() {
        assert!(accepted(&rewrite(&sample(), NEW, false).unwrap()));
        assert!(accepted(&rewrite(&sample(), NEW, true).unwrap()));
    }

    #[test]
    fn branch_out_of_reach_becomes_opposite_branch_over_jal() {
        let mut body = vec![NOP; 514];
        // beq x0, x0 to the last instruction
        body[0] = set_b(BRANCH, 0x804);
        body[513] = RET;
        let rewritten = rewrite(&code(&body, &[]), NEW, true).unwrap();
        // bne x0, x0, +8, at +12
        assert_eq!(rewritten.words[3], set_b(BRANCH ^ 0x1000, 8));
        // jal at +16 to the nop of the last instruction, at +4116.
        assert_eq!(rewritten.words[4], set_j(JAL, 0x1004));
        assert!(accepted(&rewritten));
    }

    #[test]
    fn rejects_code_it_cannot_rewrite() {
        // An address that is neither code nor data.
        let stray = code(&[0x537, RET], &[(20, 0x1000)]);
        assert!(rewrite(&stray, NEW, false).is_err());
        // An auipc that is not a call, and a reserved register: and s7, s0, s10.
        for word in [0x517, 0x01a4_7bb3] {
            assert!(rewrite(&code(&[word, RET], &[]), NEW, false).is_err());
        }
        // Different start-up code.
        let mut other = code(&[RET], &[]);
        other.words[4] = NOP;
        assert!(rewrite(&other, NEW, false).is_err());
    }
}
