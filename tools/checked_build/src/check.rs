//! The checker: accepts a program only if its loaded image follows the rules, v1.
//!
//! Covers all twelve rules: layout (1), instructions (2), exits (3), run starts (4), counters (5),
//! runs (6), direct targets (7), memory (8), stack (9), computed jumps (10), reserved registers
//! (11) and cost (12).

use anyhow::{Context as _, Result};
use elf::{ElfBytes, abi, endian::LittleEndian, file::Class};

use crate::{
    guards::{
        ADDI_S7, GP, JALR_S7, LI_A0, LI_T0_LEZ_END, MAX_RUN_COST, OUT_OF_GAS, S7, S10, SP, Step,
        TP, TRAP, counter, full_stack_check, jump_guard, memory_guard, stack_check,
    },
    layout::{CODE, DATA, MAX_LOADED, MAX_SEGMENTS, PAGE_SIZE, RUN_STARTS, STACK_TOP},
    riscv::{
        AUIPC, Access, BRANCH, ECALL, JAL, JALR, LUI, OP, OP_IMM, OPCODE_MASK, imm_b, imm_i, imm_j,
        is_allowed, rd, registers, rs1, set_b, set_i, set_rd, set_rs1, set_u,
    },
};

/// Sets `gp`, `s10`, `tp` and `sp` for the guards and counters. Stands in for our kernel, which
/// will do this before the program starts. Accepted only at the entry point, before its counter,
/// and to be removed with the stock kernel.
pub const START_UP: [u32; 5] = [
    set_u(LUI | (GP << 7_u32), DATA.start), // lui gp, DATA
    set_u(LUI | (S10 << 7_u32), DATA.end.wrapping_sub(DATA.start)), // lui s10, the window's size
    0xffcd_0d13,                            // addi s10, s10, -4
    0x7fff_f237,                            // lui tp, 0x7ffff: the gas limit
    set_u(LUI | (SP << 7_u32), STACK_TOP),  // lui sp, STACK_TOP
];

/// `addi sp, sp, 0`.
const ADDI_SP_SP: u32 = set_rs1(set_rd(OP_IMM, SP), SP);

struct Code<'image> {
    words: &'image [u32],
    run_starts: &'image [u8],
}

impl Code<'_> {
    fn slot(addr: u32) -> Option<usize> {
        let offset = addr.checked_sub(CODE.start)?;
        if !offset.is_multiple_of(4) {
            return None;
        }
        usize::try_from(offset >> 2_u32).ok()
    }

    fn is_run_start(&self, addr: u32) -> bool {
        Self::slot(addr).and_then(|slot| self.run_starts.get(slot)) == Some(&1)
    }

    /// Status of the exit copy that starts at `addr`.
    fn exit(&self, addr: u32) -> Option<u32> {
        match self.words.get(Self::slot(addr)?..)? {
            [li, LI_T0_LEZ_END, ECALL, ..] if li & 0x000f_ffff == LI_A0 => {
                Some(li >> 20_u32).filter(|status| (OUT_OF_GAS..=TRAP).contains(status))
            }
            _ => None,
        }
    }

    /// Whether the instructions at `addr` are `steps`, with every branch going to its exit.
    fn matches(&self, addr: u32, steps: &[Step]) -> bool {
        let Some(words) = Self::slot(addr).and_then(|slot| self.words.get(slot..)) else {
            return false;
        };
        words.len() >= steps.len()
            && (addr..)
                .step_by(4)
                .zip(words)
                .zip(steps)
                .all(|((site, &word), step)| {
                    step.exit.map_or(word == step.word, |status| {
                        set_b(word, 0) == step.word
                            && self.exit(site.wrapping_add(imm_b(word))) == Some(status)
                    })
                })
    }

    /// Number of instructions in the memory guard at `addr`, with its load or store.
    fn memory_guarded(&self, addr: u32) -> Option<usize> {
        let words = self.words.get(Self::slot(addr)?..)?;
        let base = rs1(*words.first()?);
        [1, 2, 4].into_iter().find_map(|size| {
            let guard = memory_guard(size, base);
            let &word = words.get(guard.len())?;
            let access = Access::decode(word)?;
            (self.matches(addr, &guard)
                && registers(word)[0] != Some(SP)
                && access.base == S7
                && access.size == size
                && access.is_aligned())
            .then_some(guard.len().saturating_add(1))
        })
    }

    /// Whether `word` is an `addi s7, rs, C` right before a memory guard that reads `s7`. It is
    /// then part of that guard and not counted.
    fn folds_offset(&self, addr: u32, word: u32) -> bool {
        let next = addr.wrapping_add(4);
        word & 0x7fff == ADDI_S7
            && Self::slot(next)
                .and_then(|slot| self.words.get(slot))
                .is_some_and(|&guard| rs1(guard) == S7)
            && self.memory_guarded(next).is_some()
    }

    /// Number of instructions in the guard at `addr`, with the one it protects.
    fn guarded(&self, addr: u32) -> Option<usize> {
        let words = self.words.get(Self::slot(addr)?..)?;
        let &first = words.first()?;
        let opcode = first & OPCODE_MASK;
        let next = addr.wrapping_add(4);

        // The stack change comes first, its check after it.
        let change = imm_i(first);
        if first == set_i(ADDI_SP_SP, change) && change != 0 && change.is_multiple_of(16) {
            return self.matches(next, &stack_check(change)).then_some(3);
        }
        if matches!(opcode, LUI | AUIPC | OP | OP_IMM)
            && rd(first) == S7
            && self.matches(next, &full_stack_check())
        {
            return Some(8);
        }

        // Memory and jump guards come before what they protect.
        if let Some(len) = self.memory_guarded(addr) {
            return Some(len);
        }
        let guard = jump_guard(rs1(first));
        (self.matches(addr, &guard)
            && words
                .get(guard.len())
                .is_some_and(|&jump| jump == JALR_S7 || jump == set_rd(JALR_S7, 1)))
        .then_some(10)
    }

    /// Rules 7 to 10 for an instruction that no guard covers.
    fn check_unguarded(&self, addr: u32, word: u32) -> Result<()> {
        anyhow::ensure!(
            registers(word)[0] != Some(SP),
            "{word:#010x} at {addr:#x} writes sp without its check"
        );
        if let Some(access) = Access::decode(word) {
            anyhow::ensure!(
                access.base == SP && access.is_aligned(),
                "load or store {word:#010x} at {addr:#x} has no guard or is misaligned"
            );
        }
        match word & OPCODE_MASK {
            BRANCH => {
                let target = addr.wrapping_add(imm_b(word));
                anyhow::ensure!(
                    self.is_run_start(target),
                    "branch at {addr:#x} to {target:#x}, which is not a run start"
                );
            }
            JAL => {
                let target = addr.wrapping_add(imm_j(word));
                anyhow::ensure!(
                    self.is_run_start(target) || (rd(word) == 0 && self.exit(target) == Some(TRAP)),
                    "jal at {addr:#x} to {target:#x}, which is neither a run start nor a trap exit"
                );
            }
            JALR => anyhow::bail!("jalr at {addr:#x} has no guard"),
            _ => {}
        }
        Ok(())
    }
}

/// Rule 12 for a run that ends before `addr`: `charged` is what its counter charges.
fn close(charged: Option<u32>, counted: u32, addr: u32) -> Result<()> {
    if let Some(cost) = charged {
        anyhow::ensure!(
            cost == counted,
            "the run before {addr:#x} counts {counted} instructions, its counter charges {cost}"
        );
    }
    Ok(())
}

/// Rules 2 to 12.
pub fn check_code(words: &[u32], run_starts: &[u8], entry: u32) -> Result<()> {
    let (used, unused) = run_starts
        .split_at_checked(words.len())
        .context("the run-start table is shorter than the code")?;
    anyhow::ensure!(
        used.iter().all(|&byte| byte <= 1) && unused.iter().all(|&byte| byte == 0),
        "the run-start table holds an invalid byte"
    );
    let code = Code { words, run_starts };
    anyhow::ensure!(
        code.is_run_start(entry),
        "entry point {entry:#x} is not a run start"
    );

    // What the open run's counter charges, and its counted instructions so far.
    let mut charged = None;
    let mut counted = 0_u32;
    let mut falls_through = false;
    let mut addr = CODE.start;
    let mut rest = words;
    while let Some(&word) = rest.first() {
        // An exit, a counter, a guard with what it protects, or one instruction.
        let is_exit = code.exit(addr).is_some();
        let starts = !is_exit && code.is_run_start(addr);
        let is_plain = !is_exit && !starts;
        let start_up = if addr == entry && rest.starts_with(&START_UP) {
            START_UP.len()
        } else {
            0
        };
        let guarded = is_plain.then(|| code.guarded(addr)).flatten();
        let len = if is_exit {
            3
        } else if starts {
            start_up.saturating_add(2)
        } else {
            guarded.unwrap_or(1)
        };
        let (block, after) = rest.split_at_checked(len).context("the code ends early")?;
        for (index, (site, &inner)) in (addr..).step_by(4).zip(block).enumerate() {
            anyhow::ensure!(
                !code.is_run_start(site) || (index == 0 && !is_exit),
                "run start inside a counter, a guard or an exit at {site:#x}"
            );
            anyhow::ensure!(
                is_allowed(inner),
                "instruction {inner:#010x} at {site:#x} is not allowed"
            );
            let named = registers(inner);
            anyhow::ensure!(
                starts || (!matches!(named[0], Some(GP | S10)) && !named.contains(&Some(TP))),
                "instruction {inner:#010x} at {site:#x} writes gp or s10, or names tp"
            );
        }

        // Only a branch or a jump reaches an exit. Plain code can still make the `lez_end` call
        // itself, so a status is a fact only if the kernel takes that call from exits alone.
        anyhow::ensure!(
            !is_exit || !falls_through,
            "execution can run into the exit at {addr:#x}"
        );
        // A run ends before an exit and before the next run start.
        if !is_plain {
            close(charged.take(), counted, addr)?;
        }
        if starts {
            let at = addr.wrapping_add(u32::try_from(start_up)?.wrapping_mul(4));
            let cost = block
                .get(start_up)
                .map_or(0, |&charge| 0_u32.wrapping_sub(imm_i(charge)));
            anyhow::ensure!(
                (1..=MAX_RUN_COST).contains(&cost) && code.matches(at, &counter(cost)),
                "run start at {addr:#x} has no counter"
            );
            charged = Some(cost);
            counted = 0;
        }
        let next = addr.wrapping_add(u32::try_from(len)?.wrapping_mul(4));
        if is_plain {
            anyhow::ensure!(charged.is_some(), "instruction at {addr:#x} is in no run");
            if guarded.is_none() {
                code.check_unguarded(addr, word)?;
            }
            // A guard comes with one counted instruction.
            if guarded.is_some() || !code.folds_offset(addr, word) {
                counted = counted.saturating_add(1);
            }
            // Inside a guard only the jump it protects ends the run.
            let last = block.last().copied().unwrap_or(word) & OPCODE_MASK;
            if matches!(last, JAL | JALR) || (guarded.is_none() && last == BRANCH) {
                close(charged.take(), counted, next)?;
            }
            falls_through = !matches!(last, JAL | JALR);
        } else {
            falls_through = starts;
        }

        addr = next;
        rest = after;
    }
    anyhow::ensure!(!falls_through, "execution can run past the code");
    Ok(())
}

/// Checks a program's ELF file. Only what risc0 loads counts: the entry point and the `PT_LOAD`
/// segments.
pub fn check(elf: &[u8]) -> Result<()> {
    let file = ElfBytes::<LittleEndian>::minimal_parse(elf)?;
    // As risc0's loader requires.
    anyhow::ensure!(
        file.ehdr.class == Class::ELF32
            && file.ehdr.e_machine == abi::EM_RISCV
            && file.ehdr.e_type == abi::ET_EXEC,
        "not a 32-bit RISC-V executable"
    );
    let mut code = None;
    let mut run_starts = None;
    let mut previous_end = 0_u64;
    let mut loaded = 0_u64;
    let mut count = 0_usize;
    for segment in file
        .segments()
        .context("no program headers")?
        .iter()
        .filter(|segment| segment.p_type == abi::PT_LOAD)
    {
        let start = u32::try_from(segment.p_vaddr)?;
        let end = segment.p_vaddr.saturating_add(segment.p_memsz);
        anyhow::ensure!(
            segment.p_vaddr >= previous_end && start.is_multiple_of(PAGE_SIZE),
            "segment at {start:#x} is out of order, overlaps another or is not page-aligned"
        );
        previous_end = end;
        loaded = loaded.saturating_add(segment.p_memsz);
        count = count.saturating_add(1);

        let bytes = file.segment_data(&segment)?;
        let region = if start == CODE.start {
            code = Some(bytes);
            CODE
        } else if start == RUN_STARTS.start {
            run_starts = Some(bytes);
            RUN_STARTS
        } else {
            DATA
        };
        anyhow::ensure!(
            region.contains(&start) && end <= u64::from(region.end),
            "segment at {start:#x} is outside its region"
        );
        // Only data may have a zero-filled tail.
        anyhow::ensure!(
            segment.p_filesz == segment.p_memsz
                || (region == DATA && segment.p_filesz < segment.p_memsz),
            "segment at {start:#x} has a wrong file size"
        );
    }
    anyhow::ensure!(count <= MAX_SEGMENTS, "too many segments: {count}");
    anyhow::ensure!(
        loaded <= u64::from(MAX_LOADED),
        "segments load {loaded} bytes, more than {MAX_LOADED}"
    );

    let code = code.context("no code segment")?;
    anyhow::ensure!(
        code.len().is_multiple_of(4),
        "code is not whole instructions"
    );
    let words = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect::<Vec<_>>();
    check_code(
        &words,
        run_starts.context("no run-start table")?,
        u32::try_from(file.ehdr.e_entry)?,
    )
}

#[cfg(test)]
mod tests {
    use rv32_asm::rv32;

    use super::*;
    use crate::{
        guards::{BAD_JUMP, BAD_STACK, STACK_OVERFLOW, exit_code},
        riscv::{NOP, UNIMP, set_j},
    };

    // A guard's branch goes to an exit. Its offset is 0 here, and `program` fills it in.
    const DOWN: [u32; 3] = rv32![addi sp, sp, -16; lui s7, 0x4_0001; bltu sp, s7, 0];
    /// A change of `sp` by a register, with the full check.
    const FULL: [u32; 8] = rv32![
        sub s7, sp, t0;
        andi s8, s7, 15;
        bnez s8, 0;
        lui s8, 0x4_0001;
        bltu s7, s8, 0;
        lui s8, 0x4_0100;
        bltu s8, s7, 0;
        mv sp, s7;
    ];
    /// A jump to `ra` with its guard.
    const JUMP: [u32; 10] = rv32![
        slli s7, ra, 10;
        srli s7, s7, 12;
        lui s8, 0x3_0000;
        add s8, s8, s7;
        lbu s8, 0(s8);
        beqz s8, 0;
        slli s7, s7, 2;
        lui s8, 0x2_0000;
        or s7, s7, s8;
        jr s7;
    ];
    /// A load of a byte with its guard.
    const LOAD_BYTE: [u32; 4] = rv32![
        slli s7, s0, 2;
        srli s7, s7, 2;
        or s7, s7, gp;
        lbu a1, 3(s7);
    ];
    /// A load of 2 bytes with its guard.
    const LOAD_HALF: [u32; 5] = rv32![
        slli s7, s0, 2;
        srli s7, s7, 2;
        andi s7, s7, -2;
        or s7, s7, gp;
        lhu a1, 6(s7);
    ];
    /// A load of a word with its guard.
    const LOAD_WORD: [u32; 3] = rv32![and s7, s0, s10; or s7, s7, gp; lw a1, 8(s7)];
    /// A run that jumps back to its own counter.
    const LOOP: (u32, &[u32]) = (1, &[set_j(JAL, 0_u32.wrapping_sub(8))]);
    const UP: [u32; 3] = rv32![addi sp, sp, 16; lui s7, 0x4_0100; bltu s7, sp, 0];

    /// Status of the exit a guard's branch goes to.
    const fn status(branch: u32) -> u32 {
        const GAS: [u32; 1] = rv32![blt tp, zero, 0];
        const LOW: [u32; 2] = rv32![bltu sp, s7, 0; bltu s7, s8, 0];
        const TABLE: [u32; 1] = rv32![beqz s8, 0];
        if branch == GAS[0] {
            OUT_OF_GAS
        } else if branch == LOW[0] || branch == LOW[1] {
            STACK_OVERFLOW
        } else if branch == TABLE[0] {
            BAD_JUMP
        } else {
            BAD_STACK
        }
    }

    /// The code of `runs`, each a cost and what follows its counter, then the exits; and its
    /// run-start table. A branch with offset 0 goes to the exit of its guard.
    fn program(runs: &[(u32, &[u32])]) -> (Vec<u32>, Vec<u8>) {
        let mut words = Vec::new();
        let mut run_starts = Vec::new();
        for &(cost, body) in runs {
            run_starts.push(1);
            words.extend(counter(cost).map(|step| step.word));
            words.extend(body);
            run_starts.resize(words.len(), 0);
        }
        let end = u32::try_from(words.len()).unwrap();
        for (slot, word) in (0_u32..).zip(&mut words) {
            if *word & OPCODE_MASK == BRANCH && imm_b(*word) == 0 {
                let exit = status(*word).wrapping_sub(OUT_OF_GAS).wrapping_mul(3);
                let slots = end.wrapping_add(exit).wrapping_sub(slot);
                *word = set_b(*word, slots.wrapping_mul(4));
            }
        }
        words.extend((OUT_OF_GAS..=TRAP).flat_map(exit_code));
        run_starts.resize(words.len(), 0);
        (words, run_starts)
    }

    fn verdict(words: &[u32], run_starts: &[u8]) -> bool {
        check_code(words, run_starts, CODE.start).is_ok()
    }

    fn accepts(runs: &[(u32, &[u32])]) -> bool {
        let (words, run_starts) = program(runs);
        verdict(&words, &run_starts)
    }

    /// Whether a run of `body`, followed by [`LOOP`], is accepted at `cost` and at no other.
    fn costs(body: &[u32], cost: u32) -> bool {
        let most = u32::try_from(body.len()).unwrap().wrapping_add(1);
        (0..=most).all(|other| accepts(&[(other, body), LOOP]) == (other == cost))
    }

    /// Whether a run of `body`, followed by [`LOOP`], is rejected whatever its counter charges.
    fn rejects(body: &[u32]) -> bool {
        costs(body, u32::MAX)
    }

    #[test]
    fn checks_the_run_start_table() {
        // Slots: counter, nop, counter, jal, and the exits from slot 6.
        let (words, table) = program(&[(1, &[NOP]), LOOP]);
        assert!(verdict(&words, &table));
        // Without the jump, the run would fall into the first exit.
        assert!(!accepts(&[(1, &[NOP])]));
        // A longer table is fine if the rest is zero.
        let mut longer = table.clone();
        longer.push(0);
        assert!(verdict(&words, &longer));
        longer.push(1);
        assert!(!verdict(&words, &longer));
        // Too short.
        assert!(!verdict(&words, &table[..20]));
        // An invalid byte, run starts inside a counter, at and inside an exit and without a
        // counter, and an entry that is no run start.
        for (slot, byte) in [(2, 2), (1, 1), (6, 1), (7, 1), (2, 1), (0, 0)] {
            let mut altered = table.clone();
            altered[slot] = byte;
            assert!(!verdict(&words, &altered), "{slot}");
        }
    }

    #[test]
    fn checks_runs_and_direct_targets() {
        // After a body of one instruction at slot 2: counter, jal, the exits from slot 6, the trap
        // exit at slot 18.
        // beq x0, x0 to the next run, and jal x0 to the trap exit.
        assert!(costs(&[set_b(BRANCH, 4)], 1));
        assert!(costs(&[set_j(JAL, 64)], 1));
        // jal ra to the trap exit, jal x0 into its middle and to another exit, and out of the code.
        assert!(rejects(&[set_j(JAL | 0x80, 64)]));
        assert!(rejects(&[set_j(JAL, 68)]));
        assert!(rejects(&[set_j(JAL, 16)]));
        assert!(rejects(&[set_j(JAL, 0x1000)]));
        // Not an allowed instruction.
        assert!(rejects(&[UNIMP]));
        // A branch into the middle of its run.
        assert!(rejects(&[NOP, set_b(BRANCH, 0_u32.wrapping_sub(4))]));
        // A jump and a branch end their run, so the next instruction has to start one.
        assert!(costs(&[NOP, set_j(JAL, 4)], 2));
        assert!(rejects(&[set_j(JAL, 8), NOP]));
        assert!(rejects(&[set_b(BRANCH, 8), NOP]));

        // A run after the exits. Its counter goes back to the first exit, at slot 3.
        let (mut words, mut table) = program(&[LOOP]);
        let [charge, branch] = counter(1).map(|step| step.word);
        words.extend([charge, set_b(branch, 0_u32.wrapping_sub(64)), NOP]);
        table.extend([1, 0, 0]);
        assert!(!verdict(&words, &table), "falls off the end");
        words[20] = set_j(JAL, 0_u32.wrapping_sub(8));
        assert!(verdict(&words, &table));
    }

    #[test]
    fn checks_counters_and_costs() {
        assert!(costs(&[NOP, NOP], 2));
        // A counter charges at least 1, and never adds gas.
        assert!(!accepts(&[(0, &[]), LOOP]));
        assert!(!accepts(&[(0_u32.wrapping_sub(1), &[NOP]), LOOP]));
        // A guard is free, and what it protects is counted. lw ra, 12(sp) needs no guard.
        let guards: [&[u32]; 7] = [&LOAD_WORD, &LOAD_HALF, &LOAD_BYTE, &DOWN, &UP, &FULL, &JUMP];
        for guard in guards {
            assert!(costs(guard, 1), "{guard:x?}");
        }
        assert!(costs(&rv32![lw ra, 12(sp)], 1));

        // An addi into s7 is free right before a memory guard that reads s7.
        assert!(costs(
            &rv32![addi s7, s0, 2; and s7, s7, s10; or s7, s7, gp; sw a1, 0(s7)],
            1
        ));
        // It is counted before other code and before a guard that reads s0.
        assert!(costs(&rv32![addi s7, s0, 2; nop], 2));
        assert!(costs(
            &rv32![addi s7, s0, 2; and s7, s0, s10; or s7, s7, gp; lw a1, 8(s7)],
            2
        ));
        // It is the counted instruction of a full stack check.
        let mut frame = FULL;
        [frame[0]] = rv32![addi s7, sp, -32];
        assert!(costs(&frame, 1));
        // It is counted before a jump guard that reads s7.
        let mut call = rv32![addi s7, a0, 8].to_vec();
        call.extend(jump_guard(S7).map(|step| step.word));
        call.push(JALR_S7);
        assert!(costs(&call, 2));

        // tp is only for the counter at a run start.
        assert!(rejects(&counter(1).map(|step| step.word)));
        // A counter that goes to another exit.
        let (mut words, table) = program(&[(1, &[NOP]), LOOP]);
        words[1] = set_b(words[1], imm_b(words[1]).wrapping_add(12));
        assert!(!verdict(&words, &table));
    }

    #[test]
    fn rejects_unguarded_code() {
        for word in rv32![
            lw a1, 8(s0);
            sw a1, 2(s0);
            lw a1, 8(s7); // no guard
            lw ra, 14(sp); // misaligned
            ret;
            jr s7; // no guard
            addi sp, sp, 0;
            mv sp, s7;
            sub sp, sp, t0;
            lui sp, 0x4_0100;
            addi gp, gp, 1;
            lui s10, 0x4_0000;
            mv a0, tp;
        ] {
            assert!(rejects(&[NOP, word]), "{word:#010x}");
        }
    }

    #[test]
    fn rejects_guards_that_protect_the_wrong_instruction() {
        for last in rv32![
            lw a1, 0(ra);
            lw a1, 2(s7); // misaligned
            lh a1, 0(s7); // another size
            lw sp, 0(s7);
            lw gp, 0(s7);
            lw tp, 0(s7);
        ] {
            let guarded = rv32![and s7, s0, s10; or s7, s7, gp; .word last];
            assert!(rejects(&guarded), "{last:#010x}");
        }
        // A call after a jump guard, and a full check of a loaded value.
        let mut jump = JUMP;
        [jump[9]] = rv32![jalr t0, 0(s7)];
        assert!(rejects(&jump));
        let mut loaded = FULL;
        [loaded[0]] = rv32![lw s7, 0(sp)];
        assert!(rejects(&loaded));
        // A change by 8 is not a multiple of 16, and going down needs the lower limit.
        assert!(rejects(&rv32![addi sp, sp, 8; .word UP[1]; .word UP[2]]));
        assert!(rejects(&[DOWN[0], UP[1], UP[2]]));
    }

    #[test]
    fn rejects_altered_guards() {
        let guards: [&[u32]; 6] = [&LOAD_WORD, &LOAD_BYTE, &DOWN, &UP, &FULL, &JUMP];
        for guard in guards {
            // The guard starts at slot 2, after the counter.
            let (words, table) = program(&[(1, guard), LOOP]);
            assert!(verdict(&words, &table));
            let has_branch = guard.iter().any(|word| word & OPCODE_MASK == BRANCH);
            for index in 0..guard.len() {
                let slot = index.wrapping_add(2);
                // Any instruction replaced by a nop, except a protected access: once that is gone,
                // its guard is ordinary code.
                if has_branch || slot <= guard.len() {
                    let mut altered = guard.to_vec();
                    altered[index] = NOP;
                    assert!(rejects(&altered), "{guard:x?} at {index}");
                }
                // A run start in the middle of the guard.
                if index > 0 {
                    let mut entered = table.clone();
                    entered[slot] = 1;
                    assert!(!verdict(&words, &entered), "{guard:x?} at {index}");
                }
                // A branch to the exit before its own.
                if words[slot] & OPCODE_MASK == BRANCH {
                    let mut wrong = words.clone();
                    wrong[slot] = set_b(words[slot], imm_b(words[slot]).wrapping_sub(12));
                    assert!(!verdict(&wrong, &table), "{guard:x?} at {index}");
                }
            }
        }
    }

    #[test]
    fn accepts_start_up_only_at_the_entry() {
        // The entry's counter comes after the start-up code and is not a run start itself.
        let (rest, rest_table) = program(&[(1, &[NOP]), LOOP]);
        let mut words = START_UP.to_vec();
        words.extend(rest);
        let mut table = vec![1, 0, 0, 0, 0, 0];
        table.extend(&rest_table[1..]);
        assert!(verdict(&words, &table));
        table[5] = 1;
        assert!(!verdict(&words, &table));
        // Inside a run it is ordinary code that writes gp.
        assert!(rejects(&START_UP));
    }
}
