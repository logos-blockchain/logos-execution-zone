//! The checker: accepts a program only if its loaded image follows the rules, v1.
//!
//! Covers layout (rule 1), instructions (2), exits (3), run starts (4), runs (6), direct targets
//! (7), memory (8), stack (9), computed jumps (10) and reserved registers (11). Counters and gas (5
//! and 12) are not checked yet, so `tp` is refused everywhere.

use anyhow::{Context as _, Result};
use elf::{ElfBytes, abi, endian::LittleEndian};

use crate::{
    guards::{
        GP, JALR_S7, LI_A0, LI_T0_LEZ_END, OUT_OF_GAS, S7, S10, SP, Step, TP, TRAP,
        full_stack_check, jump_guard, memory_guard, stack_check,
    },
    layout::{CODE, DATA, MAX_LOADED, MAX_SEGMENTS, PAGE_SIZE, RUN_STARTS, STACK_TOP},
    riscv::{
        AUIPC, Access, BRANCH, ECALL, JAL, JALR, LUI, OP, OP_IMM, OPCODE_MASK, imm_b, imm_i, imm_j,
        is_allowed, rd, registers, rs1, set_b, set_i, set_rd, set_rs1, set_u,
    },
};

/// Sets `gp`, `s10` and `sp` for the guards. Stands in for our kernel, which will do this before
/// the program starts. Accepted only at the entry point, and to be removed with the stock kernel.
pub const START_UP: [u32; 4] = [
    set_u(LUI | (GP << 7_u32), DATA.start), // lui gp, DATA
    set_u(LUI | (S10 << 7_u32), DATA.end.wrapping_sub(DATA.start)), // lui s10, the window's size
    0xffcd_0d13,                            // addi s10, s10, -4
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
        let base = rs1(first);
        for size in [1, 2, 4] {
            let guard = memory_guard(size, base);
            if self.matches(addr, &guard)
                && let Some(&word) = words.get(guard.len())
                && registers(word)[0] != Some(SP)
                && let Some(access) = Access::decode(word)
                && access.base == S7
                && access.size == size
                && access.is_aligned()
            {
                return guard.len().checked_add(1);
            }
        }
        let guard = jump_guard(base);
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

/// Rules 2 to 4 and 6 to 11.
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

    let mut in_run = false;
    let mut falls_through = true;
    let mut addr = CODE.start;
    let mut rest = words;
    while let Some(&word) = rest.first() {
        // An exit, a guard with what it protects, or one instruction.
        let is_exit = code.exit(addr).is_some();
        let is_start_up = addr == entry && rest.starts_with(&START_UP);
        let guarded = code.guarded(addr);
        let len = if is_exit {
            3
        } else if is_start_up {
            START_UP.len()
        } else {
            guarded.unwrap_or(1)
        };
        let (block, after) = rest.split_at_checked(len).context("the code ends early")?;

        in_run |= !is_exit && code.is_run_start(addr);
        anyhow::ensure!(in_run || is_exit, "instruction at {addr:#x} is in no run");
        for (index, (site, &inner)) in (addr..).step_by(4).zip(block).enumerate() {
            anyhow::ensure!(
                !code.is_run_start(site) || (index == 0 && !is_exit),
                "run start inside a guard or an exit at {site:#x}"
            );
            anyhow::ensure!(
                is_allowed(inner),
                "instruction {inner:#010x} at {site:#x} is not allowed"
            );
            let named = registers(inner);
            anyhow::ensure!(
                is_start_up || (!matches!(named[0], Some(GP | S10)) && !named.contains(&Some(TP))),
                "instruction {inner:#010x} at {site:#x} writes gp or s10, or names tp"
            );
        }

        // Inside a guard only the jump it protects ends the run.
        let last = block.last().copied().unwrap_or(word) & OPCODE_MASK;
        if !is_exit && !is_start_up && guarded.is_none() {
            code.check_unguarded(addr, word)?;
        }
        let jumps = is_exit || matches!(last, JAL | JALR);
        in_run = !jumps && (guarded.is_some() || last != BRANCH);
        falls_through = !jumps;

        addr = addr.wrapping_add(u32::try_from(len)?.wrapping_mul(4));
        rest = after;
    }
    anyhow::ensure!(!falls_through, "execution can run past the code");
    Ok(())
}

/// Checks a program's ELF file. Only what risc0 loads counts: the entry point and the `PT_LOAD`
/// segments.
pub fn check(elf: &[u8]) -> Result<()> {
    let file = ElfBytes::<LittleEndian>::minimal_parse(elf)?;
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
    use super::*;
    use crate::{
        guards::exit_code,
        riscv::{NOP, UNIMP, set_j},
    };

    const DOWN: [u32; 3] = [0xff01_0113, 0x4000_1bb7, 0x0171_6063];
    const UP: [u32; 3] = [0x0101_0113, 0x4010_0bb7, 0x002b_e063];
    /// `sub s7, sp, t0`, the full check and `mv sp, s7`.
    const FULL: [u32; 8] = [
        0x4051_0bb3,
        0x00fb_fc13,
        0x000c_1063,
        0x4000_1c37,
        0x018b_e063,
        0x4010_0c37,
        0x017c_6063,
        0x000b_8113,
    ];
    /// The guard for a jump to `ra`, and `jalr x0, 0(s7)`.
    const JUMP: [u32; 10] = [
        0x00a0_9b93,
        0x00cb_db93,
        0x3000_0c37,
        0x017c_0c33,
        0x000c_4c03,
        0x000c_0063,
        0x002b_9b93,
        0x2000_0c37,
        0x018b_ebb3,
        0x000b_8067,
    ];

    /// `jal x0` over `offset` bytes.
    const fn jump(offset: u32) -> u32 {
        set_j(JAL, offset)
    }

    fn accepts(words: &[u32], run_starts: &[u8]) -> bool {
        check_code(words, run_starts, CODE.start).is_ok()
    }

    #[test]
    fn accepts_runs_that_end_in_jumps_and_exits() {
        let [li, call, ecall] = exit_code(TRAP);
        // beq to the jump; nop; jump to the trap exit
        let words = [set_b(BRANCH, 8), NOP, jump(4), li, call, ecall];
        assert!(accepts(&words, &[1, 1, 1, 0, 0, 0]));
        // A longer table is fine if the rest is zero.
        assert!(accepts(&words, &[1, 1, 1, 0, 0, 0, 0, 0]));
        assert!(!accepts(&words, &[1, 1, 1, 0, 0, 0, 1]));
        // Too short, an invalid byte, a run start inside the exit, an entry that is no run start.
        assert!(!accepts(&words, &[1, 1, 1, 0, 0]));
        assert!(!accepts(&words, &[1, 1, 2, 0, 0, 0]));
        assert!(!accepts(&words, &[1, 1, 1, 1, 0, 0]));
        assert!(!accepts(&words, &[0, 1, 1, 0, 0, 0]));
    }

    #[test]
    fn rejects_broken_runs_and_targets() {
        let [li, call, ecall] = exit_code(TRAP);
        // Falls off the end.
        assert!(!accepts(&[NOP], &[1]));
        // Not an allowed instruction.
        assert!(!accepts(&[UNIMP, jump(0)], &[1, 0]));
        // Nothing marks the instruction after the jump.
        assert!(accepts(&[jump(0), jump(0)], &[1, 1]));
        assert!(!accepts(&[jump(0), jump(0)], &[1, 0]));
        // A jump into the middle of a run, and one outside the code.
        assert!(!accepts(
            &[NOP, NOP, jump(0_u32.wrapping_sub(4))],
            &[1, 0, 0]
        ));
        assert!(!accepts(&[jump(8)], &[1]));
        // A call to an exit, and a jump into its middle.
        assert!(!accepts(&[jump(4) | 0x80, li, call, ecall], &[1, 0, 0, 0]));
        assert!(!accepts(&[jump(8), li, call, ecall], &[1, 0, 0, 0]));
        // Only the trap exit replaces `unimp`.
        let [li_out_of_gas, ..] = exit_code(3);
        assert!(!accepts(
            &[jump(4), li_out_of_gas, call, ecall],
            &[1, 0, 0, 0]
        ));
    }

    /// Code that starts with `body`, then a jump to itself and the exits. Every branch whose offset
    /// is 0 in `body` goes to the exit with its status from `exits`.
    fn guarded_program(body: &[u32], exits: &[u32]) -> Vec<u32> {
        let end = u32::try_from(body.len()).unwrap().wrapping_add(1);
        let mut statuses = exits.iter();
        let mut words: Vec<_> = (0_u32..)
            .zip(body)
            .map(|(slot, &word)| {
                if word & OPCODE_MASK == BRANCH {
                    let copy = statuses.next().unwrap().wrapping_sub(3).wrapping_mul(3);
                    let slots = end.wrapping_add(copy).wrapping_sub(slot);
                    set_b(word, slots.wrapping_mul(4))
                } else {
                    word
                }
            })
            .collect();
        words.push(JAL);
        words.extend((3..=TRAP).flat_map(exit_code));
        words
    }

    /// The verdict with run starts only at the entry, after jumps and at the final jump.
    fn accepts_guarded(body: &[u32], exits: &[u32]) -> bool {
        let words = guarded_program(body, exits);
        let mut run_starts = vec![0; words.len()];
        run_starts[0] = 1;
        run_starts[body.len()] = 1;
        accepts(&words, &run_starts)
    }

    #[test]
    fn accepts_guarded_code() {
        // lw a1, 8(s7) and sw a1, 0(s7), lbu a1, 3(s7), lhu a1, 6(s7), lw ra, 12(sp)
        assert!(accepts_guarded(
            &[0x01a4_7bb3, 0x003b_ebb3, 0x008b_a583],
            &[]
        ));
        assert!(accepts_guarded(
            &[0x0024_0b93, 0x01ab_fbb3, 0x003b_ebb3, 0x00bb_a023],
            &[]
        ));
        assert!(accepts_guarded(
            &[0x0024_1b93, 0x002b_db93, 0x003b_ebb3, 0x003b_c583],
            &[]
        ));
        assert!(accepts_guarded(
            &[
                0x0024_1b93,
                0x002b_db93,
                0xffeb_fb93,
                0x003b_ebb3,
                0x006b_d583
            ],
            &[]
        ));
        assert!(accepts_guarded(&[0x00c1_2083], &[]));
        assert!(accepts_guarded(&DOWN, &[4]));
        assert!(accepts_guarded(&UP, &[5]));
        assert!(accepts_guarded(&FULL, &[5, 4, 5]));
        assert!(accepts_guarded(&JUMP, &[6]));
    }

    #[test]
    fn rejects_unguarded_code() {
        for word in [
            0x0084_2583, // lw a1, 8(s0)
            0x00b4_2123, // sw a1, 2(s0)
            0x008b_a583, // lw a1, 8(s7), no guard
            0x00e1_2083, // lw ra, 14(sp), misaligned
            0x0000_8067, // jalr x0, 0(ra)
            0x000b_8067, // jalr x0, 0(s7), no guard
            0x0001_0113, // addi sp, sp, 0
            0x000b_8113, // mv sp, s7
            0x4051_0133, // sub sp, sp, t0
            0x4010_0137, // lui sp, 0x40100
            0x0011_8193, // addi gp, gp, 1
            0x4000_0d37, // lui s10, 0x40000
            0x0002_0513, // mv a0, tp
        ] {
            assert!(!accepts_guarded(&[NOP, word], &[]), "{word:#010x}");
        }
    }

    #[test]
    fn rejects_guards_that_protect_the_wrong_instruction() {
        for last in [
            0x0000_a583, // lw a1, 0(ra)
            0x002b_a583, // lw a1, 2(s7), misaligned
            0x000b_9583, // lh a1, 0(s7), another size
            0x000b_a103, // lw sp, 0(s7)
            0x000b_a183, // lw gp, 0(s7)
            0x000b_a203, // lw tp, 0(s7)
        ] {
            let body = [0x01a4_7bb3, 0x003b_ebb3, last];
            assert!(!accepts_guarded(&body, &[]), "{last:#010x}");
        }
        // jalr t0, 0(s7) after a jump guard, and a full check of a loaded value.
        let mut jump = JUMP;
        jump[9] = 0x000b_82e7;
        assert!(!accepts_guarded(&jump, &[6]));
        let mut loaded = FULL;
        loaded[0] = 0x0001_2b83; // lw s7, 0(sp)
        assert!(!accepts_guarded(&loaded, &[5, 4, 5]));
        // addi sp, sp, 8 is not a multiple of 16, and going down needs the lower limit.
        assert!(!accepts_guarded(&[0x0081_0113, UP[1], UP[2]], &[5]));
        assert!(!accepts_guarded(&[DOWN[0], UP[1], UP[2]], &[5]));
    }

    #[test]
    fn rejects_altered_guards() {
        let guards: [(&[u32], &[u32]); 6] = [
            (&[0x01a4_7bb3, 0x003b_ebb3, 0x008b_a583], &[]),
            (&[0x0024_1b93, 0x002b_db93, 0x003b_ebb3, 0x003b_c583], &[]),
            (&DOWN, &[4]),
            (&UP, &[5]),
            (&FULL, &[5, 4, 5]),
            (&JUMP, &[6]),
        ];
        for (guard, exits) in guards {
            let branches = guard
                .iter()
                .filter(|&word| word & OPCODE_MASK == BRANCH)
                .count();
            assert_eq!(branches, exits.len());
            let words = guarded_program(guard, exits);
            let mut run_starts = vec![0; words.len()];
            run_starts[0] = 1;
            run_starts[guard.len()] = 1;
            assert!(accepts(&words, &run_starts));
            for index in 0..guard.len() {
                // Any instruction replaced by a nop, except a protected access: once that is gone,
                // its guard is ordinary code.
                if !exits.is_empty() || index.checked_add(1) != Some(guard.len()) {
                    let mut altered = words.clone();
                    altered[index] = NOP;
                    assert!(!accepts(&altered, &run_starts), "{guard:x?} at {index}");
                }
                // A jump into the middle of the guard.
                if index > 0 {
                    let mut entered = run_starts.clone();
                    entered[index] = 1;
                    assert!(!accepts(&words, &entered), "{guard:x?} at {index}");
                }
            }
            // A branch to the wrong exit.
            for index in 0..exits.len() {
                let mut wrong = exits.to_vec();
                wrong[index] = 3;
                assert!(!accepts_guarded(guard, &wrong));
            }
        }
    }

    #[test]
    fn accepts_start_up_only_at_the_entry() {
        assert!(accepts_guarded(&START_UP, &[]));
        let [a, b, c, d] = START_UP;
        assert!(!accepts_guarded(&[NOP, a, b, c, d], &[]));
    }
}
