//! The checker: accepts a program only if its loaded image follows the rules, v1.
//!
//! Covers layout (rule 1), instructions (2), exits (3), run starts (4), runs (6) and direct
//! targets (7). Counters, guards and gas (5, 8 to 12) are not checked yet, so for now a branch to
//! an exit is rejected.

use anyhow::{Context as _, Result};
use elf::{ElfBytes, abi, endian::LittleEndian};

use crate::{
    layout::{CODE, DATA, MAX_LOADED, MAX_SEGMENTS, PAGE_SIZE, RUN_STARTS},
    riscv::{BRANCH, ECALL, JAL, JALR, OPCODE_MASK, imm_b, imm_j, is_allowed, rd},
};

/// `li a0, 0`. The status goes in the top 12 bits.
const LI_A0: u32 = 0x0000_0513;
/// `li t0, 8`, the number of the `lez_end` call.
const LI_T0_LEZ_END: u32 = 0x0080_0293;
/// Exit status of the code that replaces `unimp`.
pub const TRAP: u32 = 7;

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
                Some(li >> 20_u32).filter(|status| (3..=TRAP).contains(status))
            }
            _ => None,
        }
    }
}

/// The instructions that end a run with `status`.
pub const fn exit_code(status: u32) -> [u32; 3] {
    [LI_A0 | (status << 20_u32), LI_T0_LEZ_END, ECALL]
}

/// Rules 2, 3, 4, 6 and 7.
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
    let mut exit_words = 0_u32;
    for (addr, &word) in (CODE.start..).step_by(4).zip(words) {
        if code.exit(addr).is_some() {
            exit_words = 3;
        }
        if exit_words > 0 {
            anyhow::ensure!(
                !code.is_run_start(addr),
                "run start inside an exit at {addr:#x}"
            );
            exit_words = exit_words.saturating_sub(1);
            in_run = false;
            falls_through = false;
            continue;
        }

        anyhow::ensure!(
            is_allowed(word),
            "instruction {word:#010x} at {addr:#x} is not allowed"
        );
        in_run |= code.is_run_start(addr);
        anyhow::ensure!(in_run, "instruction at {addr:#x} is in no run");

        let opcode = word & OPCODE_MASK;
        match opcode {
            BRANCH => {
                let target = addr.wrapping_add(imm_b(word));
                anyhow::ensure!(
                    code.is_run_start(target),
                    "branch at {addr:#x} to {target:#x}, which is not a run start"
                );
            }
            JAL => {
                let target = addr.wrapping_add(imm_j(word));
                anyhow::ensure!(
                    code.is_run_start(target) || (rd(word) == 0 && code.exit(target) == Some(TRAP)),
                    "jal at {addr:#x} to {target:#x}, which is neither a run start nor a trap exit"
                );
            }
            _ => {}
        }
        in_run = !matches!(opcode, BRANCH | JAL | JALR);
        falls_through = !matches!(opcode, JAL | JALR);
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
    use crate::riscv::{NOP, UNIMP, set_b, set_j};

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
}
