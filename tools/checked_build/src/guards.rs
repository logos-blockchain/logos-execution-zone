//! The guards and exits of rules v1. The rewriter emits them and the checker compares against them.
//!
//! Guards use `s7` and `s8` as scratch and rely on `gp` holding the data window's base and `s10`
//! its word mask.

use crate::{
    layout::{CODE, RUN_STARTS, STACK_BOTTOM, STACK_TOP},
    riscv::{ECALL, LUI, set_i, set_rs1, set_u},
};

pub const SP: u32 = 2;
pub const GP: u32 = 3;
pub const TP: u32 = 4;
pub const S7: u32 = 23;
pub const S8: u32 = 24;
pub const S10: u32 = 26;

/// Exit statuses, as our kernel numbers them.
pub const OUT_OF_GAS: u32 = 3;
pub const STACK_OVERFLOW: u32 = 4;
pub const BAD_STACK: u32 = 5;
pub const BAD_JUMP: u32 = 6;
/// Exit of the code that replaces `unimp`.
pub const TRAP: u32 = 7;

/// `li a0, 0`. The status goes in the top 12 bits.
pub const LI_A0: u32 = 0x0000_0513;
/// `li t0, 8`, the number of the `lez_end` call.
pub const LI_T0_LEZ_END: u32 = 0x0080_0293;

/// The most one counter charges: the largest amount an `addi` subtracts.
pub const MAX_RUN_COST: u32 = 2048;
/// `addi tp, tp, 0`.
const ADDI_TP: u32 = 0x0002_0213;

/// `lui s7, 0` and `lui s8, 0`.
pub const LUI_S7: u32 = LUI | (S7 << 7_u32);
const LUI_S8: u32 = LUI | (S8 << 7_u32);
/// `addi s7, x0, 0`.
pub const ADDI_S7: u32 = 0x0000_0b93;
/// `jalr x0, 0(s7)`, the only form of `jalr` allowed besides the one that writes `ra`.
pub const JALR_S7: u32 = 0x000b_8067;

/// One instruction of a guard.
#[derive(Clone, Copy)]
pub struct Step {
    /// The instruction. A branch has offset 0 here.
    pub word: u32,
    /// Status of the exit a branch goes to.
    pub exit: Option<u32>,
}

const fn plain(word: u32) -> Step {
    Step { word, exit: None }
}

const fn exit_if(word: u32, status: u32) -> Step {
    Step {
        word,
        exit: Some(status),
    }
}

/// The instructions that end a run with `status`.
pub const fn exit_code(status: u32) -> [u32; 3] {
    [set_i(LI_A0, status), LI_T0_LEZ_END, ECALL]
}

/// Charges a run's cost when the run starts. The gas left is in `tp`.
pub const fn counter(cost: u32) -> [Step; 2] {
    [
        plain(set_i(ADDI_TP, 0_u32.wrapping_sub(cost))), // addi tp, tp, -cost
        exit_if(0x0002_4063, OUT_OF_GAS),                // bltz tp, out_of_gas
    ]
}

/// Puts `base` in `s7`, forced into the data window and aligned for an access of `size` bytes.
pub fn memory_guard(size: u32, base: u32) -> Vec<Step> {
    let words = match size {
        4 => vec![
            set_rs1(0x01a0_7bb3, base), // and s7, base, s10
            0x003b_ebb3,                // or s7, s7, gp
        ],
        2 => vec![
            set_rs1(0x0020_1b93, base), // slli s7, base, 2
            0x002b_db93,                // srli s7, s7, 2
            0xffeb_fb93,                // andi s7, s7, -2
            0x003b_ebb3,                // or s7, s7, gp
        ],
        _ => vec![
            set_rs1(0x0020_1b93, base), // slli s7, base, 2
            0x002b_db93,                // srli s7, s7, 2
            0x003b_ebb3,                // or s7, s7, gp
        ],
    };
    words.into_iter().map(plain).collect()
}

/// Puts the jump target `base` in `s7` if a run starts there. [`JALR_S7`] follows.
pub const fn jump_guard(base: u32) -> [Step; 9] {
    [
        plain(set_rs1(0x00a0_1b93, base)),      // slli s7, base, 10
        plain(0x00cb_db93),                     // srli s7, s7, 12
        plain(set_u(LUI_S8, RUN_STARTS.start)), // lui s8, RUN_STARTS
        plain(0x017c_0c33),                     // add s8, s8, s7
        plain(0x000c_4c03),                     // lbu s8, 0(s8)
        exit_if(0x000c_0063, BAD_JUMP),         // beqz s8, bad_jump
        plain(0x002b_9b93),                     // slli s7, s7, 2
        plain(set_u(LUI_S8, CODE.start)),       // lui s8, CODE
        plain(0x018b_ebb3),                     // or s7, s7, s8
    ]
}

/// Checks `sp` after `addi sp, sp, change`: the limit it moved towards.
pub const fn stack_check(change: u32) -> [Step; 2] {
    if change.cast_signed() < 0 {
        [
            plain(set_u(LUI_S7, STACK_BOTTOM)),   // lui s7, STACK_BOTTOM
            exit_if(0x0171_6063, STACK_OVERFLOW), // bltu sp, s7, stack_overflow
        ]
    } else {
        [
            plain(set_u(LUI_S7, STACK_TOP)), // lui s7, STACK_TOP
            exit_if(0x002b_e063, BAD_STACK), // bltu s7, sp, bad_stack
        ]
    }
}

/// Checks a new stack pointer in `s7`, then moves it to `sp`.
pub const fn full_stack_check() -> [Step; 7] {
    [
        plain(0x00fb_fc13),                   // andi s8, s7, 15
        exit_if(0x000c_1063, BAD_STACK),      // bnez s8, bad_stack
        plain(set_u(LUI_S8, STACK_BOTTOM)),   // lui s8, STACK_BOTTOM
        exit_if(0x018b_e063, STACK_OVERFLOW), // bltu s7, s8, stack_overflow
        plain(set_u(LUI_S8, STACK_TOP)),      // lui s8, STACK_TOP
        exit_if(0x017c_6063, BAD_STACK),      // bltu s8, s7, bad_stack
        plain(0x000b_8113),                   // mv sp, s7
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference words come from the GNU assembler.
    #[test]
    fn guards_match_the_assembler() {
        let words = |steps: &[Step]| steps.iter().map(|step| step.word).collect::<Vec<_>>();
        assert_eq!(words(&counter(5)), [0xffb2_0213, 0x0002_4063]);
        assert_eq!(words(&counter(MAX_RUN_COST)), [0x8002_0213, 0x0002_4063]);
        assert_eq!(words(&memory_guard(4, 8)), [0x01a4_7bb3, 0x003b_ebb3]);
        assert_eq!(
            words(&memory_guard(2, 8)),
            [0x0024_1b93, 0x002b_db93, 0xffeb_fb93, 0x003b_ebb3]
        );
        assert_eq!(
            words(&memory_guard(1, 8)),
            [0x0024_1b93, 0x002b_db93, 0x003b_ebb3]
        );
        assert_eq!(
            words(&jump_guard(1)),
            [
                0x00a0_9b93,
                0x00cb_db93,
                0x3000_0c37,
                0x017c_0c33,
                0x000c_4c03,
                0x000c_0063,
                0x002b_9b93,
                0x2000_0c37,
                0x018b_ebb3,
            ]
        );
        assert_eq!(
            words(&stack_check(0_u32.wrapping_sub(16))),
            [0x4000_1bb7, 0x0171_6063]
        );
        assert_eq!(words(&stack_check(16)), [0x4010_0bb7, 0x002b_e063]);
        assert_eq!(
            words(&full_stack_check()),
            [
                0x00fb_fc13,
                0x000c_1063,
                0x4000_1c37,
                0x018b_e063,
                0x4010_0c37,
                0x017c_6063,
                0x000b_8113,
            ]
        );
    }
}
