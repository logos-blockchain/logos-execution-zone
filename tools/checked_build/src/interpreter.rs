//! A small RV32IM machine for tests. It starts a checked program the way our kernel will, and
//! faults on anything the rules promise never happens.

use std::collections::HashMap;

use crate::{
    guards::{GP, S10, SP, TP},
    layout::{CODE, DATA, RUN_STARTS, STACK_TOP},
    riscv::{
        AUIPC, Access, BRANCH, JAL, JALR, LOAD, LUI, OP, OP_IMM, OPCODE_MASK, STORE, imm_b, imm_i,
        imm_j, imm_u, is_allowed, rd, rs1, rs2,
    },
};

/// How far outside the data window a guarded access can reach: the largest offset.
const REACH: u32 = 0x800;

/// How a run ended.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The `lez_end` call of an exit, with its status.
    Exit(u32),
    /// Any other kernel call. Our kernel serves it or ends the run, and keeps every pointer it is
    /// given inside the data window.
    KernelCall,
    /// Something risc0 cannot prove, or that a checked program never does.
    Fault(String),
}

pub struct Machine<'image> {
    code: &'image [u32],
    run_starts: &'image [u8],
    regs: [u32; 32],
    pc: u32,
    /// The data bytes that were written. The rest is zero.
    memory: HashMap<u32, u8>,
    steps: u64,
}

impl<'image> Machine<'image> {
    /// A machine about to run the instruction at `start` with `gas` left, its registers set as
    /// our kernel sets them.
    pub fn new(code: &'image [u32], run_starts: &'image [u8], start: u32, gas: u32) -> Self {
        let mut machine = Self {
            code,
            run_starts,
            regs: [0; 32],
            pc: start,
            memory: HashMap::new(),
            steps: 0,
        };
        machine.set_reg(GP, DATA.start);
        machine.set_reg(S10, DATA.end.wrapping_sub(DATA.start).wrapping_sub(4));
        machine.set_reg(TP, gas);
        machine.set_reg(SP, STACK_TOP);
        machine
    }

    pub fn reg(&self, index: u32) -> u32 {
        usize::try_from(index)
            .ok()
            .and_then(|slot| self.regs.get(slot))
            .copied()
            .unwrap_or(0)
    }

    fn set_reg(&mut self, index: u32, value: u32) {
        if index != 0
            && let Some(reg) = usize::try_from(index)
                .ok()
                .and_then(|slot| self.regs.get_mut(slot))
        {
            *reg = value;
        }
    }

    /// Reads `size` bytes of data, or one byte of the run-start table.
    pub fn read(&self, addr: u32, size: u32) -> Result<u32, String> {
        if size == 1
            && let Some(slot) = addr.checked_sub(RUN_STARTS.start)
            && RUN_STARTS.contains(&addr)
        {
            let byte = usize::try_from(slot)
                .ok()
                .and_then(|index| self.run_starts.get(index));
            return Ok(byte.copied().map_or(0, u32::from));
        }
        Self::check_access(addr, size)?;
        Ok((0..size).rev().fold(0, |value, index| {
            let byte = self.memory.get(&addr.wrapping_add(index)).copied();
            (value << 8_u32) | byte.map_or(0, u32::from)
        }))
    }

    fn write(&mut self, addr: u32, size: u32, value: u32) -> Result<(), String> {
        Self::check_access(addr, size)?;
        for (index, byte) in (0..size).zip(value.to_le_bytes()) {
            self.memory.insert(addr.wrapping_add(index), byte);
        }
        Ok(())
    }

    /// Guards and stack checks keep every access aligned and within reach of the data window.
    fn check_access(addr: u32, size: u32) -> Result<(), String> {
        let end = addr.checked_add(size);
        if addr.is_multiple_of(size)
            && addr >= DATA.start.wrapping_sub(REACH)
            && end.is_some_and(|end| end <= DATA.end.wrapping_add(REACH))
        {
            Ok(())
        } else {
            Err(format!("access of {size} bytes at {addr:#x}"))
        }
    }

    /// Executes one instruction. Returns how the run ended, if it did.
    fn step(&mut self) -> Result<Option<End>, String> {
        let pc = self.pc;
        let word = pc
            .checked_sub(CODE.start)
            .filter(|offset| offset.is_multiple_of(4))
            .and_then(|offset| usize::try_from(offset >> 2_u32).ok())
            .and_then(|slot| self.code.get(slot))
            .copied()
            .ok_or_else(|| format!("pc {pc:#x} is not in the code"))?;
        if !is_allowed(word) {
            return Err(format!("illegal instruction {word:#010x} at {pc:#x}"));
        }

        let left = self.reg(rs1(word));
        let right = self.reg(rs2(word));
        let funct3 = (word >> 12_u32) & 7;
        let funct7 = word >> 25_u32;
        let mut next = pc.wrapping_add(4);
        let value = match word & OPCODE_MASK {
            // Only the stand-in start-up code loads tp. Our kernel sets the gas once, so a jump
            // back to the entry must not refill it.
            LUI if rd(word) == TP => None,
            LUI => Some(imm_u(word)),
            AUIPC => Some(pc.wrapping_add(imm_u(word))),
            JAL => {
                next = pc.wrapping_add(imm_j(word));
                Some(pc.wrapping_add(4))
            }
            JALR => {
                next = left.wrapping_add(imm_i(word)) & !1;
                Some(pc.wrapping_add(4))
            }
            BRANCH => {
                let taken = match funct3 {
                    0 => left == right,
                    1 => left != right,
                    4 => left.cast_signed() < right.cast_signed(),
                    5 => left.cast_signed() >= right.cast_signed(),
                    6 => left < right,
                    _ => left >= right,
                };
                if taken {
                    next = pc.wrapping_add(imm_b(word));
                }
                None
            }
            LOAD | STORE => {
                let access = Access::decode(word).ok_or("not a load or store")?;
                let addr = left.wrapping_add(access.offset);
                if word & OPCODE_MASK == STORE {
                    self.write(addr, access.size, right)?;
                    None
                } else {
                    let raw = self.read(addr, access.size)?;
                    // lb and lh extend the sign.
                    let unused = 32_u32.wrapping_sub(access.size.wrapping_mul(8));
                    Some(if funct3 < 2 {
                        raw.wrapping_shl(unused)
                            .cast_signed()
                            .wrapping_shr(unused)
                            .cast_unsigned()
                    } else {
                        raw
                    })
                }
            }
            OP_IMM => Some(alu(
                funct3,
                funct3 == 5 && funct7 == 0x20,
                left,
                imm_i(word),
            )),
            OP if funct7 == 1 => Some(muldiv(funct3, left, right)),
            OP => Some(alu(funct3, funct7 == 0x20, left, right)),
            // ecall, with the call number in t0 and the status in a0.
            _ => {
                return Ok(Some(match (self.reg(5), self.reg(10)) {
                    (8, status @ 3..=7) => End::Exit(status),
                    _ => End::KernelCall,
                }));
            }
        };
        if let Some(result) = value {
            self.set_reg(rd(word), result);
        }
        self.pc = next;
        Ok(None)
    }

    /// Runs until the program ends. Not ending within `max_steps` is a fault.
    pub fn run(&mut self, max_steps: u64) -> End {
        while self.steps < max_steps {
            self.steps = self.steps.saturating_add(1);
            match self.step() {
                Ok(None) => {}
                Ok(Some(end)) => return end,
                Err(fault) => return End::Fault(fault),
            }
        }
        End::Fault(format!("no end after {max_steps} instructions"))
    }
}

/// Arithmetic of the base instruction set. `alt` selects `sub` and `sra`.
fn alu(funct3: u32, alt: bool, left: u32, right: u32) -> u32 {
    match funct3 {
        0 if alt => left.wrapping_sub(right),
        0 => left.wrapping_add(right),
        1 => left.wrapping_shl(right),
        2 => u32::from(left.cast_signed() < right.cast_signed()),
        3 => u32::from(left < right),
        4 => left ^ right,
        5 if alt => left.cast_signed().wrapping_shr(right).cast_unsigned(),
        5 => left.wrapping_shr(right),
        6 => left | right,
        _ => left & right,
    }
}

/// Multiplication and division. Dividing by zero is defined, not a fault.
fn muldiv(funct3: u32, left: u32, right: u32) -> u32 {
    let signed_left = i64::from(left.cast_signed());
    let signed_right = i64::from(right.cast_signed());
    let high = |product: i64| {
        let bytes = product.to_le_bytes();
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    };
    match funct3 {
        0 => left.wrapping_mul(right),
        1 => high(signed_left.wrapping_mul(signed_right)),
        2 => high(signed_left.wrapping_mul(i64::from(right))),
        3 => high(i64::from(left).wrapping_mul(i64::from(right))),
        4 if right == 0 => u32::MAX,
        // Only the smallest number divided by -1 overflows: it stays as it is.
        4 => left
            .cast_signed()
            .checked_div(right.cast_signed())
            .map_or(left, i32::cast_unsigned),
        5 => left.checked_div(right).unwrap_or(u32::MAX),
        6 if right == 0 => left,
        6 => left
            .cast_signed()
            .checked_rem(right.cast_signed())
            .map_or(0, i32::cast_unsigned),
        _ => left.checked_rem(right).unwrap_or(left),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use anyhow::Result;

    use super::*;
    use crate::{
        check::{START_UP, check_code},
        guards::{BAD_JUMP, BAD_STACK, OUT_OF_GAS, STACK_OVERFLOW, TRAP},
        layout::{GLOBALS, STACK_BOTTOM},
        rewrite::{Code, rewrite},
        riscv::{ECALL, NOP, UNIMP, set_b, set_i, set_j, set_s},
    };

    /// Changes of `sp` to try: by multiples of 16 both ways, by 8 and by nothing.
    const FRAMES: [u32; 8] = [0xffff_fff0, 16, 0xffff_ffe0, 48, 0xffff_f800, 2032, 8, 0];
    /// Offsets of loads and stores to try.
    const OFFSETS: [u32; 10] = [0, 1, 2, 3, 4, 8, 12, 0xffff_fffc, 0x7ff, 0xffff_f800];
    const OLD: u32 = 0x0020_0800;
    const OLD_DATA: u32 = 0x0021_d000;
    /// risc0's start-up code, which the build tool replaces.
    const OLD_START_UP: [u32; 5] = [0x197, 0x0001_8193, 0x117, 0x0001_0113, 0x0001_2103];
    /// Registers of generated code: `x0`, `ra`, `sp` and some the compiler uses freely.
    const REGS: [u32; 10] = [0, 1, 2, 5, 8, 10, 11, 12, 13, 28];
    /// Upper halves of addresses worth aiming at: code, table, window, stack top and kernel.
    const UPPER: [u32; 6] = [
        0x2000_0000,
        0x3000_0000,
        0x4000_0000,
        0x4010_0000,
        0x7fff_f000,
        0xc000_0000,
    ];

    /// A xorshift generator, so that a failure can be repeated from its seed.
    struct Rng(u32);

    impl Rng {
        const fn draw(&mut self) -> u32 {
            self.0 ^= self.0 << 13_u32;
            self.0 ^= self.0 >> 17_u32;
            self.0 ^= self.0 << 5_u32;
            self.0
        }

        fn below(&mut self, bound: u32) -> u32 {
            self.draw().checked_rem(bound).unwrap_or(0)
        }

        fn pick(&mut self, choices: &[u32]) -> u32 {
            let index = usize::try_from(self.below(u32::try_from(choices.len()).unwrap())).unwrap();
            choices[index]
        }
    }

    const fn fields(opcode: u32, dest: u32, funct3: u32, src1: u32, src2: u32, funct7: u32) -> u32 {
        opcode
            | (dest << 7_u32)
            | (funct3 << 12_u32)
            | (src1 << 15_u32)
            | (src2 << 20_u32)
            | (funct7 << 25_u32)
    }

    /// A random instruction the build tool accepts. `offset` leads to another instruction.
    fn instruction(rng: &mut Rng, offset: u32) -> u32 {
        let dest = rng.pick(&REGS);
        let src1 = rng.pick(&REGS);
        let src2 = rng.pick(&REGS);
        let funct3 = rng.below(8);
        match rng.below(20) {
            0..=3 => {
                let funct7 = match (rng.below(3), funct3) {
                    (0, _) => 1,
                    (1, 0 | 5) => 0x20,
                    _ => 0,
                };
                fields(OP, dest, funct3, src1, src2, funct7)
            }
            4..=6 => {
                let imm = match funct3 {
                    1 => rng.below(32),
                    5 => rng.below(32) | rng.pick(&[0, 0x400]),
                    _ => rng.draw(),
                };
                set_i(fields(OP_IMM, dest, funct3, src1, 0, 0), imm)
            }
            7 => fields(LUI, dest, 0, 0, 0, 0) | rng.pick(&UPPER),
            8..=10 => {
                // The build tool refuses a load into sp.
                let loaded = if dest == SP { 10 } else { dest };
                let size = rng.pick(&[0, 1, 2, 4, 5]);
                set_i(fields(LOAD, loaded, size, src1, 0, 0), rng.pick(&OFFSETS))
            }
            11..=13 => set_s(
                fields(STORE, 0, rng.below(3), src1, src2, 0),
                rng.pick(&OFFSETS),
            ),
            14 | 15 => {
                let condition = rng.pick(&[0, 1, 4, 5, 6, 7]);
                set_b(fields(BRANCH, 0, condition, src1, src2, 0), offset)
            }
            16 => set_j(fields(JAL, rng.below(2), 0, 0, 0, 0), offset),
            17 => set_i(
                fields(JALR, rng.below(2), 0, src1, 0, 0),
                rng.pick(&[0, 0, 4, 8]),
            ),
            18 => set_i(fields(OP_IMM, SP, 0, SP, 0, 0), rng.pick(&FRAMES)),
            _ => rng.pick(&[ECALL, UNIMP, NOP, NOP]),
        }
    }

    /// Builds `body`, which follows risc0's start-up code, into checked code and its run-start
    /// table.
    fn build(body: &[u32]) -> Result<(Vec<u32>, Vec<u8>)> {
        let code = Code {
            base: OLD,
            words: OLD_START_UP.iter().chain(body).copied().collect(),
            entry: OLD,
            absolute: BTreeMap::new(),
            pointers: BTreeSet::new(),
            data: OLD_DATA..=OLD_DATA.wrapping_add(0x100),
            data_shift: GLOBALS.wrapping_sub(OLD_DATA),
        };
        let rewritten = rewrite(&code, CODE.start, false)?;
        let table = (CODE.start..)
            .step_by(4)
            .zip(&rewritten.words)
            .map(|(addr, _)| u8::from(rewritten.run_starts.contains(&addr)))
            .collect();
        Ok((rewritten.words, table))
    }

    /// Runs code from its entry's counter with `gas`, as our kernel will: the start-up code
    /// before the counter only stands in for the kernel. No run takes more than 12 instructions
    /// per unit of gas.
    fn run<'image>(words: &'image [u32], table: &'image [u8], gas: u32) -> (End, Machine<'image>) {
        let start = CODE
            .start
            .wrapping_add(u32::try_from(START_UP.len()).unwrap().wrapping_mul(4));
        let mut machine = Machine::new(words, table, start, gas);
        let end = machine.run(u64::from(gas).saturating_mul(12).saturating_add(64));
        (end, machine)
    }

    /// Builds and runs `body` with plenty of gas. Returns how it ended and the gas it used.
    fn ends(body: &[u32]) -> (End, u32) {
        let gas = 1_000_000;
        let (words, table) = build(body).unwrap();
        assert!(check_code(&words, &table, CODE.start).is_ok());
        let (end, machine) = run(&words, &table, gas);
        (end, gas.wrapping_sub(machine.reg(TP)))
    }

    /// What must hold for any code the checker accepts, whatever it does.
    fn assert_sound(words: &[u32], table: &[u8], what: &str) {
        let (end, machine) = run(words, table, 300);
        assert_ended_well(&end, &machine, what);

        // The rules hold by induction over run starts, so each must be safe to enter with any
        // values in the registers a program may write.
        let mut rng = Rng(words
            .iter()
            .fold(1_u32, |seed, word| seed.rotate_left(5) ^ word)
            | 1);
        let frames = STACK_TOP.wrapping_sub(STACK_BOTTOM) >> 4_u32;
        for (addr, _) in (CODE.start..)
            .step_by(4)
            .zip(table)
            .filter(|&(_, &starts)| starts == 1)
        {
            let mut entered = Machine::new(words, table, addr, 300);
            for reg in (1..32).filter(|reg| ![GP, S10, TP, SP].contains(reg)) {
                let near = rng.pick(&UPPER).wrapping_add(rng.below(64));
                entered.set_reg(reg, if rng.below(2) == 0 { near } else { rng.draw() });
            }
            let frame = rng.below(frames.wrapping_add(1)) << 4_u32;
            entered.set_reg(SP, STACK_BOTTOM.wrapping_add(frame));
            let entered_end = entered.run(300 * 12 + 64);
            assert_ended_well(&entered_end, &entered, &format!("{what}, from {addr:#x}"));
        }
    }

    fn assert_ended_well(end: &End, machine: &Machine, what: &str) {
        assert!(!matches!(end, End::Fault(_)), "{what}: {end:?}");
        assert_eq!(machine.reg(GP), DATA.start, "{what}");
        assert_eq!(machine.reg(S10), 0x3fff_fffc, "{what}");
        // A counter that fails has charged at most 2048 too much.
        assert!(machine.reg(TP).cast_signed() >= -2048_i32, "{what}");
    }

    #[test]
    fn counts_gas_and_runs_out_of_it() {
        // addi a0, x0, 5; loop: addi a0, a0, -1; bnez a0, loop; unimp
        let body = [0x0050_0513, 0xfff5_0513, 0xfe05_1ee3, UNIMP];
        // One instruction, five turns of two, and the jump that replaces unimp.
        assert_eq!(ends(&body), (End::Exit(TRAP), 12));

        // Gas for the first instruction and two and a half turns: the third turn's counter fails.
        let (words, table) = build(&body).unwrap();
        let (end, machine) = run(&words, &table, 6);
        assert_eq!(end, End::Exit(OUT_OF_GAS));
        assert_eq!(machine.reg(10), 3);
        assert_eq!(machine.reg(TP).cast_signed(), -1_i32);
    }

    #[test]
    fn stack_and_jump_guards_end_the_run() {
        // nop; f: addi sp, sp, -16; sw ra, 12(sp); jal ra, f; unimp
        let recursion = [NOP, 0xff01_0113, 0x0011_2623, 0xff9f_f0ef, UNIMP];
        // One instruction, then three per call: 65280 calls fit in the 1020 KB of stack, and the
        // next one fails its check.
        assert_eq!(ends(&recursion), (End::Exit(STACK_OVERFLOW), 195_844));
        // nop; loop: addi sp, sp, 16; j loop
        assert_eq!(
            ends(&[NOP, 0x0101_0113, 0xffdf_f06f]).0,
            End::Exit(BAD_STACK)
        );
        // addi ra, x0, 4; jalr x0, 0(ra): not a run start.
        assert_eq!(ends(&[0x0040_0093, 0x0000_8067]).0, End::Exit(BAD_JUMP));
        // jal ra, g; unimp; g: jalr x0, 0(ra): a return goes through.
        assert_eq!(
            ends(&[0x0080_00ef, UNIMP, 0x0000_8067]),
            (End::Exit(TRAP), 3)
        );
    }

    #[test]
    fn full_stack_check_keeps_sp_aligned() {
        // addi t0, x0, 32; sub sp, sp, t0; addi t0, x0, 8; sub sp, sp, t0; unimp
        let body = [0x0200_0293, 0x4051_0133, 0x0080_0293, 0x4051_0133, UNIMP];
        let (words, table) = build(&body).unwrap();
        let (end, machine) = run(&words, &table, 100);
        assert_eq!(end, End::Exit(BAD_STACK));
        assert_eq!(machine.reg(SP), STACK_TOP.wrapping_sub(32));
    }

    #[test]
    fn wild_stores_land_in_the_data_window() {
        let body = [
            0xc000_0537, // lui a0, 0xc0000: kernel memory
            0x00a5_2023, // sw a0, 0(a0)
            0x2000_05b7, // lui a1, 0x20000: the code
            0x05a0_0613, // addi a2, x0, 0x5a
            0x00c5_80a3, // sb a2, 1(a1)
            0x00c5_91a3, // sh a2, 3(a1), misaligned
            UNIMP,
        ];
        let (words, table) = build(&body).unwrap();
        let (end, machine) = run(&words, &table, 100);
        assert_eq!(end, End::Exit(TRAP));
        assert_eq!(machine.read(0x4000_0000, 4), Ok(0xc000_0000));
        // The byte at +1, and the 2-byte store rounded down to +2.
        assert_eq!(machine.read(0x6000_0000, 4), Ok(0x005a_5a00));
    }

    /// Random programs through the build tool, then the same code with one bit of an instruction
    /// or one table byte changed. Whatever the checker accepts must run without a fault.
    #[test]
    fn accepted_code_never_faults() {
        let count = 24_u32;
        let mut accepted_mutants = 0_u32;
        for seed in 1..=200_u32 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9));
            // The first instruction is in the entry's run. The last one ends the code.
            let mut body = vec![NOP];
            for index in 1..count {
                let target = rng.below(count).wrapping_add(1);
                let offset = target.wrapping_sub(index).wrapping_mul(4);
                body.push(instruction(&mut rng, offset));
            }
            body.push(UNIMP);

            let built = build(&body);
            assert!(built.is_ok(), "seed {seed}: {:?}", built.as_ref().err());
            let (words, table) = built.unwrap();
            let verdict = check_code(&words, &table, CODE.start);
            assert!(verdict.is_ok(), "seed {seed}: {verdict:?}");
            assert_sound(&words, &table, &format!("seed {seed}"));

            for mutant in 0..40_u32 {
                let mut changed_words = words.clone();
                let mut changed_table = table.clone();
                let slot = usize::try_from(rng.below(u32::try_from(words.len()).unwrap())).unwrap();
                if rng.below(4) == 0 {
                    changed_table[slot] ^= 1;
                } else {
                    changed_words[slot] ^= 1_u32.wrapping_shl(rng.below(32));
                }
                if check_code(&changed_words, &changed_table, CODE.start).is_ok() {
                    accepted_mutants = accepted_mutants.saturating_add(1);
                    let what = format!("seed {seed}, mutant {mutant}");
                    assert_sound(&changed_words, &changed_table, &what);
                }
            }
        }
        // Some changes are harmless, such as another register in ordinary code.
        assert!(accepted_mutants > 0);
    }
}
