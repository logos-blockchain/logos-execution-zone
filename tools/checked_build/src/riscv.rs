//! RV32IM encoding: opcodes, immediates and the instructions risc0 decodes.
//!
//! Opcodes and instruction formats follow the RISC-V unprivileged ISA manual, chapter "RV32/64G
//! Instruction Set Listings". An opcode constant is the low 7 bits of an instruction; the other
//! bits hold registers (`rd` is written, `rs1` and `rs2` are read), the exact operation and an
//! immediate.

/// "Add upper immediate to pc": `rd = pc + (imm << 12)`. The instruction after it adds the low 12
/// bits, so the pair reaches any address relative to itself.
pub const AUIPC: u32 = 0x17;
/// Conditional branches: `beq`, `bne`, `blt`, `bge`, `bltu` and `bgeu`. Bits 12 to 14 tell them
/// apart, and flipping bit 12 gives the opposite condition.
pub const BRANCH: u32 = 0x63;
/// A branch holds a signed 13-bit byte offset: 4 KB backwards, two bytes less forwards.
pub const BRANCH_REACH: u32 = 0x1000;
/// The system call into the kernel, a whole instruction.
pub const ECALL: u32 = 0x0000_0073;
/// "Jump and link": jumps to `pc + offset` and puts the return address in `rd`. With `rd = x0` it
/// is a plain jump.
pub const JAL: u32 = 0x6f;
/// "Jump and link register": like [`JAL`], but jumps to `rs1 + imm`. Used for returns, calls
/// through pointers, and calls through an [`AUIPC`] pair.
pub const JALR: u32 = 0x67;
/// A `jal` holds a signed 21-bit byte offset: 1 MB backwards, two bytes less forwards.
pub const JAL_REACH: u32 = 0x0010_0000;
/// Loads from `rs1 + imm`: `lb`, `lh`, `lw`, `lbu` and `lhu`.
pub const LOAD: u32 = 0x03;
/// "Load upper immediate": `rd = imm << 12`. A later instruction adds the low 12 bits to complete
/// an absolute address.
pub const LUI: u32 = 0x37;
/// The whole instruction `addi x0, x0, 0`, the standard `nop`. Every field but the opcode is zero,
/// so it equals [`OP_IMM`].
pub const NOP: u32 = 0x13;
/// Arithmetic on two registers: `add`, `sub`, `mul`, `div` and so on.
pub const OP: u32 = 0x33;
/// The low 7 bits of an instruction are its opcode.
pub const OPCODE_MASK: u32 = 0x7f;
/// Arithmetic on a register and a 12-bit immediate: `addi`, `andi`, `slli` and so on.
pub const OP_IMM: u32 = 0x13;
/// Stores to `rs1 + imm`: `sb`, `sh` and `sw`.
pub const STORE: u32 = 0x23;
/// The illegal instruction Rust emits for `abort()` and unreachable code, a whole instruction.
pub const UNIMP: u32 = 0xc000_1073;

/// A load or store.
pub struct Access {
    pub base: u32,
    pub offset: u32,
    /// In bytes: 1, 2 or 4.
    pub size: u32,
}

impl Access {
    pub const fn decode(word: u32) -> Option<Self> {
        let offset = match word & OPCODE_MASK {
            LOAD => imm_i(word),
            STORE => imm_s(word),
            _ => return None,
        };
        // The low two bits of funct3 are the size, bit 2 marks a load without sign extension.
        Some(Self {
            base: rs1(word),
            offset,
            size: 1 << ((word >> 12_u32) & 3),
        })
    }

    pub const fn is_aligned(&self) -> bool {
        self.offset.is_multiple_of(self.size)
    }
}

/// Whether risc0 decodes this word and it is the standard encoding of its instruction. `ecall` is
/// the only system instruction allowed.
pub const fn is_allowed(word: u32) -> bool {
    let funct3 = (word >> 12_u32) & 7;
    let funct7 = word >> 25_u32;
    match word & OPCODE_MASK {
        LUI | AUIPC | JAL => true,
        JALR => funct3 == 0,
        LOAD => matches!(funct3, 0 | 1 | 2 | 4 | 5),
        STORE => matches!(funct3, 0..=2),
        BRANCH => !matches!(funct3, 2 | 3),
        OP_IMM => match funct3 {
            1 => funct7 == 0,
            5 => matches!(funct7, 0 | 0x20),
            _ => true,
        },
        OP => matches!((funct7, funct3), (0 | 1, _) | (0x20, 0 | 5)),
        _ => word == ECALL,
    }
}

/// The register an instruction writes, for the formats that have one.
pub const fn rd(word: u32) -> u32 {
    (word >> 7_u32) & 0x1f
}

pub const fn rs1(word: u32) -> u32 {
    (word >> 15_u32) & 0x1f
}

pub const fn rs2(word: u32) -> u32 {
    (word >> 20_u32) & 0x1f
}

/// Registers an instruction names, as `[rd, rs1, rs2]`.
pub const fn registers(word: u32) -> [Option<u32>; 3] {
    match word & OPCODE_MASK {
        LUI | AUIPC | JAL => [Some(rd(word)), None, None],
        JALR | LOAD | OP_IMM => [Some(rd(word)), Some(rs1(word)), None],
        BRANCH | STORE => [None, Some(rs1(word)), Some(rs2(word))],
        OP => [Some(rd(word)), Some(rs1(word)), Some(rs2(word))],
        _ => [None; 3],
    }
}

/// Whether a signed `offset` is within `reach` bytes.
pub const fn fits(offset: u32, reach: u32) -> bool {
    offset.wrapping_add(reach) < reach.wrapping_mul(2)
}

pub const fn imm_b(word: u32) -> u32 {
    ((word.cast_signed() >> 31_u32) << 12_u32).cast_unsigned()
        | (((word >> 7_u32) & 1) << 11_u32)
        | (((word >> 25_u32) & 0x3f) << 5_u32)
        | (((word >> 8_u32) & 0xf) << 1_u32)
}

pub const fn imm_i(word: u32) -> u32 {
    (word.cast_signed() >> 20_u32).cast_unsigned()
}

pub const fn imm_j(word: u32) -> u32 {
    ((word.cast_signed() >> 31_u32) << 20_u32).cast_unsigned()
        | (word & 0x000f_f000)
        | (((word >> 20_u32) & 1) << 11_u32)
        | (((word >> 21_u32) & 0x3ff) << 1_u32)
}

pub const fn imm_s(word: u32) -> u32 {
    (((word.cast_signed() >> 25_u32) << 5_u32).cast_unsigned()) | rd(word)
}

pub const fn imm_u(word: u32) -> u32 {
    word & 0xffff_f000
}

pub const fn set_b(word: u32, offset: u32) -> u32 {
    (word & 0x01ff_f07f)
        | (((offset >> 12_u32) & 1) << 31_u32)
        | (((offset >> 5_u32) & 0x3f) << 25_u32)
        | (((offset >> 1_u32) & 0xf) << 8_u32)
        | (((offset >> 11_u32) & 1) << 7_u32)
}

/// Sets the low 12 bits of `value`.
pub const fn set_i(word: u32, value: u32) -> u32 {
    (word & 0x000f_ffff) | ((value & 0xfff) << 20_u32)
}

pub const fn set_j(word: u32, offset: u32) -> u32 {
    (word & 0xfff)
        | (((offset >> 20_u32) & 1) << 31_u32)
        | (((offset >> 1_u32) & 0x3ff) << 21_u32)
        | (((offset >> 11_u32) & 1) << 20_u32)
        | (offset & 0x000f_f000)
}

pub const fn set_rd(word: u32, reg: u32) -> u32 {
    (word & 0xffff_f07f) | (reg << 7_u32)
}

pub const fn set_rs1(word: u32, reg: u32) -> u32 {
    (word & 0xfff0_7fff) | (reg << 15_u32)
}

/// Sets the low 12 bits of `value`.
pub const fn set_s(word: u32, value: u32) -> u32 {
    (word & 0x01ff_f07f) | (((value >> 5_u32) & 0x7f) << 25_u32) | ((value & 0x1f) << 7_u32)
}

/// Sets the high 20 bits of `value`, rounded so that a sign-extended low part completes it.
pub const fn set_u(word: u32, value: u32) -> u32 {
    (word & 0xfff) | (value.wrapping_add(0x800) & 0xffff_f000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_standard_encodings_are_allowed() {
        // and s7, s0, s10; mul a0, a0, a1; srai a0, a0, 1
        for word in [0x01a4_7bb3, 0x02b5_0533, 0x4015_5513, ECALL, NOP] {
            assert!(is_allowed(word), "{word:#010x}");
        }
        // zero, unimp, ebreak, mret, fence, csrrw, jalr with funct3 1, slli with funct7 1
        for word in [
            0,
            UNIMP,
            0x0010_0073,
            0x3020_0073,
            0x0ff0_000f,
            0xc00c_1bf3,
            0x0000_9067,
            0x0205_1513,
        ] {
            assert!(!is_allowed(word), "{word:#010x}");
        }
    }

    #[test]
    fn decodes_loads_and_stores() {
        // lhu a1, 6(s0); sw a1, 2(s0); sb a1, -1(s0)
        for (word, offset, size) in [
            (0x0064_5583, 6, 2),
            (0x00b4_2123, 2, 4),
            (0xfeb4_0fa3, u32::MAX, 1),
        ] {
            let access = Access::decode(word).unwrap();
            assert_eq!((access.base, access.offset, access.size), (8, offset, size));
        }
        assert!(Access::decode(NOP).is_none());
    }
}
