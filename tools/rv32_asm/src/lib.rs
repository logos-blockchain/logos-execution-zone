//! [`rv32!`]: RV32IM instructions written as assembly, for test programs.
//!
//! ```
//! use rv32_asm::rv32;
//!
//! const LOOP: [u32; 3] = rv32![
//!     addi a0, a0, -1;
//!     bnez a0, -4;
//!     .word 0xc000_1073;
//! ];
//! assert_eq!(LOOP, [0xfff5_0513, 0xfe05_1ee3, 0xc000_1073]);
//! ```
//!
//! The syntax is the GNU assembler's, with `;` between instructions, and two differences:
//! - There are no labels. A branch or jump takes its offset in bytes from itself.
//! - `li` only takes what fits one `addi`.
//!
//! An operand that is not a register is a Rust expression of type `i32`, in parentheses if it is
//! only a name: `bnez a0, (OFFSET)`. The offset of `lw a0, 8(sp)` is a literal. An unknown register
//! does not compile. An unknown instruction, or a value that does not fit its field, panics: at
//! compile time in a `const`. One invocation holds up to about a hundred instructions, the
//! compiler's recursion limit.
//!
//! The tests compare every instruction with the GNU assembler's word for it.

/// Register numbers by their assembler names.
#[expect(non_upper_case_globals, reason = "these are the assembler's names")]
#[doc(hidden)]
pub mod reg {
    pub const zero: u32 = 0;
    pub const ra: u32 = 1;
    pub const sp: u32 = 2;
    pub const gp: u32 = 3;
    pub const tp: u32 = 4;
    pub const t0: u32 = 5;
    pub const t1: u32 = 6;
    pub const t2: u32 = 7;
    pub const s0: u32 = 8;
    pub const fp: u32 = 8;
    pub const s1: u32 = 9;
    pub const a0: u32 = 10;
    pub const a1: u32 = 11;
    pub const a2: u32 = 12;
    pub const a3: u32 = 13;
    pub const a4: u32 = 14;
    pub const a5: u32 = 15;
    pub const a6: u32 = 16;
    pub const a7: u32 = 17;
    pub const s2: u32 = 18;
    pub const s3: u32 = 19;
    pub const s4: u32 = 20;
    pub const s5: u32 = 21;
    pub const s6: u32 = 22;
    pub const s7: u32 = 23;
    pub const s8: u32 = 24;
    pub const s9: u32 = 25;
    pub const s10: u32 = 26;
    pub const s11: u32 = 27;
    pub const t3: u32 = 28;
    pub const t4: u32 = 29;
    pub const t5: u32 = 30;
    pub const t6: u32 = 31;
}

/// An array of instruction words from assembly. See the [crate] docs.
#[macro_export]
macro_rules! rv32 {
    (@[$($word:expr,)*]) => { [$($word),*] };
    (@[$($word:expr,)*] ; $($rest:tt)*) => { $crate::rv32!(@[$($word,)*] $($rest)*) };
    (@[$($word:expr,)*] . word $value:expr ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)* $value,] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)* $crate::op0(stringify!($name)),] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident, $offset:literal ($b:ident) ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)*
            $crate::mem(stringify!($name), $crate::reg::$a, $offset, $crate::reg::$b),
        ] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident, $b:ident, $c:ident ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)*
            $crate::rrr(stringify!($name), $crate::reg::$a, $crate::reg::$b, $crate::reg::$c),
        ] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident, $b:ident, $value:expr ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)*
            $crate::rri(stringify!($name), $crate::reg::$a, $crate::reg::$b, $value),
        ] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident, $b:ident ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)*
            $crate::rr(stringify!($name), $crate::reg::$a, $crate::reg::$b),
        ] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident, $value:expr ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)*
            $crate::ri(stringify!($name), $crate::reg::$a, $value),
        ] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $a:ident ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)* $crate::r1(stringify!($name), $crate::reg::$a),] $($rest)*)
    };
    (@[$($word:expr,)*] $name:ident $value:expr ; $($rest:tt)*) => {
        $crate::rv32!(@[$($word,)* $crate::i1(stringify!($name), $value),] $($rest)*)
    };
    (@ $($rest:tt)*) => { compile_error!("rv32!: an instruction it cannot read") };
    ($($all:tt)+) => { $crate::rv32!(@[] $($all)+ ;) };
}

const OP: u32 = 0x33;
const OP_IMM: u32 = 0x13;
const LOAD: u32 = 0x03;
const STORE: u32 = 0x23;
const BRANCH: u32 = 0x63;
const JALR: u32 = 0x67;
const JAL: u32 = 0x6f;
const LUI: u32 = 0x37;
const AUIPC: u32 = 0x17;

/// The fields every format but U and J shares. `funct7` and `rs2` hold the immediate in some.
const fn fields(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    opcode
        | (rd << 7_u32)
        | (funct3 << 12_u32)
        | (rs1 << 15_u32)
        | (rs2 << 20_u32)
        | (funct7 << 25_u32)
}

/// `value` as a field's bits, if it is in `min..=max`.
const fn in_range(value: i32, min: i32, max: i32) -> u32 {
    assert!(
        min <= value && value <= max,
        "an operand does not fit its field"
    );
    value.cast_unsigned()
}

/// An I-type instruction with a signed 12-bit immediate.
const fn i_type(opcode: u32, funct3: u32, rd: u32, rs1: u32, imm: i32) -> u32 {
    fields(opcode, rd, funct3, rs1, 0, 0) | (in_range(imm, -2048, 2047) << 20_u32)
}

const fn store(funct3: u32, rs2: u32, offset: i32, rs1: u32) -> u32 {
    let imm = in_range(offset, -2048, 2047);
    fields(STORE, imm & 0x1f, funct3, rs1, rs2, (imm >> 5_u32) & 0x7f)
}

const fn branch(funct3: u32, rs1: u32, rs2: u32, offset: i32) -> u32 {
    assert!(offset & 1 == 0, "a branch offset is even");
    let imm = in_range(offset, -4096, 4094);
    let low = (((imm >> 1_u32) & 0xf) << 1_u32) | ((imm >> 11_u32) & 1);
    let high = (((imm >> 12_u32) & 1) << 6_u32) | ((imm >> 5_u32) & 0x3f);
    fields(BRANCH, low, funct3, rs1, rs2, high)
}

const fn jal(rd: u32, offset: i32) -> u32 {
    assert!(offset & 1 == 0, "a jump offset is even");
    let imm = in_range(offset, -0x0010_0000, 0x000f_fffe);
    JAL | (rd << 7_u32)
        | (imm & 0x000f_f000)
        | (((imm >> 11_u32) & 1) << 20_u32)
        | (((imm >> 1_u32) & 0x3ff) << 21_u32)
        | (((imm >> 20_u32) & 1) << 31_u32)
}

/// `nop` and the like.
#[doc(hidden)]
#[must_use]
pub const fn op0(name: &str) -> u32 {
    match name.as_bytes() {
        b"nop" => OP_IMM,
        b"ret" => fields(JALR, 0, 0, reg::ra, 0, 0),
        b"ecall" => 0x73,
        b"ebreak" => 0x0010_0073,
        b"unimp" => 0xc000_1073,
        _ => panic!("unknown instruction without operands"),
    }
}

/// `add a0, a1, a2` and the like.
#[doc(hidden)]
#[must_use]
pub const fn rrr(name: &str, rd: u32, rs1: u32, rs2: u32) -> u32 {
    let (funct7, funct3) = match name.as_bytes() {
        b"add" => (0, 0),
        b"sub" => (0x20, 0),
        b"sll" => (0, 1),
        b"slt" => (0, 2),
        b"sltu" => (0, 3),
        b"xor" => (0, 4),
        b"srl" => (0, 5),
        b"sra" => (0x20, 5),
        b"or" => (0, 6),
        b"and" => (0, 7),
        b"mul" => (1, 0),
        b"mulh" => (1, 1),
        b"mulhsu" => (1, 2),
        b"mulhu" => (1, 3),
        b"div" => (1, 4),
        b"divu" => (1, 5),
        b"rem" => (1, 6),
        b"remu" => (1, 7),
        _ => panic!("unknown instruction with three registers"),
    };
    fields(OP, rd, funct3, rs1, rs2, funct7)
}

/// `addi a0, a1, 4`, `slli a0, a1, 4`, `beq a0, a1, 8` and the like.
#[doc(hidden)]
#[must_use]
pub const fn rri(name: &str, first: u32, second: u32, imm: i32) -> u32 {
    match name.as_bytes() {
        b"addi" => i_type(OP_IMM, 0, first, second, imm),
        b"slti" => i_type(OP_IMM, 2, first, second, imm),
        b"sltiu" => i_type(OP_IMM, 3, first, second, imm),
        b"xori" => i_type(OP_IMM, 4, first, second, imm),
        b"ori" => i_type(OP_IMM, 6, first, second, imm),
        b"andi" => i_type(OP_IMM, 7, first, second, imm),
        b"slli" => fields(OP_IMM, first, 1, second, in_range(imm, 0, 31), 0),
        b"srli" => fields(OP_IMM, first, 5, second, in_range(imm, 0, 31), 0),
        b"srai" => fields(OP_IMM, first, 5, second, in_range(imm, 0, 31), 0x20),
        b"beq" => branch(0, first, second, imm),
        b"bne" => branch(1, first, second, imm),
        b"blt" => branch(4, first, second, imm),
        b"bge" => branch(5, first, second, imm),
        b"bltu" => branch(6, first, second, imm),
        b"bgeu" => branch(7, first, second, imm),
        _ => panic!("unknown instruction with two registers and a value"),
    }
}

/// `lw a0, 8(sp)`, `sw a0, 8(sp)` and `jalr ra, 8(a0)`.
#[doc(hidden)]
#[must_use]
pub const fn mem(name: &str, first: u32, offset: i32, base: u32) -> u32 {
    match name.as_bytes() {
        b"lb" => i_type(LOAD, 0, first, base, offset),
        b"lh" => i_type(LOAD, 1, first, base, offset),
        b"lw" => i_type(LOAD, 2, first, base, offset),
        b"lbu" => i_type(LOAD, 4, first, base, offset),
        b"lhu" => i_type(LOAD, 5, first, base, offset),
        b"sb" => store(0, first, offset, base),
        b"sh" => store(1, first, offset, base),
        b"sw" => store(2, first, offset, base),
        b"jalr" => i_type(JALR, 0, first, base, offset),
        _ => panic!("unknown instruction with an offset from a register"),
    }
}

/// `mv a0, a1` and the like.
#[doc(hidden)]
#[must_use]
pub const fn rr(name: &str, rd: u32, rs: u32) -> u32 {
    match name.as_bytes() {
        b"mv" => i_type(OP_IMM, 0, rd, rs, 0),
        b"not" => i_type(OP_IMM, 4, rd, rs, -1),
        b"neg" => rrr("sub", rd, reg::zero, rs),
        b"seqz" => i_type(OP_IMM, 3, rd, rs, 1),
        b"snez" => rrr("sltu", rd, reg::zero, rs),
        _ => panic!("unknown instruction with two registers"),
    }
}

/// `lui a0, 0x40000`, `li a0, 5`, `jal ra, 8`, `beqz a0, 8` and the like.
#[doc(hidden)]
#[must_use]
pub const fn ri(name: &str, first: u32, imm: i32) -> u32 {
    match name.as_bytes() {
        b"lui" => LUI | (first << 7_u32) | (in_range(imm, 0, 0x000f_ffff) << 12_u32),
        b"auipc" => AUIPC | (first << 7_u32) | (in_range(imm, 0, 0x000f_ffff) << 12_u32),
        b"li" => i_type(OP_IMM, 0, first, reg::zero, imm),
        b"jal" => jal(first, imm),
        b"beqz" => branch(0, first, reg::zero, imm),
        b"bnez" => branch(1, first, reg::zero, imm),
        _ => panic!("unknown instruction with a register and a value"),
    }
}

/// `jr a0` and `jalr a0`.
#[doc(hidden)]
#[must_use]
pub const fn r1(name: &str, rs: u32) -> u32 {
    match name.as_bytes() {
        b"jr" => i_type(JALR, 0, reg::zero, rs, 0),
        b"jalr" => i_type(JALR, 0, reg::ra, rs, 0),
        _ => panic!("unknown instruction with one register"),
    }
}

/// `j 8` and `jal 8`.
#[doc(hidden)]
#[must_use]
pub const fn i1(name: &str, offset: i32) -> u32 {
    match name.as_bytes() {
        b"j" => jal(reg::zero, offset),
        b"jal" => jal(reg::ra, offset),
        _ => panic!("unknown instruction with one value"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn matches_the_gnu_assembler() {
        // Each word is what `riscv32-unknown-elf-as -march=rv32im` gives for the instruction.
        for (expected, [word]) in [
            (0x0000_0013, rv32![nop]),
            (0x0000_8067, rv32![ret]),
            (0x0000_0073, rv32![ecall]),
            (0x0010_0073, rv32![ebreak]),
            (0xc000_1073, rv32![unimp]),
            (0x01a4_0bb3, rv32![add s7, s0, s10]),
            (0x40c5_8533, rv32![sub a0, a1, a2]),
            (0x0073_12b3, rv32![sll t0, t1, t2]),
            (0x0139_24b3, rv32![slt s1, s2, s3]),
            (0x016a_ba33, rv32![sltu s4, s5, s6]),
            (0x01bc_cc33, rv32![xor s8, s9, s11]),
            (0x01ee_de33, rv32![srl t3, t4, t5]),
            (0x40e6_dfb3, rv32![sra t6, a3, a4]),
            (0x0118_67b3, rv32![or a5, a6, a7]),
            (0x0082_71b3, rv32![and gp, tp, fp]),
            (0x02b5_0533, rv32![mul a0, a0, a1]),
            (0x02c5_9533, rv32![mulh a0, a1, a2]),
            (0x02c5_a533, rv32![mulhsu a0, a1, a2]),
            (0x02c5_b533, rv32![mulhu a0, a1, a2]),
            (0x02c5_c533, rv32![div a0, a1, a2]),
            (0x02c5_d533, rv32![divu a0, a1, a2]),
            (0x02c5_e533, rv32![rem a0, a1, a2]),
            (0x0201_70b3, rv32![remu ra, sp, zero]),
            (0xff01_0113, rv32![addi sp, sp, -16]),
            (0x7ff0_0513, rv32![addi a0, zero, 2047]),
            (0x8005_a513, rv32![slti a0, a1, -2048]),
            (0x0015_b513, rv32![sltiu a0, a1, 1]),
            (0xfff5_c513, rv32![xori a0, a1, -1]),
            (0x0055_e513, rv32![ori a0, a1, 5]),
            (0x00fb_fc13, rv32![andi s8, s7, 15]),
            (0x002b_9b93, rv32![slli s7, s7, 2]),
            (0x01f5_d513, rv32![srli a0, a1, 31]),
            (0x4015_5513, rv32![srai a0, a0, 1]),
            (0x00b5_0463, rv32![beq a0, a1, 8]),
            (0xfeb5_1ce3, rv32![bne a0, a1, -8]),
            (0x7eb5_4fe3, rv32![blt a0, a1, 4094]),
            (0x80b5_5063, rv32![bge a0, a1, -4096]),
            (0x0171_6663, rv32![bltu sp, s7, 12]),
            (0xfe2b_ffe3, rv32![bgeu s7, sp, -2]),
            (0xfff4_0503, rv32![lb a0, -1(s0)]),
            (0x0024_1503, rv32![lh a0, 2(s0)]),
            (0x0081_2583, rv32![lw a1, 8(sp)]),
            (0x000f_c583, rv32![lbu a1, 0(t6)]),
            (0x0064_5583, rv32![lhu a1, 6(s0)]),
            (0xfeb4_0fa3, rv32![sb a1, -1(s0)]),
            (0x7eb4_1f23, rv32![sh a1, 2046(s0)]),
            (0x00b4_2123, rv32![sw a1, 2(s0)]),
            (0x801f_a023, rv32![sw ra, -2048(t6)]),
            (0x00c5_00e7, rv32![jalr ra, 12(a0)]),
            (0x000b_8067, rv32![jalr zero, 0(s7)]),
            (0x0002_0513, rv32![mv a0, tp]),
            (0xfff5_c513, rv32![not a0, a1]),
            (0x40b0_0533, rv32![neg a0, a1]),
            (0x0015_b513, rv32![seqz a0, a1]),
            (0x00b0_3533, rv32![snez a0, a1]),
            (0x4000_01b7, rv32![lui gp, 0x40000]),
            (0xffff_fd37, rv32![lui s10, 0xfffff]),
            (0x0000_1117, rv32![auipc sp, 1]),
            (0xffb0_0513, rv32![li a0, -5]),
            (0x0080_0293, rv32![li t0, 8]),
            (0x0010_00ef, rv32![jal ra, 2048]),
            (0x8000_02ef, rv32![jal t0, -0x0010_0000]),
            (0x7fff_f06f, rv32![jal zero, 0x000f_fffe]),
            (0x0005_0463, rv32![beqz a0, 8]),
            (0xfe05_1ee3, rv32![bnez a0, -4]),
            (0x0005_0067, rv32![jr a0]),
            (0x0005_00e7, rv32![jalr a0]),
            (0x0100_006f, rv32![j 16]),
            (0xffdf_f06f, rv32![j - 4]),
            (0x0080_00ef, rv32![jal 8]),
        ] {
            assert_eq!(word, expected, "{expected:#010x}");
        }
    }

    #[test]
    fn takes_several_instructions_and_plain_words() {
        let offset = -4;
        let words = rv32![
            addi a0, a0, -1;
            bnez a0, (offset);
            .word 0xc000_1073
        ];
        assert_eq!(words, [0xfff5_0513, 0xfe05_1ee3, 0xc000_1073]);
    }
}
