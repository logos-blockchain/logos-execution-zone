use std::collections::BTreeSet;

use lee_core::{
    account::{AccountId, Actor, ActorState},
    from_frame,
    program::{ReceiveInput, Transition},
};
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{
    default_executor, default_prover,
    sha::{Digest, Digestible as _},
    ExecutorEnv, ExitCode, ProverOpts, ReceiptClaim,
};
use sha2::{digest::generic_array::GenericArray, Digest as _, Sha256};

use super::*;

// Programs for the tests that run under the kernel, assembled with risc0's GNU `as`.

/// Multiplies 3 by 5 modulo 7 with the `bigint` call, with the result over the modulus, writes the
/// result to fd 3, and halts.
const BIGINT: [u32; 23] = [
    0x4010_1437, // lui s0, 0x40101
    0x0030_0313, // li t1, 3
    0x0064_2023, // sw t1, 0(s0)
    0x0050_0313, // li t1, 5
    0x0264_2023, // sw t1, 32(s0)
    0x0070_0313, // li t1, 7
    0x0464_2023, // sw t1, 64(s0)
    0x0404_0513, // add a0, s0, 64
    0x0000_0593, // li a1, 0
    0x0004_0613, // mv a2, s0
    0x0204_0693, // add a3, s0, 32
    0x0404_0713, // add a4, s0, 64
    0x0040_0293, // li t0, 4
    0x0000_0073, // ecall
    0x0404_0713, // add a4, s0, 64
    0x0200_0793, // li a5, 32
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// `li t0, 6; ecall`: the `bigint2` call, which our kernel does not serve.
const BIGINT2: [u32; 2] = [0x0060_0293, 0x0000_0073];
/// Where the programs are loaded and start.
const ENTRY: u32 = 0x0020_0800;
/// [`WRITE`], halting with exit code 7 instead.
const EXIT_7: [u32; 14] = {
    let mut words = WRITE;
    words[11] = 0x7000_0513; // li a0, 0x700
    words
};
/// The gas limit the tests start a run with.
const GAS: u64 = 1_000_000;
/// The `clock_reader` test guest, rewritten by the build tool, as `just test-checked-kernel` builds
/// it.
const GUEST: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/checked/clock_reader.bin"
);
/// The kernel `just build-checked-kernel` builds.
const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/checked/riscv32im-risc0-zkvm-elf/release/lez_kernel"
);
/// `li a0, 5; li t0, 8; ecall`: the exit of a checked program for a bad stack.
const LEZ_END: [u32; 3] = [0x0050_0513, 0x0080_0293, 0x0000_0073];
/// Writes 4 bytes of its own code, which is outside the data window, to fd 3.
const OUTSIDE: [u32; 6] = [
    0x2000_0737, // lui a4, 0x20000
    0x0040_0793, // li a5, 4
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
];
/// The software call `SYS_PANIC` with the message "hello".
const PANICS: [u32; 11] = [
    0x4010_1737, // lui a4, 0x40101
    0x6c6c_6337, // lui t1, 0x6c6c6
    0x5683_0313, // add t1, t1, 1384
    0x0067_2023, // sw t1, 0(a4)
    0x06f0_0313, // li t1, 111
    0x0067_2223, // sw t1, 4(a4)
    0x0007_0693, // mv a3, a4
    0x0050_0713, // li a4, 5
    0x0090_0f93, // li t6, 9
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
];
/// `li a0, 1; li t0, 0; ecall`: a halt of type pause.
const PAUSE: [u32; 3] = [0x0010_0513, 0x0000_0293, 0x0000_0073];
/// Asks `SYS_RANDOM` for 10 words, writes them to fd 3, and halts.
const RANDOM: [u32; 14] = [
    0x4010_1537, // lui a0, 0x40101
    0x00a0_0593, // li a1, 10
    0x00b0_0f93, // li t6, 11
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x4010_1737, // lui a4, 0x40101
    0x0280_0793, // li a5, 40
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Asks `SYS_READ` for 16 bytes of fd 0, writes what it got to fd 3, and halts.
const READ: [u32; 16] = [
    0x4010_1537, // lui a0, 0x40101
    0x0100_0593, // li a1, 16
    0x0000_0693, // li a3, 0
    0x0100_0713, // li a4, 16
    0x00c0_0f93, // li t6, 12
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0005_0793, // mv a5, a0
    0x4010_1737, // lui a4, 0x40101
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Writes `sp`, `gp`, `tp`, `s10` and `s11` as it finds them to fd 3, and halts.
const REGISTERS: [u32; 14] = [
    0x4010_1737, // lui a4, 0x40101
    0x0027_2023, // sw sp, 0(a4)
    0x0037_2223, // sw gp, 4(a4)
    0x0047_2423, // sw tp, 8(a4)
    0x01a7_2623, // sw s10, 12(a4)
    0x01b7_2823, // sw s11, 16(a4)
    0x0140_0793, // li a5, 20
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Compresses a block of zeros into a state of zeros with the `sha` call, writes the state to
/// fd 3, and halts.
const SHA: [u32; 16] = [
    0x4010_1537, // lui a0, 0x40101
    0x0005_0593, // mv a1, a0
    0x0405_0613, // add a2, a0, 64
    0x0605_0693, // add a3, a0, 96
    0x0010_0713, // li a4, 1
    0x0030_0293, // li t0, 3
    0x0000_0073, // ecall
    0x4010_1737, // lui a4, 0x40101
    0x0200_0793, // li a5, 32
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Puts "hello" in the data window, writes it to fd 3 with the software call `SYS_WRITE`, and
/// halts with exit code 0.
const WRITE: [u32; 14] = [
    0x4010_1737, // lui a4, 0x40101
    0x6c6c_6337, // lui t1, 0x6c6c6
    0x5683_0313, // add t1, t1, 1384
    0x0067_2023, // sw t1, 0(a4)
    0x06f0_0313, // li t1, 111
    0x0067_2223, // sw t1, 4(a4)
    0x0050_0793, // li a5, 5
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];

/// SHA-256 compression in software, on the byte-swapped state the accelerator uses.
fn software(state: &mut [u32; 8], blocks: &[u8]) {
    let mut words = state.map(u32::swap_bytes);
    for block in blocks.as_chunks::<64>().0 {
        sha2::compress256(&mut words, &[GenericArray::from(*block)]);
    }
    *state = words.map(u32::swap_bytes);
}

/// `words` under the kernel, as risc0 loads it.
fn binary(words: &[u32]) -> ProgramBinary<'static> {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = u32::try_from(code.len()).unwrap();
    // A 32-bit little-endian RISC-V executable with one loadable segment.
    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    elf.extend(2_u16.to_le_bytes());
    elf.extend(243_u16.to_le_bytes());
    // version, entry, program headers, section headers, flags
    for field in [1, ENTRY, 52, 0, 0] {
        elf.extend(field.to_le_bytes());
    }
    // header size, program header size and count, section header size, count and names
    for field in [52_u16, 32, 1, 0, 0, 0] {
        elf.extend(field.to_le_bytes());
    }
    // type, offset, address, physical address, file size, memory size, flags, alignment
    for field in [1, 84, ENTRY, ENTRY, size, size, 5, 4] {
        elf.extend(field.to_le_bytes());
    }
    elf.extend(code);

    let kernel = std::fs::read(KERNEL).expect("run `just build-checked-kernel` first");
    ProgramBinary::new(elf.leak(), kernel.leak())
}

/// What the host supplies at the start of a run: the gas limit, then the input frame.
fn env(gas_limit: u64, input: &[u8]) -> ExecutorEnv<'static> {
    let mut stdin = gas_limit.to_le_bytes().to_vec();
    stdin.extend(frame(input));
    ExecutorEnv::builder().write_slice(&stdin).build().unwrap()
}

/// The input's length and bytes.
fn frame(input: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(input.len()).unwrap().to_le_bytes().to_vec();
    frame.extend(input);
    frame
}

/// Runs `words` on `input` under the kernel and returns the program's output and the trailer.
fn run(words: &[u32], gas: u64, input: &[u8]) -> (Vec<u8>, Trailer) {
    let info = default_executor()
        .execute(env(gas, input), &binary(words).encode())
        .unwrap();
    assert_eq!(info.exit_code, ExitCode::Halted(0));
    let (output, trailer) = Trailer::split(&info.journal.bytes).unwrap();
    assert_eq!(trailer.version, TRAILER_VERSION);
    assert_eq!(trailer.gas_limit, gas);
    assert_eq!(trailer.input_hash[..], Sha256::digest(frame(input))[..]);
    (output.to_vec(), trailer)
}

#[test]
fn trailer_round_trips() {
    let trailer = Trailer {
        version: TRAILER_VERSION,
        status: EXIT,
        exit_code: 0x0102_0304,
        gas_limit: 0x0506_0708_090a_0b0c,
        gas_used: 0x0d0e_0f10_1112_1314,
        input_hash: [0xab; 32],
    };
    let mut journal = b"output".to_vec();
    journal.extend(trailer.encode());
    assert_eq!(Trailer::split(&journal), Some((&b"output"[..], trailer)));
    assert_eq!(Trailer::split(&journal[..TRAILER_SIZE - 1]), None);
}

#[test]
fn sha256_matches_sha2() {
    // Around the lengths where the padding takes another block.
    for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1000] {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(sha256(&data, software), expected, "{len} bytes");
    }
}

#[test]
fn reduce_matches_the_remainder() {
    let words = |value: u128| {
        let mut out = [0; 8];
        for (word, bytes) in out.iter_mut().zip(value.to_le_bytes().as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        out
    };
    for (value, modulus) in [
        (5, 7),
        (7, 7),
        (u128::MAX, 1),
        (u128::MAX, 0xdead_beef_0bad),
    ] {
        assert_eq!(
            reduce(&words(value), &words(modulus)),
            words(value.checked_rem(modulus).unwrap())
        );
    }

    // 3 * (2^200 + 7) + 5, in a buffer as wide as the kernel's.
    let mut modulus = words(7);
    modulus[6] = 0x100;
    let mut value = [0; 20];
    (value[0], value[6]) = (26, 0x300);
    assert_eq!(reduce(&value, &modulus), words(5));
    // 2^256 + 5 modulo 2^200 + 7: 2^256 is 2^56 moduli less 7 * 2^56.
    (value[0], value[6], value[8]) = (5, 0, 1);
    let mut expected = modulus;
    (expected[0], expected[1], expected[6]) = (12, 0xf900_0000, 0xff);
    expected[2..6].fill(u32::MAX);
    assert_eq!(reduce(&value, &modulus), expected);
}

#[test]
fn output_digest_matches_risc0() {
    for journal in [&b""[..], b"hello"] {
        let expected = ReceiptClaim::ok(Digest::ZERO, journal.to_vec())
            .output
            .digest();
        let digest = output_digest(&sha256(journal, software), |bytes| sha256(bytes, software));
        assert_eq!(digest, expected.as_bytes());
    }
}

#[test]
#[ignore = "needs `just build-checked-kernel`"]
fn every_ending_halts_with_a_trailer() {
    // Only an ending with status OK keeps what the program wrote. Each call is charged, and a
    // write for its bytes before its buffer is checked.
    for (words, output, status, exit_code, calls, bytes) in [
        (&WRITE[..], &b"hello"[..], OK, 0, 2, 5),
        (&EXIT_7[..], b"", EXIT, 7, 2, 5),
        (&LEZ_END[..], b"", BAD_STACK, 0, 1, 0),
        (&BIGINT2[..], b"", BAD_KERNEL_CALL, 0, 1, 0),
        (&PAUSE[..], b"", BAD_KERNEL_CALL, 0, 1, 0),
        (&PANICS[..], b"", PANIC, 0, 1, 0),
        (&OUTSIDE[..], b"", BAD_KERNEL_CALL, 0, 1, 4),
    ] {
        let (written, trailer) = run(words, GAS, b"");
        assert_eq!(written, output);
        assert_eq!((trailer.status, trailer.exit_code), (status, exit_code));
        assert_eq!(trailer.gas_used, C_START + calls * C_CALL + bytes * C_WRITE);
    }
}

#[test]
#[ignore = "needs `just build-checked-kernel`"]
fn a_run_starts_with_its_registers_set_and_pays_for_its_calls() {
    let (registers, _) = run(&REGISTERS, GAS, b"hello");
    let left = u32::try_from(GAS - C_START - 5 * C_INPUT).unwrap();
    let expected = [STACK_TOP, DATA.start, left, DATA.end - DATA.start - 4, 0];
    assert_eq!(registers, expected.map(u32::to_le_bytes).concat());

    // The sha call works on the program's buffers in the window.
    let (state, hashed) = run(&SHA, GAS, b"");
    let mut compressed = [0; 8];
    software(&mut compressed, &[0; 64]);
    assert_eq!(state, compressed.map(u32::to_le_bytes).concat());
    assert_eq!(
        hashed.gas_used,
        C_START + 3 * C_CALL + C_SHA_BLOCK + 32 * C_WRITE
    );

    // The bigint call, on the kernel's copies: with a modulus, and as a plain product.
    let (remainder, multiplied) = run(&BIGINT, GAS, b"");
    assert_eq!(remainder, [&[1][..], &[0; 31]].concat());
    assert_eq!(multiplied.gas_used, C_START + 3 * C_CALL + 32 * C_WRITE);
    let mut product = BIGINT;
    product[5] = 0x0000_0313; // li t1, 0
    assert_eq!(run(&product, GAS, b"").0, [&[15][..], &[0; 31]].concat());

    // One unit short of the write's bytes: the run ends there, charged its whole limit.
    let gas = C_START + C_CALL + 5 * C_WRITE - 1;
    let (written, cut) = run(&WRITE, gas, b"");
    assert_eq!((written, cut.status), (vec![], OUT_OF_GAS));
    assert_eq!(cut.gas_used, gas);

    // No receipt when the gas limit does not cover the start: LEZ never starts such a session.
    let binary = binary(&WRITE).encode();
    assert!(default_executor()
        .execute(env(C_START - 1, b""), &binary)
        .is_err());
}

#[test]
#[ignore = "needs `just build-checked-kernel`"]
fn a_run_depends_only_on_its_start() {
    // An input longer than one host read, with a last word that is not whole.
    let long: Vec<u8> = (0..=u8::MAX).cycle().take(2051).collect();
    for input in [&b""[..], b"hello", &long] {
        // Reads come from the kernel's copy of the frame, and stop at its end.
        let (read, copy) = run(&READ, GAS, input);
        let frame = frame(input);
        assert_eq!(read, &frame[..frame.len().min(16)]);
        let [input_len, copied] = [input.len(), read.len()].map(|len| u64::try_from(len).unwrap());
        assert_eq!(
            copy.gas_used,
            C_START + input_len * C_INPUT + 3 * C_CALL + copied * (C_READ + C_WRITE)
        );

        // Random bytes are the stream of the input's hash: 40 bytes cross a block.
        let (random, trailer) = run(&RANDOM, GAS, input);
        let stream = [0, 1].map(|n| random_block(&trailer.input_hash, n, software));
        assert_eq!(random, &stream.concat()[..40]);
    }

    // No receipt for a start the host cut short, or with a gas limit LEZ never gives.
    let binary = binary(&WRITE).encode();
    let short = ExecutorEnv::builder()
        .write_slice(&[0_u8; 11])
        .build()
        .unwrap();
    assert!(default_executor().execute(short, &binary).is_err());
    assert!(default_executor()
        .execute(env(1 << 31, b""), &binary)
        .is_err());
}

/// Rust's and risc0's start-up, a read, the handler and a commit, with every guard and counter
/// the build tool adds.
#[test]
#[ignore = "needs `just test-checked-kernel`"]
fn a_rewritten_rust_guest_runs() {
    let guest = std::fs::read(GUEST).expect("run `just test-checked-kernel`");
    let receiver = Actor::new(AccountId::new([0; 32]), AccountId::new([1; 32]));
    let input = ReceiveInput {
        receiver,
        from: None,
        grants: BTreeSet::new(),
        pre_state: ActorState::empty(),
        message: b"hello".to_vec(),
    };
    let gas = 100 * GAS;
    let bytes = borsh::to_vec(&input).unwrap();
    let info = default_executor()
        .execute(env(gas, &bytes), &guest)
        .unwrap();
    let (output, trailer) = Trailer::split(&info.journal.bytes).unwrap();
    assert_eq!(trailer.status, OK);
    let transition: Transition = borsh::from_slice(from_frame(output).unwrap()).unwrap();
    assert_eq!(transition.input, input);
    // More than the start and the kernel's charges for the input and output: counted code.
    let bytes_moved = u64::try_from(bytes.len() + output.len()).unwrap();
    assert!(trailer.gas_used > C_START + 3 * bytes_moved);
    assert!(trailer.gas_used < gas);
}

/// The executor does not compare the digest a session halts with to its journal; a receipt does.
#[test]
#[ignore = "needs `just build-checked-kernel`, and proves for real"]
fn a_receipt_verifies() {
    assert!(
        !ProverOpts::default().dev_mode(),
        "run with RISC0_DEV_MODE=0"
    );
    let binary = binary(&WRITE);
    let receipt = default_prover()
        .prove(env(GAS, b"hello"), &binary.encode())
        .unwrap()
        .receipt;
    receipt.verify(binary.compute_image_id().unwrap()).unwrap();
    let (output, trailer) = Trailer::split(&receipt.journal.bytes).unwrap();
    assert_eq!((output, trailer.status), (&b"hello"[..], OK));
}
