use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{
    default_executor, default_prover,
    sha::{Digest, Digestible as _},
    ExecutorEnv, ExitCode, ProverOpts, ReceiptClaim,
};
use sha2::{digest::generic_array::GenericArray, Digest as _, Sha256};

use super::*;

// Programs for the tests that run under the kernel, assembled with risc0's GNU `as`.

/// `li t0, 6; ecall`: the `bigint2` call, which our kernel does not serve.
const BIGINT2: [u32; 2] = [0x0060_0293, 0x0000_0073];
/// Where the programs are loaded and start.
const ENTRY: u32 = 0x0020_0800;
/// [`WRITE`], halting with exit code 7 instead.
const EXIT_7: [u32; 12] = {
    let mut words = WRITE;
    words[7] = 0x7000_0513; // li a0, 0x700
    words
};
/// The gas limit the tests start a run with.
const GAS: u64 = 1_000_000;
/// The kernel `just build-checked-kernel` builds.
const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/checked/riscv32im-risc0-zkvm-elf/release/lez_kernel"
);
/// `li a0, 5; li t0, 8; ecall`: the exit of a checked program for a bad stack.
const LEZ_END: [u32; 3] = [0x0050_0513, 0x0080_0293, 0x0000_0073];
/// The software call `SYS_PANIC` with the message "hello".
const PANICS: [u32; 8] = [
    0x0000_0697, // la a3, msg
    0x0186_8693,
    0x0050_0713, // li a4, 5
    0x0090_0f93, // li t6, 9
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x6c6c_6568, // msg: "hello"
    0x0000_006f,
];
/// `li a0, 1; li t0, 0; ecall`: a halt of type pause.
const PAUSE: [u32; 3] = [0x0010_0513, 0x0000_0293, 0x0000_0073];
/// Asks `SYS_RANDOM` for 10 words, writes them to fd 3, and halts.
const RANDOM: [u32; 14] = [
    0x0030_0537, // lui a0, 0x300
    0x00a0_0593, // li a1, 10
    0x00b0_0f93, // li t6, 11
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0030_0737, // lui a4, 0x300
    0x0030_0693, // li a3, 3
    0x0280_0793, // li a5, 40
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Asks `SYS_READ` for 16 bytes of fd 0, writes what it got to fd 3, and halts.
const READ: [u32; 16] = [
    0x0030_0537, // lui a0, 0x300
    0x0100_0593, // li a1, 16
    0x0000_0693, // li a3, 0
    0x0100_0713, // li a4, 16
    0x00c0_0f93, // li t6, 12
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0005_0793, // mv a5, a0
    0x0030_0737, // lui a4, 0x300
    0x0030_0693, // li a3, 3
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
];
/// Writes "hello" to fd 3 with the software call `SYS_WRITE`, then halts with exit code 0.
const WRITE: [u32; 12] = [
    0x0000_0717, // la a4, msg
    0x0287_0713,
    0x0030_0693, // li a3, 3
    0x0050_0793, // li a5, 5
    0x0100_0f93, // li t6, 16
    0x0020_0293, // li t0, 2
    0x0000_0073, // ecall
    0x0000_0513, // li a0, 0
    0x0000_0293, // li t0, 0
    0x0000_0073, // ecall
    0x6c6c_6568, // msg: "hello"
    0x0000_006f,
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
fn run(words: &[u32], input: &[u8]) -> (Vec<u8>, Trailer) {
    let info = default_executor()
        .execute(env(GAS, input), &binary(words).encode())
        .unwrap();
    assert_eq!(info.exit_code, ExitCode::Halted(0));
    let (output, trailer) = Trailer::split(&info.journal.bytes).unwrap();
    assert_eq!(trailer.version, TRAILER_VERSION);
    assert_eq!(trailer.gas_limit, GAS);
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
    // Only an ending with status OK keeps what the program wrote.
    for (words, output, status, exit_code) in [
        (&WRITE[..], &b"hello"[..], OK, 0),
        (&EXIT_7[..], b"", EXIT, 7),
        (&LEZ_END[..], b"", BAD_STACK, 0),
        (&BIGINT2[..], b"", BAD_KERNEL_CALL, 0),
        (&PAUSE[..], b"", BAD_KERNEL_CALL, 0),
        (&PANICS[..], b"", PANIC, 0),
    ] {
        let (written, trailer) = run(words, b"");
        assert_eq!(written, output);
        assert_eq!((trailer.status, trailer.exit_code), (status, exit_code));
    }
}

#[test]
#[ignore = "needs `just build-checked-kernel`"]
fn a_run_depends_only_on_its_start() {
    // An input longer than one host read, with a last word that is not whole.
    let long: Vec<u8> = (0..=u8::MAX).cycle().take(2051).collect();
    for input in [&b""[..], b"hello", &long] {
        // Reads come from the kernel's copy of the frame, and stop at its end.
        let (read, _) = run(&READ, input);
        let frame = frame(input);
        assert_eq!(read, &frame[..frame.len().min(16)]);

        // Random bytes are the stream of the input's hash: 40 bytes cross a block.
        let (random, trailer) = run(&RANDOM, input);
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
