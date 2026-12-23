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

/// Runs `words` under the kernel and returns the program's output and the trailer.
fn run(words: &[u32]) -> (Vec<u8>, Trailer) {
    let env = ExecutorEnv::builder().build().unwrap();
    let info = default_executor()
        .execute(env, &binary(words).encode())
        .unwrap();
    assert_eq!(info.exit_code, ExitCode::Halted(0));
    let (output, trailer) = Trailer::split(&info.journal.bytes).unwrap();
    assert_eq!(trailer.version, TRAILER_VERSION);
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
        let (written, trailer) = run(words);
        assert_eq!(written, output);
        assert_eq!((trailer.status, trailer.exit_code), (status, exit_code));
    }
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
    let env = ExecutorEnv::builder().build().unwrap();
    let receipt = default_prover()
        .prove(env, &binary.encode())
        .unwrap()
        .receipt;
    receipt.verify(binary.compute_image_id().unwrap()).unwrap();
    let (output, trailer) = Trailer::split(&receipt.journal.bytes).unwrap();
    assert_eq!((output, trailer.status), (&b"hello"[..], OK));
}
