use lee_core::{
    account::{AccountId, Actor, ActorState},
    program::{ReceiveInput, Transition},
    to_frame,
};
use risc0_zkvm::{ExecutorEnv, default_executor};
use rv32_asm::rv32;
use test_guest_core::Script;

use crate::{
    error::LeeError,
    program::{DEFAULT_PUBLIC_CYCLE_BUDGET, Program, checked_outcome},
};

fn receive_input(program: &Program, message: Vec<u8>) -> ReceiveInput {
    let receiver = Actor::new(
        AccountId::new([0; 32]),
        AccountId::from_builtin_program(program.id()),
    );
    ReceiveInput {
        receiver,
        from: None,
        grants: std::collections::BTreeSet::from([receiver]),
        pre_state: ActorState::empty(),
        message,
    }
}

fn write_fixture() -> (Program, ReceiveInput, Vec<u8>) {
    let program = crate::test_methods::scripted();
    let written = vec![7_u8; 4];
    let message = Program::serialize_message(Script::write(written.clone())).unwrap();
    let input = receive_input(&program, message);
    (program, input, written)
}

#[test]
fn program_execution() {
    let (program, input, written) = write_fixture();

    let (transition, _cycles) = program
        .handle_message(&input, DEFAULT_PUBLIC_CYCLE_BUDGET)
        .unwrap();

    // The transition echoes the exact input it was handed — that echo is what the engine matches
    // against the delivery it scheduled.
    assert_eq!(transition.input, input);
    assert_eq!(transition.response.post_state, Some(written.into()));
    assert!(
        transition.response.sync_messages.is_empty()
            && transition.response.async_messages.is_empty()
    );
}

#[test]
fn journal_is_the_borsh_frame_of_the_transition_and_echoes_the_message() {
    let (program, input, _) = write_fixture();

    let mut env_builder = ExecutorEnv::builder();
    Program::write_receive_input(&input, &mut env_builder).unwrap();
    let session_info = default_executor()
        .execute(env_builder.build().unwrap(), program.elf())
        .unwrap();

    let payload = lee_core::from_frame(&session_info.journal.bytes).unwrap();
    let transition: Transition = borsh::from_slice(payload).unwrap();

    // The journal must be byte-identical to `to_frame(borsh(transition))`: the privacy circuit
    // reconstructs exactly these bytes for `env::verify`, so any drift breaks recursion.
    assert_eq!(
        session_info.journal.bytes,
        lee_core::to_frame(&borsh::to_vec(&transition).unwrap())
    );
    // The guest must echo the message bytes verbatim: delivery binding compares them.
    assert_eq!(transition.input.message, input.message);
}

#[test]
fn malformed_journal_frame_is_an_error_not_a_panic() {
    let program = crate::test_methods::malformed_journal();
    let err = program
        .handle_message(
            &receive_input(&program, Vec::new()),
            DEFAULT_PUBLIC_CYCLE_BUDGET,
        )
        .unwrap_err();
    assert!(
        matches!(
            &err,
            crate::error::LeeError::ProgramExecutionFailed(msg)
                if msg.contains("malformed program journal frame")
        ),
        "expected malformed-frame ProgramExecutionFailed, got: {err:?}"
    );
}

#[test]
fn execute_reports_cycles_within_budget() {
    let (program, input, _) = write_fixture();
    let (_, cycles) = program
        .handle_message(&input, DEFAULT_PUBLIC_CYCLE_BUDGET)
        .expect("executes");
    assert!(cycles > 0);
    // Holds because this write costs far less than the budget; not a general
    // invariant — a session can overshoot its limit by up to one instruction.
    assert!(cycles <= DEFAULT_PUBLIC_CYCLE_BUDGET);
}

#[test]
fn tiny_budget_is_out_of_gas() {
    let (program, input, _) = write_fixture();
    let result = program.handle_message(&input, 1_024);
    assert!(matches!(result, Err(LeeError::OutOfGas { budget: 1_024 })));
}

/// A run under our kernel always halts with 0: its outcome and its charge are in the trailer.
#[test]
fn checked_outcome_reads_the_trailer() {
    let journal = |status, exit_code| {
        let trailer = lez_kernel::Trailer {
            version: lez_kernel::TRAILER_VERSION,
            status,
            exit_code,
            gas_limit: 100,
            gas_used: 42,
            input_hash: [0; 32],
        };
        [&b"output"[..], &trailer.encode()].concat()
    };

    assert_eq!(
        checked_outcome(&journal(lez_kernel::OK, 0), 100).unwrap(),
        (b"output".to_vec(), 42)
    );
    assert!(matches!(
        checked_outcome(&journal(lez_kernel::EXIT, 3), 100),
        Err(LeeError::ProgramExitedWithCode {
            code: 3,
            cycles: 42
        })
    ));
    assert!(matches!(
        checked_outcome(&journal(lez_kernel::OUT_OF_GAS, 0), 100),
        Err(LeeError::OutOfGas { budget: 100 })
    ));
    assert!(matches!(
        checked_outcome(&journal(lez_kernel::BAD_JUMP, 0), 100),
        Err(LeeError::ProgramExecutionFailed(_))
    ));
    assert!(checked_outcome(b"short", 100).is_err());
}

/// The kernel follows the program: ours for code where rules v1 loads it, risc0's otherwise.
#[test]
fn attach_kernel_picks_the_kernel_by_the_entry_point() {
    let kernel_of = |entry: u32| {
        let mut user_elf = vec![0; 52];
        user_elf[24..28].copy_from_slice(&entry.to_le_bytes());
        let attached = crate::program::attach_kernel(&user_elf);
        let binary = risc0_binfmt::ProgramBinary::decode(&attached).unwrap();
        binary.kernel_elf.to_vec()
    };
    assert_eq!(kernel_of(0x2000_0000), crate::program::LEZ_KERNEL_ELF);
    assert_eq!(kernel_of(0x0020_0800), risc0_zkos_v1compat::V1COMPAT_ELF);
}

/// A checked run takes its gas limit and input from stdin and is charged the kernel's count.
#[test]
fn a_checked_program_runs_under_our_kernel() {
    // The halt call.
    let code: Vec<u8> = rv32![li a0, 0; li t0, 0; ecall]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let (entry, size) = (0x2000_0000_u32, u32::try_from(code.len()).unwrap());
    // A 32-bit little-endian RISC-V executable with one loadable segment.
    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    elf.extend(2_u16.to_le_bytes());
    elf.extend(243_u16.to_le_bytes());
    // version, entry, program headers, section headers, flags
    for field in [1, entry, 52, 0, 0] {
        elf.extend(field.to_le_bytes());
    }
    // header size, program header size and count, section header size, count and names
    for field in [52_u16, 32, 1, 0, 0, 0] {
        elf.extend(field.to_le_bytes());
    }
    // type, offset, address, physical address, file size, memory size, flags, alignment
    for field in [1, 84, entry, entry, size, size, 5, 4] {
        elf.extend(field.to_le_bytes());
    }
    elf.extend(code);
    let program = Program::new_unchecked(
        [0; 8],
        std::borrow::Cow::Owned(crate::program::attach_kernel(&elf)),
    );

    let frame = to_frame(b"");
    let charge = lez_kernel::C_START + lez_kernel::C_CALL;
    assert_eq!(program.run(&frame, charge).unwrap(), (Vec::new(), charge));
    assert!(matches!(
        program.run(&frame, lez_kernel::C_START - 1),
        Err(LeeError::OutOfGas { .. })
    ));
    let long = to_frame(&vec![0; lez_kernel::MAX_INPUT + 1]);
    assert!(matches!(
        program.run(&long, DEFAULT_PUBLIC_CYCLE_BUDGET),
        Err(LeeError::ProgramExecutionFailed(_))
    ));
}

/// There is no capability probe in this model: a guest handed an input it cannot decode must
/// fail rather than answer with a no-op that would count as success.
#[test]
fn an_undecodable_input_fails_the_guest() {
    let (program, _, _) = write_fixture();

    let mut env_builder = ExecutorEnv::builder();
    env_builder.write_slice(&to_frame(&[77_u8]));

    let err = default_executor()
        .execute(env_builder.build().unwrap(), program.elf())
        .expect_err("an undecodable input must fail guest execution");

    assert!(
        format!("{err:#}").contains("receive input must be valid borsh"),
        "expected an input decode failure, got: {err:#}"
    );
}

/// A guest that halts with a non-zero code is rejected, but unlike a panic the session survives:
/// the error carries the metered cycles so the caller can charge them.
#[test]
fn nonzero_exit_is_rejected_with_its_cycles() {
    let program = crate::test_methods::exits_nonzero();
    let err = program
        .handle_message(
            &receive_input(&program, Vec::new()),
            DEFAULT_PUBLIC_CYCLE_BUDGET,
        )
        .unwrap_err();
    assert!(
        matches!(err, LeeError::ProgramExitedWithCode { code: 3, cycles } if cycles > 0),
        "expected ProgramExitedWithCode {{ code: 3, cycles > 0 }}, got: {err:?}"
    );
}
