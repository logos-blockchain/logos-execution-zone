use lee_core::{
    account::{AccountId, Actor, ActorState},
    program::{ReceiveInput, Transition},
    to_frame,
};
use risc0_zkvm::{ExecutorEnv, default_executor};
use test_guest_core::Script;

use crate::{
    error::LeeError,
    program::{
        DEFAULT_PUBLIC_CYCLE_BUDGET, GUEST_OUTPUT_CAP, Program, risc0_reference::GuestOutput,
    },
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

#[test]
fn r0vm_failing_to_start_is_a_host_failure() {
    use risc0_zkvm::Executor as _;

    let err = risc0_zkvm::ExternalProver::new("ipc", "/nonexistent/r0vm")
        .execute(ExecutorEnv::default(), &[])
        .expect_err("there is no r0vm to spawn");

    assert!(matches!(
        super::execution_error(&err, 1, true),
        LeeError::HostFailure(_)
    ));
    // In process, the same error is the guest's.
    assert!(matches!(
        super::execution_error(&err, 1, false),
        LeeError::ProgramExecutionFailed(_)
    ));
}

#[test]
fn only_r0vm_failures_are_host_failures() {
    let host = [
        anyhow::Error::msg("Child finished with: 1"),
        anyhow::Error::msg("Your installation of the r0vm server is not compatible"),
        anyhow::Error::msg("failed to parse server version number"),
        anyhow::Error::msg("incompatible server version: 3.0.5"),
        anyhow::Error::msg("Malformed error: kind"),
        anyhow::Error::msg("Illegal client callback"),
        anyhow::Error::msg("invalid wire type").context("rx decode failed"),
        anyhow::Error::from(std::sync::mpsc::RecvTimeoutError::Timeout),
    ];
    for err in host {
        assert!(
            matches!(
                super::execution_error(&err, 1, true),
                LeeError::HostFailure(_)
            ),
            "{err}"
        );
    }
    // A guest's failure reaches the client as r0vm's message, whatever the guest printed.
    for guest in [
        "Guest panicked: boom",
        "Guest panicked: Child finished with: 1",
        "Child finished with: 101",
    ] {
        assert!(matches!(
            super::execution_error(&anyhow::Error::msg(guest), 1, true),
            LeeError::ProgramExecutionFailed(_)
        ));
    }
    assert!(matches!(
        super::execution_error(&anyhow::Error::msg("Session limit exceeded: 9"), 1, true),
        LeeError::OutOfGas { budget: 1 }
    ));
}

#[test]
fn guest_output_fails_past_its_cap_across_descriptors() {
    use std::io::Write as _;
    let mut stdout = GuestOutput::default();
    let mut stderr = stdout.clone();
    assert_eq!(stdout.write(&[b'x'; 3000]).unwrap(), 3000);
    assert_eq!(
        stderr.write(&[b'x'; 3000]).unwrap(),
        GUEST_OUTPUT_CAP - 3000
    );
    assert!(stdout.write(b"x").is_err());
    assert_eq!(stderr.write(&[]).unwrap(), 0);
}

/// Runs the `writes_large` guest: `mode` 1 writes `len` bytes `repeat` times to stdout, 2 to a
/// pipe.
fn write_large(mode: u32, len: u32, repeat: u32) -> anyhow::Result<()> {
    let mut env_builder = super::risc0_reference::guest_env(DEFAULT_PUBLIC_CYCLE_BUDGET);
    env_builder.write(&(mode, len, repeat))?;
    let session =
        default_executor().execute(env_builder.build()?, test_methods::WRITES_LARGE_ELF)?;
    assert_eq!(session.journal.bytes, b"done");
    Ok(())
}

#[test]
fn a_guest_writes_up_to_the_cap_and_opens_no_pipe() {
    write_large(1, 1024, 4).unwrap();
    for (err, reason) in [
        (write_large(1, 1024, 5), "past its cap"),
        (write_large(1, 64 << 20, 1), "past its cap"),
        (write_large(2, 1, 1), "Could not allocate pipe"),
    ] {
        let err = err.unwrap_err();
        let LeeError::ProgramExecutionFailed(message) =
            super::execution_error(&err, 1, cfg!(not(feature = "prove")))
        else {
            panic!("a guest's write is the guest's: {err:#}");
        };
        assert!(format!("{err:#} {message}").contains(reason), "{err:#}");
    }
}

#[test]
fn a_guest_failure_message_is_capped() {
    let err = anyhow::anyhow!("Guest panicked: {}", "\u{e9}".repeat(GUEST_OUTPUT_CAP));
    let LeeError::ProgramExecutionFailed(message) = super::execution_error(&err, 1, false) else {
        panic!("a guest panic is the guest's");
    };
    assert!(message.len() <= GUEST_OUTPUT_CAP);
    assert!(message.starts_with("Guest panicked: \u{e9}"));
}

#[test]
fn a_guest_that_panics_the_executor_fails_chargeably() {
    let env = super::risc0_reference::guest_env(DEFAULT_PUBLIC_CYCLE_BUDGET)
        .build()
        .unwrap();
    let Err(LeeError::ProgramExecutionFailed(message)) = Program::execute_session(
        env,
        test_methods::CRASHES_HOST_ELF,
        DEFAULT_PUBLIC_CYCLE_BUDGET,
    ) else {
        panic!("a guest that panics the executor fails as the guest's");
    };
    #[cfg(feature = "prove")]
    assert!(message.contains("the executor panicked"), "{message}");
    #[cfg(not(feature = "prove"))]
    assert!(message.contains("Child finished with: 101"), "{message}");
}

#[test]
fn only_a_failed_thread_spawn_panic_is_the_hosts() {
    let host = super::executor_panic(Box::new(String::from(
        "failed to spawn thread: Os { code: 35, .. }",
    )));
    assert!(matches!(host, LeeError::HostFailure(_)));
    let assert = super::executor_panic(Box::new("Word-aligned read buffer must be fully filled"));
    assert!(matches!(assert, LeeError::ProgramExecutionFailed(_)));
    let LeeError::ProgramExecutionFailed(message) = super::executor_panic(Box::new(0_u8)) else {
        panic!("a non-string panic is the guest's");
    };
    assert!(message.ends_with("a non-string payload"));
}

#[test]
fn only_lees_executor_runs_a_guest_reading_randomness_the_same_twice() {
    let risc0 = || {
        default_executor()
            .execute(ExecutorEnv::default(), test_methods::READS_RANDOM_ELF)
            .unwrap()
            .journal
            .bytes
    };
    assert_ne!(risc0(), risc0());
    let ours = || run_ours(test_methods::READS_RANDOM_ELF, 1 << 20).unwrap();
    let run = ours();
    assert_eq!(run, ours());
    assert_eq!(run.journal, vec![0_u8; 32]);
}

#[test]
fn lees_executor_fails_a_guest_that_panics_risc0s_host() {
    for elf in [
        test_methods::CRASHES_HOST_ELF,
        test_methods::BAD_RETURN_READ_ELF,
    ] {
        let err = run_ours(elf, DEFAULT_PUBLIC_CYCLE_BUDGET).unwrap_err();
        assert!(matches!(
            super::execution_error(&err, 1, false),
            LeeError::ProgramExecutionFailed(_)
        ));
        #[cfg(feature = "prove")]
        {
            let Err(LeeError::ProgramExecutionFailed(message)) =
                Program::execute_session(ExecutorEnv::default(), elf, DEFAULT_PUBLIC_CYCLE_BUDGET)
            else {
                panic!("risc0 fails it too");
            };
            assert!(message.contains("the executor panicked"), "{message}");
        }
    }
}

fn run_ours(
    elf: &[u8],
    budget: lee_core::account::Cycles,
) -> anyhow::Result<super::public_executor::PublicRun> {
    let (image, _) = super::image_cache::image(elf)?;
    super::public_executor::execute((*image).clone(), &[], budget, 4096, 4096)
}

fn commit_journal(len: u64) -> anyhow::Result<super::public_executor::PublicRun> {
    let (image, _) = super::image_cache::image(test_methods::WRITES_LARGE_ELF)?;
    let words = risc0_zkvm::serde::to_vec(&(3_u32, u32::try_from(len)?, 1_u32))?;
    super::public_executor::execute(
        (*image).clone(),
        bytemuck::cast_slice(&words),
        DEFAULT_PUBLIC_CYCLE_BUDGET,
        GUEST_OUTPUT_CAP,
        super::journal_cap(),
    )
}

#[test]
fn a_journal_holds_up_to_its_cap() {
    let run = commit_journal(super::MAX_JOURNAL).unwrap();
    assert_eq!(run.journal.len(), super::journal_cap());
    let err = commit_journal(super::MAX_JOURNAL + 1).unwrap_err();
    let LeeError::ProgramExecutionFailed(message) =
        super::execution_error(&err, DEFAULT_PUBLIC_CYCLE_BUDGET, false)
    else {
        panic!("a write past the journal cap is the guest's: {err:#}");
    };
    assert!(message.contains("past its cap"), "{message}");
}
