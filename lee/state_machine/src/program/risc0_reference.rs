//! The risc0-zkvm reference run every public run is checked against in tests.

use lee_core::account::Cycles;
#[cfg(not(feature = "prove"))]
use risc0_zkvm::default_executor;
use risc0_zkvm::{ExecutorEnv, ExecutorEnvBuilder, ExitCode};

#[cfg(feature = "prove")]
use super::image_cache;
use super::{
    GUEST_FDS, GUEST_OUTPUT_CAP, Program, check_exit_code, execution_error, executor_panic,
};
use crate::error::LeeError;

/// What `execute_session` needs off a no-proof run: the committed journal and the user-cycle
/// count. Narrower than `risc0_zkvm::SessionInfo`, which is `#[non_exhaustive]` and so cannot be
/// built outside risc0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOutcome {
    pub journal: Vec<u8>,
    pub cycles: Cycles,
    pub exit_code: ExitCode,
}

/// A run's guest output, logged at debug. A write past the cap fails the run, the same on every
/// node; nothing about the host fails one.
#[derive(Clone, Default)]
pub(super) struct GuestOutput(std::rc::Rc<std::cell::Cell<usize>>);

impl std::io::Write for GuestOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.0.get();
        let take = buf.len().min(GUEST_OUTPUT_CAP.saturating_sub(written));
        if take == 0 && !buf.is_empty() {
            return Err(std::io::Error::other("guest output past its cap"));
        }
        self.0.set(written.saturating_add(take));
        tracing::debug!(target: "guest", output = ?String::from_utf8_lossy(&buf[..take]));
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Program {
    pub(super) fn run(
        &self,
        write: impl FnOnce(&mut ExecutorEnvBuilder) -> Result<(), LeeError>,
        cycle_budget: Cycles,
    ) -> Result<(Vec<u8>, Cycles), LeeError> {
        let mut env_builder = guest_env(cycle_budget);
        write(&mut env_builder)?;
        let env = env_builder.build().unwrap();

        let session = Self::execute_session(env, self.elf(), cycle_budget)?;
        Ok((session.journal, session.cycles))
    }

    /// Runs the session, translating the executor's session-limit bail into the
    /// typed [`LeeError::OutOfGas`]. The only place that error string is
    /// recognized.
    pub(crate) fn execute_session(
        env: ExecutorEnv<'_>,
        elf: &[u8],
        cycle_budget: Cycles,
    ) -> Result<SessionOutcome, LeeError> {
        // Built outside the catch, so a misconfigured executor still fails loudly.
        #[cfg(not(feature = "prove"))]
        let executor = default_executor();
        let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(feature = "prove")]
            return image_cache::execute(env, elf);
            #[cfg(not(feature = "prove"))]
            executor.execute(env, elf).map(|info| {
                // Cycles first so the journal moves instead of cloning.
                let cycles = info.cycles();
                SessionOutcome {
                    journal: info.journal.bytes,
                    cycles,
                    exit_code: info.exit_code,
                }
            })
        }))
        .map_err(executor_panic)?;

        // NOTE: risc0 bails with an untyped anyhow error and the r0vm IPC path
        // flattens it to a string. the best we can do is a string match...
        let outcome =
            raw.map_err(|e| execution_error(&e, cycle_budget, cfg!(not(feature = "prove"))))?;

        check_exit_code(
            outcome.exit_code,
            outcome.cycles,
            LeeError::ProgramExecutionFailed,
        )?;
        Ok(outcome)
    }
}

pub(super) fn same_run(
    risc0: &Result<(Vec<u8>, Cycles), LeeError>,
    ours: &Result<(Vec<u8>, Cycles), LeeError>,
) {
    let same = match (risc0, ours) {
        (Ok(a), Ok(b)) => a == b,
        (Err(LeeError::OutOfGas { budget: a }), Err(LeeError::OutOfGas { budget: b })) => a == b,
        (
            Err(LeeError::ProgramExitedWithCode { code: a, cycles: x }),
            Err(LeeError::ProgramExitedWithCode { code: b, cycles: y }),
        ) => a == b && x == y,
        (Err(LeeError::ProgramExecutionFailed(_)), Err(LeeError::ProgramExecutionFailed(_))) => {
            true
        }
        _ => false,
    };
    assert!(same, "executors differ: risc0 {risc0:?}, ours {ours:?}");
}

/// An executor environment whose guest writes go to one capped [`GuestOutput`].
pub(super) fn guest_env(cycle_budget: Cycles) -> ExecutorEnvBuilder<'static> {
    let mut env_builder = ExecutorEnv::builder();
    env_builder.session_limit(Some(cycle_budget));
    let output = GuestOutput::default();
    for fd in 1..GUEST_FDS {
        env_builder.write_fd(fd, output.clone());
    }
    env_builder
}
