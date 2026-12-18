use std::borrow::Cow;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, ActorState, Cycles},
    from_frame,
    program::{MessageData, ProgramId, ReceiveInput, Transition},
    to_frame,
};
use program_loader_core::get_program_via;
#[cfg(not(feature = "prove"))]
use risc0_zkvm::default_executor;
use risc0_zkvm::{ExecutorEnv, ExecutorEnvBuilder, ExitCode};

use crate::error::LeeError;

#[cfg(feature = "prove")]
pub(crate) mod image_cache;

#[cfg(test)]
mod tests;

/// The cycle budget applied to public execution paths that do not carry a
/// transaction-specific budget; charged transactions supply their own
/// `gas_limit` instead.
pub const DEFAULT_PUBLIC_CYCLE_BUDGET: Cycles = 1024 * 1024 * 32; // 32M cycles

/// The most bytes a run's guest writes, every descriptor but the journal together, and kept of its
/// failure message. The host reads guest writes without metering them in cycles.
const GUEST_OUTPUT_CAP: usize = 4096;

/// One past the highest descriptor risc0 gives a guest pipe (its `sys_pipe` `MAX_FD`): holding
/// them all, with stdin on 0, leaves a guest no pipe to fill. The executor takes 3 back for the
/// journal.
const GUEST_FDS: u32 = 1000;

/// What `execute_session` needs off a no-proof run: the committed journal and the user-cycle
/// count. Narrower than `risc0_zkvm::SessionInfo`, which is `#[non_exhaustive]` and so cannot be
/// built outside risc0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionOutcome {
    pub journal: Vec<u8>,
    pub cycles: Cycles,
    pub exit_code: ExitCode,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Program {
    id: ProgramId,
    elf: Cow<'static, [u8]>,
}

/// A run's guest output, logged at debug. A write past the cap fails the run, the same on every
/// node; nothing about the host fails one.
#[derive(Clone, Default)]
struct GuestOutput(std::rc::Rc<std::cell::Cell<usize>>);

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
    pub fn new(elf: Cow<'static, [u8]>) -> Result<Self, LeeError> {
        let binary = risc0_binfmt::ProgramBinary::decode(elf.as_ref())
            .map_err(LeeError::InvalidProgramBytecode)?;
        let id = binary
            .compute_image_id()
            .map_err(LeeError::InvalidProgramBytecode)?
            .into();
        Ok(Self { id, elf })
    }

    /// Trusts `id` to be `elf`'s image id; callers verify it: genesis for built-ins, the loader
    /// for deployed headers.
    #[must_use]
    pub const fn new_unchecked(id: ProgramId, elf: Cow<'static, [u8]>) -> Self {
        Self { id, elf }
    }

    #[must_use]
    pub const fn id(&self) -> ProgramId {
        self.id
    }

    #[must_use]
    pub fn elf(&self) -> &[u8] {
        &self.elf
    }

    pub fn user_elf(&self) -> Result<Vec<u8>, LeeError> {
        Ok(risc0_binfmt::ProgramBinary::decode(&self.elf)
            .map_err(LeeError::InvalidProgramBytecode)?
            .user_elf
            .to_vec())
    }

    pub fn serialize_message<T: BorshSerialize>(message: T) -> Result<MessageData, LeeError> {
        borsh::to_vec(&message).map_err(|e| LeeError::MessageSerializationError(e.to_string()))
    }

    pub(crate) fn handle_message(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
    ) -> Result<(Transition, Cycles), LeeError> {
        let (journal, cycles) =
            self.run(|env| Self::write_receive_input(input, env), cycle_budget)?;
        Ok((transition_journal(&journal)?, cycles))
    }

    /// Runs the guest on `input` within `cycle_budget`, for tests outside this crate: a guest that
    /// public execution never reaches, such as the signature program's.
    #[cfg(feature = "test-utils")]
    pub fn handle_message_for_tests(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
    ) -> Result<Transition, LeeError> {
        self.handle_message(input, cycle_budget)
            .map(|(transition, _)| transition)
    }

    pub(crate) fn handle_message_metered(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
        cycles_used: &mut Cycles,
    ) -> Result<Transition, LeeError> {
        let (transition, cycles) =
            self.handle_message(input, cycle_budget.saturating_sub(*cycles_used))?;
        *cycles_used = cycles_used
            .checked_add(cycles)
            .expect("cycle sums fit u64: overflow would need ~2^64 executed cycles");
        Ok(transition)
    }

    fn run(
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

    pub fn write_receive_input(
        input: &ReceiveInput,
        env_builder: &mut ExecutorEnvBuilder,
    ) -> Result<(), LeeError> {
        let payload =
            borsh::to_vec(input).map_err(|e| LeeError::ProgramWriteInputFailed(e.to_string()))?;
        env_builder.write_slice(&to_frame(&payload));
        Ok(())
    }
}

/// An executor environment whose guest writes go to one capped [`GuestOutput`].
fn guest_env(cycle_budget: Cycles) -> ExecutorEnvBuilder<'static> {
    let mut env_builder = ExecutorEnv::builder();
    env_builder.session_limit(Some(cycle_budget));
    let output = GuestOutput::default();
    for fd in 1..GUEST_FDS {
        env_builder.write_fd(fd, output.clone());
    }
    env_builder
}

/// A guest can panic the executor, its own failure; a thread the host cannot spawn is the host's.
fn executor_panic(payload: Box<dyn std::any::Any + Send>) -> LeeError {
    let mut message = match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload.downcast_ref::<&str>().map_or_else(
            || "a non-string payload".to_owned(),
            |message| (*message).to_owned(),
        ),
    };
    if message.starts_with("failed to spawn thread") {
        return LeeError::HostFailure(message);
    }
    let end = message.floor_char_boundary(GUEST_OUTPUT_CAP);
    message.truncate(end);
    LeeError::ProgramExecutionFailed(format!("the executor panicked: {message}"))
}

fn execution_error(err: &anyhow::Error, cycle_budget: Cycles, r0vm: bool) -> LeeError {
    // check the root cause specifically to avoid spoofed errors
    // like "Guest panicked: Session limit exceeded"
    let root = err.root_cause().to_string();
    if root.starts_with("Session limit exceeded:") {
        LeeError::OutOfGas {
            budget: cycle_budget,
        }
    } else if r0vm && is_r0vm_host_failure(err, &root) {
        LeeError::HostFailure(format!("{err:#}"))
    } else {
        let mut message = err.to_string();
        if message.len() > GUEST_OUTPUT_CAP {
            let end = message.floor_char_boundary(GUEST_OUTPUT_CAP);
            message.truncate(end);
        }
        LeeError::ProgramExecutionFailed(message)
    }
}

/// Whether r0vm failed on this host, not the guest. Only the r0vm path asks: in process, a guest's
/// own I/O errors could pose as one. Exit 101 is r0vm's panic, which a guest can cause.
fn is_r0vm_host_failure(err: &anyhow::Error, root: &str) -> bool {
    err.chain().any(|cause| {
        cause.is::<std::io::Error>()
            || cause.is::<std::sync::mpsc::RecvTimeoutError>()
            || cause.is::<std::string::FromUtf8Error>()
            || cause.to_string() == "rx decode failed"
    }) || (root.starts_with("Child finished with:") && root != "Child finished with: 101")
        || [
            "Your installation of the r0vm server",
            "failed to parse server version number",
            "incompatible server version",
            "Malformed error",
            "Illegal client callback",
        ]
        .iter()
        .any(|prefix| root.starts_with(prefix))
}

/// Gates a finished session on its exit code.
///
/// - `ExitCode::Halted(0)` is a success
/// - `ExitCode::Halted(code)` with a non-zero `code` is a cycle-counted failure
/// - `ExitCode::Paused(code)` is treated as a full failure as we do not expect `Pause`'s to occur
/// - Any other exit code is treated as a full failure
pub(crate) fn check_exit_code(
    exit_code: ExitCode,
    cycles: Cycles,
    on_failure: fn(String) -> LeeError,
) -> Result<(), LeeError> {
    match exit_code {
        ExitCode::Halted(0) => Ok(()),
        ExitCode::Halted(code) => Err(LeeError::ProgramExitedWithCode { code, cycles }),
        // A pause keeps its journal and count, but a program is one call to a final output and
        // the circuit's `env::verify` only resolves a `Halted(0)` claim, so it is a plain
        // failure on both paths and pays the full budget like a panic.
        ExitCode::Paused(code) => Err(on_failure(format!("program paused with code {code}"))),
        // `SystemSplit` never ends a session and `SessionLimit` is documented as never emitted
        // (risc0-binfmt `exit_code.rs`): the executor bails with "Session limit exceeded"
        // instead, which `execute_session` maps to `OutOfGas`.
        ExitCode::SessionLimit | ExitCode::SystemSplit | _ => {
            Err(on_failure(format!("unexpected exit {exit_code:?}")))
        }
    }
}

/// Re-attaches the protocol's fixed kernel ELF to `user_elf`, producing a full `ProgramBinary`
/// blob ready to decode and execute.
pub(crate) fn attach_kernel(user_elf: &[u8]) -> Vec<u8> {
    risc0_binfmt::ProgramBinary::new(user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

/// Resolves whatever's deployed at `account_id` into a runnable ELF via [`get_program_via`],
/// then re-attaches the kernel.
pub(crate) fn resolve_program<'state>(
    account_id: AccountId,
    loader_actor_state: impl Fn(AccountId) -> Option<&'state ActorState>,
) -> Option<(ProgramId, Vec<u8>)> {
    let (image_id, user_elf) = get_program_via(account_id, loader_actor_state)?;
    Some((image_id, attach_kernel(&user_elf)))
}

pub fn load_program<'state>(
    account_id: AccountId,
    loader_actor_state: impl Fn(AccountId) -> Option<&'state ActorState>,
) -> Option<Program> {
    let (program_id, elf) = resolve_program(account_id, loader_actor_state)?;
    Some(Program::new_unchecked(program_id, Cow::Owned(elf)))
}

pub(crate) fn transition_journal(journal: &[u8]) -> Result<Transition, LeeError> {
    let payload = from_frame(journal).ok_or_else(|| {
        LeeError::ProgramExecutionFailed("malformed program journal frame".to_owned())
    })?;
    borsh::from_slice(payload).map_err(|e| LeeError::ProgramExecutionFailed(e.to_string()))
}
