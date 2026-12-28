use std::borrow::Cow;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, ActorState, Cycles},
    from_frame,
    program::{MessageData, ProgramId, ReceiveInput, Transition},
    to_frame,
};
use lez_kernel::{C_INPUT, C_START, EXIT, OK, OUT_OF_GAS, Trailer};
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

/// Our kernel, which checked programs run under, as `just build-kernel-artifact` builds it.
pub const LEZ_KERNEL_ELF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../artifacts/lez/kernel/lez_kernel"
));

/// Where rules v1 loads a checked program's code. No risc0 guest is linked there.
const CHECKED_CODE: std::ops::Range<u32> = 0x2000_0000..0x3000_0000;
/// Cycles a session under our kernel may take for each unit of gas.
const CHECKED_CYCLES_PER_GAS: Cycles = 12;
/// Cycles on top of that for the kernel's own start and end. A placeholder until they are
/// measured.
const CHECKED_FIXED_CYCLES: Cycles = 1 << 24;
/// The largest gas limit our kernel starts a run with.
const MAX_CHECKED_GAS: Cycles = (1 << 31) - 1;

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

    /// Whether the program runs under our kernel: its budget is then gas, and its journal ends
    /// with our kernel's trailer.
    fn is_checked(&self) -> Result<bool, LeeError> {
        let binary = risc0_binfmt::ProgramBinary::decode(&self.elf)
            .map_err(LeeError::InvalidProgramBytecode)?;
        Ok(binary.kernel_elf == LEZ_KERNEL_ELF)
    }

    pub fn serialize_message<T: BorshSerialize>(message: T) -> Result<MessageData, LeeError> {
        borsh::to_vec(&message).map_err(|e| LeeError::MessageSerializationError(e.to_string()))
    }

    pub(crate) fn handle_message(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
    ) -> Result<(Transition, Cycles), LeeError> {
        let (journal, cycles) = self.run(&Self::input_frame(input)?, cycle_budget)?;
        Ok((transition_journal(&journal)?, cycles))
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

    /// Runs the program on an input frame. Returns its output and what the run is charged: the
    /// session's cycles, or the gas our kernel counted for a checked program.
    fn run(&self, frame: &[u8], cycle_budget: Cycles) -> Result<(Vec<u8>, Cycles), LeeError> {
        let mut env_builder = ExecutorEnv::builder();
        if !self.is_checked()? {
            env_builder.session_limit(Some(cycle_budget));
            env_builder.write_slice(frame);
            let session =
                Self::execute_session(env_builder.build().unwrap(), self.elf(), cycle_budget)?;
            return Ok((session.journal, session.cycles));
        }

        // Our kernel gives no receipt for a gas limit that does not cover the start, so such a
        // session is never started.
        let gas = cycle_budget.min(MAX_CHECKED_GAS);
        let input_len = u64::try_from(frame.len().saturating_sub(4)).unwrap_or(u64::MAX);
        if gas < C_START.saturating_add(C_INPUT.saturating_mul(input_len)) {
            return Err(LeeError::OutOfGas {
                budget: cycle_budget,
            });
        }
        let cycles = gas
            .saturating_mul(CHECKED_CYCLES_PER_GAS)
            .saturating_add(CHECKED_FIXED_CYCLES);
        env_builder.session_limit(Some(cycles));
        env_builder.write_slice(&gas.to_le_bytes());
        env_builder.write_slice(frame);
        let session =
            Self::execute_session(env_builder.build().unwrap(), self.elf(), cycle_budget)?;
        checked_outcome(&session.journal, cycle_budget)
    }

    /// Runs the session, translating the executor's session-limit bail into the
    /// typed [`LeeError::OutOfGas`]. The only place that error string is
    /// recognized.
    pub(crate) fn execute_session(
        env: ExecutorEnv<'_>,
        elf: &[u8],
        cycle_budget: Cycles,
    ) -> Result<SessionOutcome, LeeError> {
        #[cfg(feature = "prove")]
        let raw = image_cache::execute(env, elf);
        #[cfg(not(feature = "prove"))]
        let raw = default_executor().execute(env, elf).map(|info| {
            // Cycles first so the journal moves instead of cloning.
            let cycles = info.cycles();
            SessionOutcome {
                journal: info.journal.bytes,
                cycles,
                exit_code: info.exit_code,
            }
        });

        // NOTE: risc0 bails with an untyped anyhow error and the r0vm IPC path
        // flattens it to a string. the best we can do is a string match...
        let outcome = raw.map_err(|e| {
            // check the root cause specifically to avoid spoofed errors
            // like "Guest panicked: Session limit exceeded"
            if e.root_cause()
                .to_string()
                .starts_with("Session limit exceeded:")
            {
                LeeError::OutOfGas {
                    budget: cycle_budget,
                }
            } else {
                LeeError::ProgramExecutionFailed(e.to_string())
            }
        })?;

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
        env_builder.write_slice(&Self::input_frame(input)?);
        Ok(())
    }

    fn input_frame(input: &ReceiveInput) -> Result<Vec<u8>, LeeError> {
        let payload =
            borsh::to_vec(input).map_err(|e| LeeError::ProgramWriteInputFailed(e.to_string()))?;
        Ok(to_frame(&payload))
    }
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

/// Reads how a run under our kernel ended off its journal's trailer: the program's output and the
/// gas the run used, or the error its status stands for.
pub(crate) fn checked_outcome(
    journal: &[u8],
    cycle_budget: Cycles,
) -> Result<(Vec<u8>, Cycles), LeeError> {
    let (output, trailer) = Trailer::split(journal).ok_or_else(|| {
        LeeError::ProgramExecutionFailed("checked program journal has no trailer".to_owned())
    })?;
    match trailer.status {
        OK => Ok((output.to_vec(), trailer.gas_used)),
        EXIT => Err(LeeError::ProgramExitedWithCode {
            code: trailer.exit_code,
            cycles: trailer.gas_used,
        }),
        OUT_OF_GAS => Err(LeeError::OutOfGas {
            budget: cycle_budget,
        }),
        status => Err(LeeError::ProgramExecutionFailed(format!(
            "checked program ended with status {status}"
        ))),
    }
}

/// Re-attaches the protocol's fixed kernel ELF to `user_elf`, producing a full `ProgramBinary`
/// blob ready to decode and execute.
///
/// A checked program gets our kernel, any other program risc0's. Until headers carry a rules
/// version, a program is taken as checked when its entry point is where rules v1 puts code. A
/// program that only pretends still runs under our kernel, which writes the trailer itself.
pub(crate) fn attach_kernel(user_elf: &[u8]) -> Vec<u8> {
    // `e_entry` of a 32-bit ELF header.
    let checked = user_elf
        .get(24..28)
        .and_then(|bytes| bytes.try_into().ok())
        .is_some_and(|bytes| CHECKED_CODE.contains(&u32::from_le_bytes(bytes)));
    let kernel = if checked {
        LEZ_KERNEL_ELF
    } else {
        risc0_zkos_v1compat::V1COMPAT_ELF
    };
    risc0_binfmt::ProgramBinary::new(user_elf, kernel).encode()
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
