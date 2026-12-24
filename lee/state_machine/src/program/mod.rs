use std::{borrow::Cow, sync::Arc};

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, ActorState, Cycles},
    from_frame,
    program::{MessageData, ProgramId, ReceiveInput, Transition},
    to_frame,
};
use program_loader_core::{MAX_LOADABLE_MEMORY, get_program_via, loadable_memory};
use risc0_binfmt::MemoryImage;
use risc0_zkvm::{ExecutorEnvBuilder, ExitCode};

use crate::error::LeeError;

pub(crate) mod image_cache;
pub mod public_executor;

#[cfg(test)]
pub(crate) mod risc0_reference;
#[cfg(test)]
mod tests;

/// The cycle budget applied to public execution paths that do not carry a
/// transaction-specific budget; charged transactions supply their own
/// `gas_limit` instead.
pub const DEFAULT_PUBLIC_CYCLE_BUDGET: Cycles = 1024 * 1024 * 32; // 32M cycles

/// Fixed part of [`Program::resolution_cycles`]: header read, kernel attach and cache lookup.
pub const RESOLVE_BASE: Cycles = 25_000;

#[cfg(test)]
thread_local! {
    pub(crate) static CACHE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The most bytes a run's guest writes, every descriptor but the journal together, and kept of its
/// failure message. The host reads guest writes without metering them in cycles.
const GUEST_OUTPUT_CAP: usize = 4096;

/// One past the highest output descriptor, as risc0's `MAX_FD`.
const GUEST_FDS: u32 = 1000;

/// The most bytes a program's journal holds; a write carries the old and new state, so a state over
/// about 2 MiB can only be written smaller.
pub const MAX_JOURNAL: u64 = 4 << 20;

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

    /// Charged once per address per transaction, see `docs/benchmarks/cycle_bench.md`.
    #[must_use]
    pub fn resolution_cycles(&self) -> Cycles {
        // The user ELF as the segment chain stores it; the fixed kernel is inside the base.
        let (elf_len, memory) = risc0_binfmt::ProgramBinary::decode(&self.elf).map_or(
            (self.elf.len(), None),
            |binary| {
                (
                    binary.user_elf.len(),
                    loadable_memory(binary.user_elf).map(|(_, memory)| memory),
                )
            },
        );
        let elf_len = u64::try_from(elf_len).expect("an ELF's length fits u64");
        RESOLVE_BASE
            .saturating_add(elf_len.div_ceil(32))
            .saturating_add(memory.unwrap_or(MAX_LOADABLE_MEMORY))
    }

    pub fn serialize_message<T: BorshSerialize>(message: T) -> Result<MessageData, LeeError> {
        borsh::to_vec(&message).map_err(|e| LeeError::MessageSerializationError(e.to_string()))
    }

    pub(crate) fn handle_message(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
    ) -> Result<(Transition, Cycles), LeeError> {
        self.handle_message_with_image(input, cycle_budget, &mut None)
    }

    fn handle_message_with_image(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
        image: &mut Option<Arc<MemoryImage>>,
    ) -> Result<(Transition, Cycles), LeeError> {
        let result = self.run_public(input, cycle_budget, image);
        #[cfg(test)]
        risc0_reference::same_run(
            &self.run(|env| Self::write_receive_input(input, env), cycle_budget),
            &result,
        );
        let (journal, cycles) = result?;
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

    pub(crate) fn run_public(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
        memo: &mut Option<Arc<MemoryImage>>,
    ) -> Result<(Vec<u8>, Cycles), LeeError> {
        let payload =
            borsh::to_vec(input).map_err(|e| LeeError::ProgramWriteInputFailed(e.to_string()))?;
        let stdin = to_frame(&payload);
        let (image, miss) = if let Some(image) = memo {
            (Arc::clone(image), None)
        } else {
            #[cfg(test)]
            CACHE_LOOKUPS.with(|lookups| lookups.set(lookups.get().saturating_add(1)));
            image_cache::image(self.elf())
                .map_err(|e| LeeError::ProgramExecutionFailed(e.to_string()))?
        };
        *memo = Some(Arc::clone(&image));
        let run = std::panic::catch_unwind(|| {
            public_executor::execute(
                (*image).clone(),
                &stdin,
                cycle_budget,
                GUEST_OUTPUT_CAP,
                journal_cap(),
            )
        })
        .map_err(executor_panic)?
        .map_err(|e| execution_error(&e, cycle_budget, false))?;
        check_exit_code(run.exit_code, run.cycles, LeeError::ProgramExecutionFailed)?;
        // Only after a clean run, so a cheap failing call cannot pin an entry.
        if let Some(key) = miss {
            image_cache::remember(key, self.elf(), &image);
        }
        Ok((run.journal, run.cycles))
    }

    /// `image` keeps the transaction's resolved image so repeat calls skip the cache lookup.
    pub(crate) fn handle_message_metered(
        &self,
        input: &ReceiveInput,
        cycle_budget: Cycles,
        cycles_used: &mut Cycles,
        image: &mut Option<Arc<MemoryImage>>,
    ) -> Result<Transition, LeeError> {
        let (transition, cycles) = self.handle_message_with_image(
            input,
            cycle_budget.saturating_sub(*cycles_used),
            image,
        )?;
        *cycles_used = cycles_used
            .checked_add(cycles)
            .expect("cycle sums fit u64: overflow would need ~2^64 executed cycles");
        Ok(transition)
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

pub(crate) fn journal_cap() -> usize {
    usize::try_from(MAX_JOURNAL).expect("MAX_JOURNAL fits usize")
}

pub(crate) fn charge(
    cycles: Cycles,
    cycle_budget: Cycles,
    cycles_used: &mut Cycles,
) -> Result<(), LeeError> {
    let budget = cycle_budget.saturating_sub(*cycles_used);
    crate::ensure!(cycles <= budget, LeeError::OutOfGas { budget });
    *cycles_used = cycles_used
        .checked_add(cycles)
        .expect("cycle sums fit u64: the charge is within the budget");
    Ok(())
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
