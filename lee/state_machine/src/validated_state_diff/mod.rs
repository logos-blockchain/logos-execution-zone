use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    hash::Hash,
    panic::{AssertUnwindSafe, catch_unwind},
};

use lee_core::{
    BlockId, Commitment, CommitmentSetDigest, FeeFallback, Nullifier, ProgramImageClaim,
    ProvenExecution, RecoveryBinding, RootCall, Timestamp,
    account::{Account, AccountId, Actor, ActorState, Cycles, Nonce},
    execution_state::{
        Authority, BoundaryStep, PublicExecutionContext, PublicOutcome, PublicPart,
        TransactionEntry, TransitionView, WholeExecution,
    },
    program::{PROGRAM_LOADER_ACCOUNT_ID, Publication, ReceiveInput, TransactionEvent, Transition},
    signing_key::{SignatureState, SigningKeyState, signature_program_id},
};
use public_backend::PublicBackend;

use crate::{
    DevProofs, PublicAccountEvidence, SignedTransaction, V03State, ensure,
    error::{InvalidProgramBehaviorError, LeeError},
    privacy_preserving_transaction::{PrivacyPreservingTransaction, circuit::Proof},
    public_transaction::{PublicTransaction, WitnessEntry},
    signature::{authenticate, current_key},
};

mod public_backend;

/// Cycles charged per loader actor state byte read, as the native loader records none. ~3.7x
/// below measured cost, kept so the default wallet gas limit covers any legal chain.
pub const LOADER_CYCLES_PER_BYTE: Cycles = 1;

/// The measured cold build rate; header writes pay it in full as deploys are rare.
pub const DEPLOY_CYCLES_PER_LOADABLE_BYTE: Cycles = 6;

/// An image build's fixed cost (kernel, image and id work), whatever the user ELF size.
pub const HEADER_BUILD_BASE: Cycles = 150_000;

/// A signer and its next key.
type Signer = (AccountId, SigningKeyState);

/// Why a transaction's signers were refused at admission.
#[derive(Debug, thiserror::Error)]
pub enum HeadAuthError {
    /// The transaction is malformed, so it is invalid whatever the head.
    #[error(transparent)]
    Definitive(LeeError),
    /// A signer's nonce is below its account's, or a signer at its account's nonce fails
    /// authentication, against the admitting node's head. Another node's head may differ (it lags,
    /// or follows another fork), so the refusal is not definitive.
    #[error(transparent)]
    AtHead(LeeError),
    /// A signer ahead of its account's nonce has no pending transaction before it, or fails
    /// against the key that transaction commits it to. The pending transactions are the admitting
    /// node's own view, so the refusal is not definitive.
    #[error(transparent)]
    Pending(LeeError),
}

#[derive(Default)]
pub struct StateDiff {
    pub signers: Vec<Signer>,
    pub public_diff: HashMap<AccountId, Account>,
    pub new_commitments: Vec<Commitment>,
    pub new_nullifiers: Vec<(Nullifier, CommitmentSetDigest)>,
    pub events: Vec<TransactionEvent>,
    pub published: Vec<Publication>,
    pub recovery_bindings: Vec<RecoveryBinding>,
}

/// The validated output of executing or verifying a transaction, ready to be applied to the state.
///
/// It can only be constructed by the transaction validation functions inside this crate, ensuring
/// the diff has been checked before any state mutation occurs. Under the `test-utils` feature the
/// [`crate::test_utils`] module additionally exposes a hand-rolled constructor for unit-testing
/// downstream validation logic; that feature must never be enabled in a production build.
pub struct ValidatedStateDiff(StateDiff);

#[cfg(feature = "test-utils")]
impl ValidatedStateDiff {
    /// Test-only constructor that wraps an already-built [`StateDiff`] **without validating it**.
    ///
    /// Kept in this module so the wrapped field can stay private: in a normal build (feature off)
    /// the only ways to obtain a `ValidatedStateDiff` remain the `from_*_transaction` validators.
    #[must_use]
    pub const fn new_unchecked(state_diff: StateDiff) -> Self {
        Self(state_diff)
    }
}

/// The metered result of a public execution: the cycle count accumulated
/// across every transition of the transaction, and why the action reverted if it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionCharge {
    pub cycles: Cycles,
    /// The action failed in a chargeable way: the fee is kept and the effects
    /// are dropped. Carries the failure's message.
    pub revert: Option<String>,
}

impl ExecutionCharge {
    /// The charge of transaction kinds that meter nothing.
    pub const FREE: Self = Self {
        cycles: 0,
        revert: None,
    };
}

impl ValidatedStateDiff {
    /// [`Self::from_public_transaction_with_cycle_budget`] at the default budget,
    /// discarding the metered outcome.
    pub fn from_public_transaction(
        tx: &PublicTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
    ) -> Result<Self, LeeError> {
        Self::from_public_transaction_with_cycle_budget(
            tx,
            state,
            block_id,
            timestamp,
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
        )
        .map(|(diff, _)| diff)
    }

    /// Validates and executes `tx` under `cycle_budget`, shared by every transition
    /// of the transaction: each transition is limited to the remaining budget, so
    /// the transaction cannot exceed the budget in aggregate.
    pub fn from_public_transaction_with_cycle_budget(
        tx: &PublicTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: Cycles,
    ) -> Result<(Self, ExecutionCharge), LeeError> {
        let mut cycles_used: u64 = 0;
        let diff = Self::execute_public_core(
            tx,
            state,
            block_id,
            timestamp,
            cycle_budget,
            &mut cycles_used,
        )?;
        Ok((
            diff,
            ExecutionCharge {
                cycles: cycles_used,
                revert: None,
            },
        ))
    }

    /// The settlement-shaped variant: authenticate, execute under `cycle_budget`,
    /// and return a diff that is always safe to apply.
    ///
    /// - `Ok` on success: carries the transaction's full effects plus the signers' nonce advances
    ///   and key rotations.
    /// - `Ok` on a *reverted* action: the failure is charged w.r.t `LeeError::is_chargeable`, nonce
    ///   advances and key rotations if charged.
    /// - `Err` covers a transaction a correct proposer would never include
    pub fn from_public_transaction_metered(
        tx: &PublicTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: u64,
    ) -> (ExecutionCharge, Result<Self, LeeError>) {
        // Authentication failure is a malformed transaction, not a revert: bail
        // before executing so the caller can reject the block.
        let signers = match authenticate_public_transaction_signers(tx, state) {
            Ok(authenticated) => authenticated,
            Err(err) => return (ExecutionCharge::FREE, Err(err)),
        };
        let message = tx.message();
        let mut cycles_used: u64 = 0;
        // Signers both authorize the execution and advance their replay nonces.
        let result = Self::execute_authorized(
            message.execution.root.clone(),
            message.public_context.clone(),
            evidence(&signers, &message.admission_evidence),
            signers.clone(),
            state,
            block_id,
            timestamp,
            cycle_budget,
            &mut cycles_used,
        );
        let cycles = charged_cycles(&result, cycles_used, cycle_budget);
        let (diff, revert) = match result {
            Ok(diff) => (diff, None),
            // A chargeable action failure keeps no effects but still advances the
            // signers' nonces and rotates their keys, so what `apply_state_diff`
            // receives is the signers alone: the fee stays committed and the tx
            // cannot be replayed.
            Err(err) if err.is_chargeable() => (
                Self(StateDiff {
                    signers,
                    ..StateDiff::default()
                }),
                Some(err.to_string()),
            ),
            // A non-chargeable failure is a structural defect a correct proposer
            // would never include; reject the whole block.
            Err(err) => {
                return (
                    ExecutionCharge {
                        cycles,
                        revert: None,
                    },
                    Err(err),
                );
            }
        };
        (ExecutionCharge { cycles, revert }, Ok(diff))
    }

    /// Executes a fee-settlement invocation (reserve or refund), authorized by
    /// the fee declaration rather than a signature and advancing no nonces (the
    /// action phase owns the payer's replay nonce).
    ///
    /// Fee-scoped by name on purpose: it skips the signature check, so it must
    /// not read as a general escape hatch. `authorized` is the guest's
    /// `is_authorized` set — the payer for the reserve, empty for the refund.
    pub fn from_fee_settlement_invocation(
        to: Actor,
        message: &[u8],
        public_actors: impl IntoIterator<Item = (Actor, Authority)>,
        authorized: &HashSet<AccountId>,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
    ) -> Result<Self, LeeError> {
        let mut cycles_used = 0; // dont care
        Self::execute_authorized(
            RootCall {
                to,
                message: message.to_vec(),
            },
            PublicExecutionContext::new(public_actors, authorized.iter().copied()),
            authorized.iter().copied().collect(),
            Vec::new(), // no nonces to advance nor keys to rotate!
            state,
            block_id,
            timestamp,
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
            &mut cycles_used,
        )
    }

    fn execute_public_core(
        tx: &PublicTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: u64,
        cycles_used: &mut u64,
    ) -> Result<Self, LeeError> {
        let signers = authenticate_public_transaction_signers(tx, state)?;
        let message = tx.message();
        // Signers both authorize the execution and advance their replay nonces.
        Self::execute_authorized(
            message.execution.root.clone(),
            message.public_context.clone(),
            evidence(&signers, &message.admission_evidence),
            signers,
            state,
            block_id,
            timestamp,
            cycle_budget,
            cycles_used,
        )
    }

    /// Shared execution core: validates and executes one transaction root and
    /// every transition it leads to, producing a diff. `signers` become the
    /// diff's signers: their nonces advance and their keys rotate on apply.
    #[expect(
        clippy::too_many_arguments,
        reason = "the execution core threads the full invocation context"
    )]
    fn execute_authorized(
        root: RootCall,
        public_context: PublicExecutionContext,
        evidence: BTreeSet<AccountId>,
        signers: Vec<Signer>,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: u64,
        cycles_used: &mut u64,
    ) -> Result<Self, LeeError> {
        ensure!(
            public_context.runs_publicly(root.to),
            LeeError::InvalidInput("Root actor is not declared".into())
        );
        let backend = PublicBackend::new(
            state,
            cycle_budget,
            cycles_used,
            public_context.promotions.clone(),
            evidence,
        );
        let request = WholeExecution::new(
            public_context,
            TransactionEntry::Sync(root),
            Vec::new(),
            None,
            &[],
        )
        .map_err(|error| LeeError::InvalidInput(error.to_string()))?;
        settle(
            backend,
            |backend| Ok(request.execute(backend)?.public),
            block_id,
            timestamp,
            StateDiff {
                signers,
                ..StateDiff::default()
            },
        )
        .map(Self)
    }

    /// Accepts a fake proof whenever `RISC0_DEV_MODE` is set: a node passes its own [`DevProofs`]
    /// to [`Self::from_privacy_preserving_transaction_metered`].
    pub fn from_privacy_preserving_transaction(
        tx: &PrivacyPreservingTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
    ) -> Result<Self, LeeError> {
        Self::from_privacy_preserving_transaction_metered(
            tx,
            state,
            block_id,
            timestamp,
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
            DevProofs::Allowed,
        )
        .map(|(diff, _charge)| diff)
    }

    /// Also returns the charge: the cycles the public part used, bounded by `cycle_budget`, and
    /// why it reverted if it did.
    ///
    /// A public part failing in a chargeable way reverts to the proof's fee fallback when it
    /// carries one: the diff then spends only the payer's nullifier, commits its post-state
    /// after the fee transfer and replays that transfer's crossing. Of the recovery bindings it
    /// keeps only the payer's, which a refund is published through; the notes the others bind
    /// never exist. A transaction whose fee a public signer declares reverts to the signers'
    /// nonce advances alone. Otherwise the failure is an error, as every pre-execution check is.
    pub fn from_privacy_preserving_transaction_metered(
        tx: &PrivacyPreservingTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: Cycles,
        dev_proofs: DevProofs,
    ) -> Result<(Self, ExecutionCharge), LeeError> {
        let message = &tx.message;
        let execution = &message.execution;
        let commitments = execution.commitments();
        let nullifiers = execution.nullifiers();

        // 1. Private actions or recovery bindings are non empty
        ensure!(
            !execution.private_actions.is_empty() || !execution.recovery_bindings.is_empty(),
            LeeError::InvalidInput(
                "Empty commitments, nullifiers and recovery bindings found in message".into(),
            )
        );

        // 2. Check there are no duplicate nullifiers in the new_nullifiers list
        ensure!(
            n_unique(&nullifiers.iter().map(|(n, _)| n).collect::<Vec<_>>()) == nullifiers.len(),
            LeeError::InvalidInput("Duplicate nullifiers found in message".into())
        );

        // Check there are no duplicate commitments in the new_commitments list
        ensure!(
            n_unique(&commitments) == commitments.len(),
            LeeError::InvalidInput("Duplicate commitments found in message".into())
        );

        // 3. Nonce checks and Valid signatures
        tx.check_stateless()?;
        let signers =
            authenticate_signers(state, &message.nonces, tx.witness_set.entries(), |next| {
                message.message_with_keys(&state.zone(), next)
            })?;

        // Verify validity window
        ensure!(
            execution.validity.is_valid_at(block_id, timestamp),
            LeeError::OutOfValidityWindow
        );

        // 4. Commitment, nullifier and recovery binding freshness
        tx.check_unspent(state)?;

        // 5. Proof verification, after the state lookups a replayed transaction fails
        check_privacy_preserving_circuit_proof_is_valid(
            state,
            &tx.witness_set.proof,
            &message.public_context,
            execution,
            dev_proofs,
        )?;

        // 6. Entry: the public part runs a public root; a privately received message is spent by
        // its private action alone.
        let request = PublicPart::new(
            message.public_context.clone(),
            execution.public_root.clone(),
            execution.boundary.clone(),
        )
        .map_err(|error| LeeError::InvalidInput(error.to_string()))?;
        let mut cycles_used = 0;
        let backend = PublicBackend::new(
            state,
            cycle_budget,
            &mut cycles_used,
            message.public_context.promotions.clone(),
            evidence(&signers, &message.admission_evidence),
        );
        let result = settle(
            backend,
            |backend| request.execute(backend),
            block_id,
            timestamp,
            StateDiff {
                signers: signers.clone(),
                new_commitments: commitments,
                new_nullifiers: nullifiers,
                recovery_bindings: execution.recovery_bindings.clone(),
                ..StateDiff::default()
            },
        )
        .and_then(|mut diff| {
            // The proven private async messages follow the live public ones.
            for publication in &execution.async_messages {
                diff.published.push(publish(
                    state,
                    &diff.recovery_bindings,
                    publication.clone(),
                )?);
            }
            Ok(diff)
        });
        // As for a public action.
        let cycles = charged_cycles(&result, cycles_used, cycle_budget);
        let fallback = execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref());
        let (diff, revert) = match (result, fallback) {
            (Ok(diff), _) => (diff, None),
            (Err(err), Some(fallback)) if err.is_chargeable() => (
                fee_fallback_diff(
                    tx,
                    fallback,
                    signers,
                    state,
                    block_id,
                    timestamp,
                    cycle_budget,
                )?,
                Some(err.to_string()),
            ),
            // A declared fee is paid outside the proof: the revert keeps only the signers' nonce
            // advances and key rotations.
            (Err(err), None) if err.is_chargeable() && message.fee.is_some() => (
                StateDiff {
                    signers,
                    ..StateDiff::default()
                },
                Some(err.to_string()),
            ),
            (Err(err), _) => return Err(err),
        };
        Ok((Self(diff), ExecutionCharge { cycles, revert }))
    }

    /// Returns the public account changes produced by this transaction.
    ///
    /// Used by callers (e.g. the sequencer) to inspect the diff before committing it, for example
    /// to enforce that system accounts are not modified by user transactions.
    #[must_use]
    pub const fn public_diff(&self) -> &HashMap<AccountId, Account> {
        &self.0.public_diff
    }

    /// The diff reverted: only the signers' nonce advances and key rotations, as a chargeable
    /// failure keeps.
    #[must_use]
    pub fn into_signers_only(self) -> Self {
        Self(StateDiff {
            signers: self.0.signers,
            ..StateDiff::default()
        })
    }

    /// The proof's fee fallback in place of this diff, keeping its signers; `None` if the proof
    /// has none. `tx` must be this diff's transaction.
    pub fn into_fee_fallback(
        self,
        tx: &PrivacyPreservingTransaction,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        cycle_budget: Cycles,
    ) -> Result<Option<Self>, LeeError> {
        debug_assert!(
            self.0
                .signers
                .iter()
                .map(|(account_id, _)| *account_id)
                .eq(tx.message.nonces.keys().copied()),
            "the diff came from another transaction"
        );
        let Some(fallback) = tx
            .message
            .execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref())
        else {
            return Ok(None);
        };
        fee_fallback_diff(
            tx,
            fallback,
            self.0.signers,
            state,
            block_id,
            timestamp,
            cycle_budget,
        )
        .map(|diff| Some(Self(diff)))
    }

    pub(crate) fn into_state_diff(self) -> StateDiff {
        self.0
    }
}

fn fee_fallback_diff(
    tx: &PrivacyPreservingTransaction,
    fallback: &FeeFallback,
    signers: Vec<Signer>,
    state: &V03State,
    block_id: BlockId,
    timestamp: Timestamp,
    cycle_budget: Cycles,
) -> Result<StateDiff, LeeError> {
    let message = &tx.message;
    let execution = &message.execution;
    state.check_commitments_are_new(&[fallback.commitment])?;
    let fallback_request = PublicPart::new(
        message.public_context.clone(),
        None,
        fallback.boundary.clone(),
    )
    .map_err(|error| LeeError::InvalidInput(error.to_string()))?;
    let payer = if let Some(BoundaryStep::PrivateToPublic(crossing)) = fallback.boundary.first() {
        Some(crossing.envelope.from.account_id)
    } else {
        None
    };
    let mut fallback_cycles = 0;
    let fallback_backend = PublicBackend::new(
        state,
        cycle_budget,
        &mut fallback_cycles,
        BTreeSet::new(),
        evidence(&signers, &message.admission_evidence),
    );
    settle(
        fallback_backend,
        |replay| fallback_request.execute(replay),
        block_id,
        timestamp,
        StateDiff {
            signers,
            new_commitments: vec![fallback.commitment],
            new_nullifiers: vec![(fallback.nullifier, fallback.root)],
            recovery_bindings: execution
                .recovery_bindings
                .iter()
                .filter(|binding| Some(binding.address) == payer)
                .cloned()
                .collect(),
            ..StateDiff::default()
        },
    )
}

/// The same lookup `get_program_via` uses, which is what keeps deploy-then-call working within
/// one transaction.
fn loader_actor_state<'state>(
    view: &'state TransitionView<'_>,
    state: &'state V03State,
    account_id: AccountId,
) -> Option<&'state ActorState> {
    view.staged_state(Actor::new(account_id, PROGRAM_LOADER_ACCOUNT_ID))
        .or_else(|| state.loader_actor_state(account_id))
}

/// The cycles a public action is charged: what it metered, also when its calls ran and it was
/// then refused for its validity window or an unbound destination; plus a failing call's own
/// count on a non-zero exit, since execution bailed before adding them; a panic or session-limit
/// bail loses the count and pays the full budget.
pub const fn charged_cycles<T>(
    result: &Result<T, LeeError>,
    cycles_used: Cycles,
    cycle_budget: Cycles,
) -> Cycles {
    match result {
        Ok(_) | Err(LeeError::OutOfValidityWindow | LeeError::UnboundAsyncDestination { .. }) => {
            cycles_used
        }
        Err(LeeError::ProgramExitedWithCode { cycles, .. }) => cycles_used.saturating_add(*cycles),
        Err(_) => cycle_budget,
    }
}

/// Runs a loader message as Rust, charging [`LOADER_CYCLES_PER_BYTE`] for its pre-state and
/// every actor state it reads, and [`header_build_cycles`] for a header write's image build.
pub fn run_program_loader<'state>(
    input: &ReceiveInput,
    actor_state: impl Fn(AccountId) -> &'state ActorState,
    cycle_budget: Cycles,
    cycles_used: &mut Cycles,
) -> Result<(Transition, Option<Commitment>), LeeError> {
    let bytes_read = Cell::new(byte_len(&input.pre_state));
    let output = catch_program_loader_panic(|| {
        program_loader_core::handle_message_with(
            input,
            |account_id| {
                let read = actor_state(account_id);
                bytes_read.set(bytes_read.get().saturating_add(byte_len(read)));
                read
            },
            |memory| crate::program::charge(header_build_cycles(memory), cycle_budget, cycles_used),
        )
    })??;
    crate::program::charge(
        bytes_read.get().saturating_mul(LOADER_CYCLES_PER_BYTE),
        cycle_budget,
        cycles_used,
    )?;
    Ok(output)
}

#[must_use]
pub const fn header_build_cycles(loadable_memory: u64) -> Cycles {
    HEADER_BUILD_BASE
        .saturating_add(loadable_memory.saturating_mul(DEPLOY_CYCLES_PER_LOADABLE_BYTE))
}

fn byte_len(actor_state: &ActorState) -> u64 {
    u64::try_from(actor_state.len()).expect("an actor state's length fits u64")
}

/// `program_loader_core`'s functions panic on malformed input, mirroring the assert-based style
/// every other `*_core` crate uses under its guest's sandbox. There is no zkVM sandbox here, so
/// `catch_unwind` stands in for it: a panic becomes a chargeable
/// [`LeeError::ProgramExecutionFailed`] instead of taking down the caller.
pub fn catch_program_loader_panic<T>(run: impl FnOnce() -> T) -> Result<T, LeeError> {
    catch_unwind(AssertUnwindSafe(run)).map_err(|panic| {
        let message = panic
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "program_loader panicked".to_owned());
        LeeError::ProgramExecutionFailed(message)
    })
}

fn publish(
    state: &V03State,
    introduced: &[RecoveryBinding],
    publication: Publication,
) -> Result<Publication, LeeError> {
    if let Publication::Clear(body) = &publication {
        ensure!(
            state.bound_note(introduced, body.to.account_id).is_some(),
            LeeError::UnboundAsyncDestination { actor: body.to }
        );
    }
    Ok(publication)
}

fn settle(
    mut backend: PublicBackend<'_>,
    execute: impl FnOnce(&mut PublicBackend<'_>) -> Result<PublicOutcome, LeeError>,
    block_id: BlockId,
    timestamp: Timestamp,
    mut diff: StateDiff,
) -> Result<StateDiff, LeeError> {
    let PublicOutcome {
        validity,
        accounts,
        events,
        async_messages,
    } = execute(&mut backend)?;
    ensure!(
        validity.is_valid_at(block_id, timestamp),
        LeeError::OutOfValidityWindow
    );
    let state = backend.state();
    // An account first reached here is registered even when its handler leaves it empty.
    diff.public_diff = accounts
        .into_iter()
        .filter_map(|(account_id, data)| {
            let pre = state.get_account_by_id_ref(account_id);
            let executed = !data.actor_states.is_empty();
            let mut post = pre.cloned().unwrap_or_default();
            post.data.update(&data);
            let changed = pre.map_or(executed, |pre| *pre != post);
            changed.then_some((account_id, post))
        })
        .collect();
    // A signer's key is rotated when the diff is applied, which would overwrite a key a message
    // set in this transaction.
    for &(signer, _) in &diff.signers {
        if let Some(post) = diff.public_diff.get(&signer) {
            let post = post.data.actor_state(signature_program_id());
            let unchanged = state.get_account_by_id_ref(signer).map_or_else(
                || post.is_empty(),
                |pre| pre.data.actor_state(signature_program_id()) == post,
            );
            ensure!(
                unchanged,
                InvalidProgramBehaviorError::SignerKeySetByMessage { account_id: signer }
            );
        }
    }
    diff.new_commitments.extend(backend.finish()?);
    diff.events = events
        .into_iter()
        .map(|(actor, event)| TransactionEvent {
            account_id: actor.program_account_id,
            event,
        })
        .collect();
    diff.published = async_messages
        .into_iter()
        .map(|body| publish(state, &diff.recovery_bindings, Publication::Clear(body)))
        .collect::<Result<_, _>>()?;
    Ok(diff)
}

fn evidence(
    signers: &[Signer],
    admission_evidence: &[PublicAccountEvidence],
) -> BTreeSet<AccountId> {
    signers
        .iter()
        .map(|&(signer, _)| signer)
        .chain(
            admission_evidence
                .iter()
                .filter_map(PublicAccountEvidence::account_id),
        )
        .collect()
}

/// Validates the witness set and replay nonces of a public transaction against
/// `state`, returning each signer and its next key.
fn authenticate_public_transaction_signers(
    tx: &PublicTransaction,
    state: &V03State,
) -> Result<Vec<Signer>, LeeError> {
    tx.check_stateless()?;
    let message = tx.message();
    authenticate_signers(state, &message.nonces, tx.witness_set().entries(), |next| {
        message.message_with_keys(&state.zone(), next)
    })
}

/// Checks the replay nonces of the signers `nonces` names, then authenticates entry i against the
/// i-th signer's current key over the message with every signer's next key, returning each
/// signer's next key. `entries` pair with `nonces` one to one: the caller has run the
/// transaction's stateless check.
fn authenticate_signers(
    state: &V03State,
    nonces: &BTreeMap<AccountId, Nonce>,
    entries: &[WitnessEntry],
    message_with_keys: impl FnOnce(&[SigningKeyState]) -> [u8; 32],
) -> Result<Vec<Signer>, LeeError> {
    check_nonces(state, nonces)?;
    let next_keys: Vec<SigningKeyState> = entries.iter().map(|entry| entry.next).collect();
    let message_with_keys = message_with_keys(&next_keys);
    nonces
        .keys()
        .zip(entries)
        .map(|(&signer, entry)| {
            authenticate_signer(state, signer, entry, &message_with_keys).map(|next| (signer, next))
        })
        .collect()
}

/// Authenticates `signer`'s witness entry against its current key: the stored one, or at nonce 0
/// without one, the initial key prefixing the entry. Returns the signer's next key.
fn authenticate_signer(
    state: &V03State,
    signer: AccountId,
    entry: &WitnessEntry,
    message_with_keys: &[u8; 32],
) -> Result<SigningKeyState, LeeError> {
    let refused = |reason: String| {
        LeeError::InvalidInput(format!("Signer {signer} fails authentication: {reason}"))
    };
    let account = state.get_account_by_id_ref(signer);
    let stored = account
        .map(|account| SignatureState::stored(account.data.actor_state(signature_program_id())))
        .transpose()?
        .flatten()
        .map(|stored| stored.key);
    let nonce = account.map_or_else(Nonce::default, |account| account.nonce);
    ensure!(
        stored.is_some() || nonce == Nonce::default(),
        refused(format!("no key is stored at nonce {}", nonce.0))
    );
    let (current, auth_data) = current_key(stored, signer, &entry.auth_data)
        .map_err(|error| refused(error.to_string()))?;
    authenticate(&current, message_with_keys, auth_data, &entry.next)
        .map_err(|error| refused(error.to_string()))
}

/// The admission check of a transaction's signers against the head state: a signer whose nonce is
/// below its account's is refused, one at its account's nonce is authenticated against its current
/// key, and one above it is authenticated against `pending(account, nonce)`, the key a pending
/// transaction commits it to at that nonce, or refused when there is none. Refusals at the head
/// are checked first, so they take precedence.
fn authenticate_signers_at_head(
    state: &V03State,
    nonces: &BTreeMap<AccountId, Nonce>,
    entries: &[WitnessEntry],
    message_with_keys: impl FnOnce(&[SigningKeyState]) -> [u8; 32],
    pending: impl Fn(AccountId, Nonce) -> Option<SigningKeyState>,
) -> Result<(), HeadAuthError> {
    let next_keys: Vec<SigningKeyState> = entries.iter().map(|entry| entry.next).collect();
    let message_with_keys = message_with_keys(&next_keys);
    let signers: Vec<_> = nonces
        .iter()
        .zip(entries)
        .map(|((&signer, &nonce), entry)| {
            let head = state
                .get_account_by_id_ref(signer)
                .map_or_else(Nonce::default, |account| account.nonce);
            (signer, nonce, head, entry)
        })
        .collect();
    for &(signer, nonce, head, entry) in &signers {
        if nonce.0 < head.0 {
            return Err(HeadAuthError::AtHead(LeeError::InvalidInput(format!(
                "Signer {signer}'s nonce {} is below its account's nonce {}",
                nonce.0, head.0
            ))));
        }
        if nonce == head {
            authenticate_signer(state, signer, entry, &message_with_keys)
                .map_err(HeadAuthError::AtHead)?;
        }
    }
    for &(signer, nonce, head, entry) in &signers {
        if nonce.0 > head.0 {
            let key = pending(signer, nonce).ok_or_else(|| {
                HeadAuthError::Pending(LeeError::InvalidInput(format!(
                    "Signer {signer}'s nonce {} is ahead of its account's nonce {} with no pending \
                     transaction before it",
                    nonce.0, head.0
                )))
            })?;
            let (current, auth_data) =
                current_key(Some(key), signer, &entry.auth_data).expect("a known key is current");
            authenticate(&current, &message_with_keys, auth_data, &entry.next).map_err(
                |error| {
                    HeadAuthError::Pending(LeeError::InvalidInput(format!(
                        "Signer {signer} fails authentication against its pending key: {error}"
                    )))
                },
            )?;
        }
    }
    Ok(())
}

/// [`authenticate_signers_at_head`] for a transaction's public signers.
pub fn authenticate_transaction_at_head(
    tx: &impl SignedTransaction,
    state: &V03State,
    pending: impl Fn(AccountId, Nonce) -> Option<SigningKeyState>,
) -> Result<(), HeadAuthError> {
    tx.check_stateless()
        .map_err(|err| HeadAuthError::Definitive(err.into()))?;
    authenticate_signers_at_head(
        state,
        tx.nonces(),
        tx.witness_entries(),
        |next| tx.message_with_keys(&state.zone(), next),
        pending,
    )
}

fn check_nonces(state: &V03State, nonces: &BTreeMap<AccountId, Nonce>) -> Result<(), LeeError> {
    for (account_id, nonce) in nonces {
        let current_nonce = state
            .get_account_by_id_ref(*account_id)
            .map_or_else(Nonce::default, |account| account.nonce);
        ensure!(
            current_nonce == *nonce,
            LeeError::InvalidInput("Nonce mismatch".into())
        );
    }
    Ok(())
}

fn check_privacy_preserving_circuit_proof_is_valid(
    state: &V03State,
    proof: &Proof,
    public_context: &PublicExecutionContext,
    execution: &ProvenExecution,
    dev_proofs: DevProofs,
) -> Result<(), LeeError> {
    // Anchor each `Disclosed` claim to real chain state: the message must name the image its
    // account holds now, which is also what the receipt has to have committed to.
    // `Undisclosed`'s membership check already happened in-circuit; the one thing left to check
    // here is that its `root` is one the commitment tree has actually had.
    for claim in &execution.program_image_claims {
        match claim {
            ProgramImageClaim::Disclosed {
                account_id,
                image_id,
            } => {
                let live = state.get_program_image_id(*account_id).ok_or_else(|| {
                    LeeError::InvalidInput(format!("Unknown program {account_id}"))
                })?;
                ensure!(live == *image_id, LeeError::InvalidPrivacyPreservingProof);
            }
            ProgramImageClaim::Undisclosed { root } => {
                ensure!(
                    state.is_known_commitment_root(root),
                    LeeError::InvalidInput("Unrecognized commitment set digest".to_owned())
                );
            }
        }
    }
    proof
        .is_valid_for(public_context, execution, dev_proofs)
        .then_some(())
        .ok_or(LeeError::InvalidPrivacyPreservingProof)
}

fn n_unique<T: Eq + Hash>(data: &[T]) -> usize {
    let set: HashSet<&T> = data.iter().collect();
    set.len()
}

#[cfg(test)]
mod tests;
