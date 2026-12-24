use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use lee::{
    AccountId, Actor, Authority, DevProofs, SignedTransaction as _, V03State, ValidatedStateDiff,
    encoding::privacy_preserving_transaction::MAX_BOUNDARY_STEPS,
};
use lee_core::{
    BlockId, Timestamp,
    account::Balance,
    execution_state::BoundaryStep,
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::{Publication, TransactionEvent},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::HashType;

/// The largest `max_block_size` any chain can set, so no includable transaction is bigger.
pub const MAX_SUBMITTED_LEN: u64 = sequencer_stake_core::MAX_MAX_BLOCK_SIZE;

// A journal echoes the message it answers, so any submittable message leaves room to answer it.
const _: () = assert!(2 * MAX_SUBMITTED_LEN < lee::MAX_JOURNAL);

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "both variants are whole transactions whose bulk is on the heap; the inline \
              difference is a few hundred bytes, and boxing one would touch every match"
)]
pub enum LeeTransaction {
    Public(lee::PublicTransaction),
    PrivacyPreserving(lee::PrivacyPreservingTransaction),
}

impl Serialize for LeeTransaction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::borsh_base64::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for LeeTransaction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::borsh_base64::deserialize(deserializer)
    }
}

/// The ingress form of [`LeeTransaction`]: same JSON, decoded under a byte cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SubmittedTransaction(pub LeeTransaction);

impl From<LeeTransaction> for SubmittedTransaction {
    fn from(tx: LeeTransaction) -> Self {
        Self(tx)
    }
}

impl<'de> Deserialize<'de> for SubmittedTransaction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = crate::borsh_base64::decode(deserializer, MAX_SUBMITTED_LEN)?;
        LeeTransaction::from_ingress_bytes(&bytes)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

impl LeeTransaction {
    /// The bytes the transaction's storage is charged for: its serialized size, with a
    /// privacy-preserving transaction's proof counted at the fixed [`PROOF_BYTES`] it may not
    /// exceed.
    ///
    /// [`PROOF_BYTES`]: fee_core::market::PROOF_BYTES
    pub fn charged_bytes(&self) -> borsh::io::Result<u64> {
        let size =
            u64::try_from(borsh::object_length(self)?).expect("a transaction's size fits u64");
        Ok(match self {
            Self::Public(_) => size,
            // Classification refuses a longer proof, so a shorter one (a dev-mode receipt, or none
            // when the wallet measures before proving) is charged as a real one.
            Self::PrivacyPreserving(tx) => {
                let proof = u64::try_from(tx.witness_set().proof().size())
                    .expect("a proof's size fits u64");
                size.saturating_sub(proof)
                    .saturating_add(fee_core::market::PROOF_BYTES)
            }
        })
    }

    /// Whether a declared fee's payer is a signer; a transaction declaring none always is.
    #[must_use]
    pub fn is_fee_authorized(&self) -> bool {
        match self {
            Self::Public(tx) => lee::is_fee_authorized(tx.message()),
            Self::PrivacyPreserving(tx) => lee::is_fee_authorized(tx.message()),
        }
    }

    /// Whether the public part can fail once the transaction is admitted.
    ///
    /// It is only `false` for a pptx that does nothing publicly except delivering its in-proof fee.
    #[must_use]
    pub fn public_part_can_fail(&self) -> bool {
        let Self::PrivacyPreserving(tx) = self else {
            return true;
        };
        let message = tx.message();
        let execution = &message.execution;
        let inbox = Actor::native_balance(system_accounts::fee_inbox_account_id());
        let delivers_fee_alone = matches!(
            execution.boundary.as_slice(),
            [BoundaryStep::PrivateToPublic(delivery), BoundaryStep::EndPublicSubtree]
                if delivery.envelope.to == inbox
        );
        // A sealed publication is checked by the proof; a clear one against the state.
        let publishes_clear = execution
            .async_messages
            .iter()
            .any(|publication| matches!(publication, Publication::Clear(_)));
        // The proof enforces private promotions only; an unreached public one fails settlement.
        let promotes = !message.public_context.promotions.is_empty();
        execution.public_root.is_some() || !delivers_fee_alone || publishes_clear || promotes
    }

    #[must_use]
    pub const fn public_call(&self) -> Option<(Actor, &[u8])> {
        let Self::Public(tx) = self else {
            return None;
        };
        let root = &tx.message().execution.root;
        Some((root.to, root.message.as_slice()))
    }

    #[must_use]
    pub fn hash(&self) -> HashType {
        HashType(match self {
            Self::Public(tx) => tx.hash(),
            Self::PrivacyPreserving(tx) => tx.hash(),
        })
    }

    #[must_use]
    pub const fn kind(&self) -> TxKind {
        match self {
            Self::Public(_) => TxKind::Public,
            Self::PrivacyPreserving(_) => TxKind::PrivacyPreserving,
        }
    }

    #[must_use]
    pub fn affected_public_account_ids(&self) -> Vec<AccountId> {
        match self {
            Self::Public(tx) => tx.affected_public_account_ids(),
            Self::PrivacyPreserving(tx) => tx.affected_public_account_ids(),
        }
    }

    // TODO: Introduce type-safe wrapper around checked transaction, e.g. CheckedTransaction
    pub fn transaction_stateless_check(self) -> Result<Self, TransactionMalformationError> {
        match &self {
            Self::Public(tx) => tx.check_stateless()?,
            Self::PrivacyPreserving(tx) => {
                let steps = tx.longest_boundary();
                if steps > MAX_BOUNDARY_STEPS {
                    return Err(TransactionMalformationError::BoundaryTooLong {
                        steps,
                        max: MAX_BOUNDARY_STEPS,
                    });
                }
                tx.check_stateless()?
            }
        };
        Ok(self)
    }

    /// Bounded decode for submitted transactions only; blocks keep the canonical decode.
    pub fn from_ingress_bytes(bytes: &[u8]) -> Result<Self, lee::error::LeeError> {
        match bytes.split_first() {
            Some((1, inner)) => Ok(Self::PrivacyPreserving(
                lee::PrivacyPreservingTransaction::from_ingress_bytes(inner)?,
            )),
            _ => Ok(borsh::from_slice(bytes)?),
        }
    }

    /// Authenticates the signers against `state` and, ahead of it, against `pending` keys (see
    /// [`lee::authenticate_transaction_at_head`]).
    pub fn authenticate_at_head(
        &self,
        state: &V03State,
        pending: impl Fn(
            lee::AccountId,
            lee_core::account::Nonce,
        ) -> Option<lee_core::signing_key::SigningKeyState>,
    ) -> Result<(), lee::HeadAuthError> {
        match self {
            Self::Public(tx) => lee::authenticate_transaction_at_head(tx, state, pending),
            Self::PrivacyPreserving(tx) => {
                lee::authenticate_transaction_at_head(tx, state, pending)
            }
        }
    }

    /// Validates the transaction against the current state and returns the resulting diff
    /// without applying it. Rejects transactions that modify clock, fee or bridge accounts,
    /// whether directly or indirectly via chain calls.
    ///
    /// This check is required for all user transactions. Only sequencer transactions may bypass
    /// this check.
    pub fn validate_on_state(
        &self,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        dev_proofs: DevProofs,
    ) -> Result<ValidatedStateDiff, lee::error::LeeError> {
        let diff = self.compute_state_diff(state, block_id, timestamp, dev_proofs)?;
        validate_no_restricted_account_modification(self, state, &diff)?;
        validate_bridge_account_modification(state, &diff, matches!(self, Self::Public(_)))?;
        Ok(diff)
    }

    /// Computes the validated state diff. Shared by [`Self::validate_on_state`]
    /// (which adds the system-account guards) and [`Self::execute_on_state`].
    pub fn compute_state_diff(
        &self,
        state: &V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        dev_proofs: DevProofs,
    ) -> Result<ValidatedStateDiff, lee::error::LeeError> {
        match self {
            Self::Public(tx) => {
                ValidatedStateDiff::from_public_transaction(tx, state, block_id, timestamp)
            }
            Self::PrivacyPreserving(tx) => {
                ValidatedStateDiff::from_privacy_preserving_transaction_metered(
                    tx,
                    state,
                    block_id,
                    timestamp,
                    lee::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
                    dev_proofs,
                )
                .map(|(diff, _charge)| diff)
            }
        }
    }

    /// Validates the transaction against the current state, rejects modifications to the clock
    /// system account, and applies the resulting diff to the state.
    pub fn execute_check_on_state(
        self,
        state: &mut V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        dev_proofs: DevProofs,
    ) -> Result<Self, lee::error::LeeError> {
        let diff = self
            .validate_on_state(state, block_id, timestamp, dev_proofs)
            .inspect_err(|err| warn!(error = ?err, "Error at transition"))?;
        state.apply_state_diff(diff)?;
        Ok(self)
    }

    /// Executes the transaction against the current state and applies the resulting diff,
    /// without the system-account guards enforced by [`Self::execute_check_on_state`].
    ///
    /// Returns the events the transaction emitted.
    pub fn execute_on_state(
        &self,
        state: &mut V03State,
        block_id: BlockId,
        timestamp: Timestamp,
        dev_proofs: DevProofs,
    ) -> Result<Vec<TransactionEvent>, lee::error::LeeError> {
        let diff = self
            .compute_state_diff(state, block_id, timestamp, dev_proofs)
            .inspect_err(|err| warn!(error = ?err, "Error at transition"))?;
        state.apply_state_diff(diff)
    }
}

impl From<lee::PublicTransaction> for LeeTransaction {
    fn from(value: lee::PublicTransaction) -> Self {
        Self::Public(value)
    }
}

impl From<lee::PrivacyPreservingTransaction> for LeeTransaction {
    fn from(value: lee::PrivacyPreservingTransaction) -> Self {
        Self::PrivacyPreserving(value)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub enum TxKind {
    Public,
    PrivacyPreserving,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TransactionMalformationError {
    #[error(transparent)]
    Invalid(#[from] lee::InvalidTransaction),
    #[error("Failed to decode transaction with hash: {tx:?}")]
    FailedToDecode { tx: HashType },
    #[error("Transaction size {size} exceeds maximum allowed size of {max} bytes")]
    TransactionTooLarge { size: usize, max: usize },
    #[error("Boundary of {steps} steps exceeds the admitted {max}")]
    BoundaryTooLong { steps: usize, max: usize },
}

/// A struct encoding a vector of transaction events alongside a fingerprint of a
/// transaction which emitted it relative to the block it was in.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TxEvents {
    // Index of an emitting transaction in a block.
    pub tx_index: u32,
    // Hash of the emitting transaction.
    pub tx_hash: HashType,
    // Vector of events in the order of emission.
    pub events: Vec<TransactionEvent>,
}

/// How a [`fee_invocation`] pays the block's producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeePayee {
    /// Declared, so the producer's credits execute at once.
    Present(AccountId),
    /// Undeclared, so the producer's credits are published under its recovery binding.
    Bound(AccountId),
}

impl FeePayee {
    /// Pays `producer` at once when its account is present and under its recovery binding when it
    /// has one; `None` when `state` offers neither.
    #[must_use]
    pub fn for_producer(state: &V03State, producer: AccountId) -> Option<Self> {
        if state.get_account_by_id_ref(producer).is_some() {
            Some(Self::Present(producer))
        } else {
            state
                .recovery_binding(producer)
                .map(|_| Self::Bound(producer))
        }
    }

    #[must_use]
    pub const fn producer(self) -> AccountId {
        match self {
            Self::Present(producer) | Self::Bound(producer) => producer,
        }
    }
}

/// Builds the clock transaction required exactly once, at the end of each block.
///
/// Uses the header's ID and timestamp so followers reconstruct the same transaction.
/// The clock checks that the proposed block ID advances its stored ID by one.
#[must_use]
pub fn clock_invocation(block_id: BlockId, timestamp: Timestamp) -> lee::PublicTransaction {
    let clock = system_accounts::clock_actor();
    let message = lee::public_transaction::Message::try_new(
        clock,
        vec![(clock, Authority::None)],
        BTreeMap::new(),
        clock_core::Message::Tick {
            timestamp,
            block_id,
        },
    )
    .expect("Clock invocation message should always be constructable");
    lee::PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    )
}

/// Whether `tx` is a sequencer-injected system transaction.
///
/// Identified by shape: an empty witness set invoking the bridge deposit,
/// `system_upgrader`, or a sequencer-stake `Slash` / `FinalizeUnstake`, the
/// transactions only the sequencer builds. Fee- and cap-exempt: none has a
/// payer to charge. Shared by the sequencer (build) and the transition (replay)
/// so the two can never disagree.
///
/// The stake shapes authorize nothing by themselves: a `Slash` needs 2/3
/// committee approvals and removes the key, a `FinalizeUnstake` consumes the
/// pending unstake of a charged `UnstakeRequest`. Neither replays, and a failing
/// exempt transaction invalidates its block.
#[must_use]
pub fn is_system_injection(tx: &LeeTransaction) -> bool {
    let LeeTransaction::Public(public_tx) = tx else {
        return false;
    };
    if !public_tx.witness_set().entries().is_empty() {
        return false;
    }
    let lee::RootCall { to, message } = &public_tx.message().execution.root;
    let program_account_id = to.program_account_id;
    if program_account_id == programs::bridge_account_id() {
        return matches!(
            borsh::from_slice::<bridge_core::Message>(message),
            Ok(bridge_core::Message::Deposit { .. })
        );
    }
    if program_account_id == programs::sequencer_stake_account_id() {
        return to.account_id == system_accounts::sequencer_stake_config_account_id()
            && matches!(
                borsh::from_slice::<sequencer_stake_core::Message>(message),
                Ok(sequencer_stake_core::Message::Slash { .. }
                    | sequencer_stake_core::Message::FinalizeUnstake { .. })
            );
    }
    crate::system_upgrades::is_system_upgrader_tx(tx)
}

/// The L1 op id of the deposit `tx` mints, when it is an injected bridge deposit.
#[must_use]
pub fn injected_deposit_op_id(tx: &LeeTransaction) -> Option<[u8; 32]> {
    if !is_system_injection(tx) {
        return None;
    }
    let (to, message) = tx.public_call()?;
    if to.program_account_id != programs::bridge_account_id() {
        return None;
    }
    match borsh::from_slice::<bridge_core::Message>(message).ok()? {
        bridge_core::Message::Deposit {
            l1_deposit_op_id, ..
        } => Some(l1_deposit_op_id),
        bridge_core::Message::Withdraw { .. } => None,
    }
}

/// Returns the canonical Fee Program invocation transaction for the given block fee summary.
///
/// Every valid block must contain exactly one occurrence of this transaction as its
/// second-to-last transaction, immediately before the clock invocation. The producer
/// account rides in the message so the guest can pay it.
///
/// `payout` is the producer's smoothed share, proposed here and required by the fee-state
/// effect to equal what the real state's own market update returns; derive it with
/// `chain_state::apply::block_payout`.
#[must_use]
pub fn fee_invocation(
    summary: fee_core::BlockFeeSummary,
    payout: Balance,
    payee: FeePayee,
) -> lee::PublicTransaction {
    let fee_state = fee_state_actor();
    // The fee state, the balances of the escrow and inbox, and a present producer's balance.
    let public_actors = [
        fee_state,
        Actor::native_balance(system_accounts::fee_escrow_account_id()),
        Actor::native_balance(system_accounts::fee_inbox_account_id()),
    ]
    .into_iter()
    .chain(match payee {
        FeePayee::Present(producer) => Some(Actor::native_balance(producer)),
        FeePayee::Bound(_) => None,
    })
    .map(|actor| (actor, Authority::None));
    let message = lee::public_transaction::Message::try_new(
        fee_state,
        public_actors,
        BTreeMap::new(),
        fee_core::Message::Distribute {
            summary,
            payout,
            producer: payee.producer(),
        },
    )
    .expect("Fee invocation message should always be constructable");
    lee::PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    )
}

/// The payee of a [`fee_invocation`]: its producer, present when the transaction declares it.
#[must_use]
pub fn fee_invocation_payee(fee_tx: &lee::PublicTransaction) -> Option<FeePayee> {
    let Ok(fee_core::Message::Distribute { producer, .. }) =
        borsh::from_slice(&fee_tx.message().execution.root.message)
    else {
        return None;
    };
    Some(
        if fee_tx
            .message()
            .public_context
            .runs_publicly(Actor::native_balance(producer))
        {
            FeePayee::Present(producer)
        } else {
            FeePayee::Bound(producer)
        },
    )
}

fn fee_state_actor() -> Actor {
    Actor::new(
        system_accounts::fee_state_account_id(),
        programs::fee_account_id(),
    )
}

/// Validates that the block reward target is not a restricted system account.
///
/// This is needed because the producer chooses its own payout account.
pub fn validate_reward_target(target: AccountId) -> Result<(), String> {
    let is_restricted = system_accounts::restricted_account_ids()
        .into_iter()
        .chain(std::iter::once(system_accounts::bridge_account_id()))
        .any(|id| id == target);
    if is_restricted {
        Err(format!(
            "reward target {target} is a restricted system account"
        ))
    } else {
        Ok(())
    }
}

/// The fee reserve: hold `amount` from `payer` in the fee inbox.
///
/// Runs the native token program as a fee-settlement invocation authorized by
/// the payer's fee declaration; the returned message carries only the program,
/// accounts, and instruction the invocation needs.
#[must_use]
pub fn fee_reserve_invocation(payer: AccountId, amount: u128) -> lee::public_transaction::Message {
    let inbox = Actor::native_balance(system_accounts::fee_inbox_account_id());
    lee::public_transaction::Message::try_new(
        Actor::native_balance(payer),
        vec![
            (Actor::native_balance(payer), Authority::Signer),
            (inbox, Authority::None),
        ],
        BTreeMap::new(),
        lee_core::native_token::Message::Transfer {
            to: inbox.account_id,
            amount,
        },
    )
    .expect("Fee reserve message should always be constructable")
}

/// The fee refund: return `amount` from the fee inbox to `payer`.
#[must_use]
pub fn fee_refund_invocation(payer: AccountId, amount: u128) -> lee::public_transaction::Message {
    refund_invocation(payer, amount, Some(Actor::native_balance(payer)))
}

/// A refund to a private payer: its native actor is left undeclared, so the
/// inbox's credit is published as a message the payer's wallet consumes.
#[must_use]
pub fn private_fee_refund_invocation(
    payer: AccountId,
    amount: u128,
) -> lee::public_transaction::Message {
    refund_invocation(payer, amount, None)
}

fn refund_invocation(
    payer: AccountId,
    amount: u128,
    payee: Option<Actor>,
) -> lee::public_transaction::Message {
    let fee_state = fee_state_actor();
    lee::public_transaction::Message::try_new(
        fee_state,
        [
            fee_state,
            Actor::native_balance(system_accounts::fee_inbox_account_id()),
        ]
        .into_iter()
        .chain(payee)
        .map(|actor| (actor, Authority::None)),
        BTreeMap::new(),
        fee_core::Message::Refund { amount, payer },
    )
    .expect("Fee refund message should always be constructable")
}

/// Rejects a diff that modifies any always-restricted system account (the clock
/// account or the fee subsystem's accounts).
///
/// These are written only by their sequencer-forced invocations, never by a user
/// transaction. Enforcing this on the apply/settlement path as well as the
/// builder is what stops a block author from draining the fee inbox/escrow with a
/// user-section fee-program invocation that honest followers would otherwise
/// apply.
///
/// The one exception is a private transaction's in-proof fee, which may only raise the inbox's
/// native balance; settlement holds the raise to the proof's reserve
/// ([`validate_private_fee_credit`]).
///
/// The bridge account has its own increase-only rule ([`validate_bridge_account_modification`]) and
/// is not included here.
fn validate_no_restricted_account_modification(
    tx: &LeeTransaction,
    state: &V03State,
    diff: &ValidatedStateDiff,
) -> Result<(), lee::error::LeeError> {
    let fee_inbox = system_accounts::fee_inbox_account_id();
    for account_id in system_accounts::restricted_account_ids() {
        let in_proof_fee = account_id == fee_inbox
            && matches!(tx, LeeTransaction::PrivacyPreserving(private_tx) if private_tx.message().fee.is_none())
            && diff.public_diff().get(&account_id).is_some_and(|post| {
                native_balance_only_increased(&state.get_account_by_id(account_id), post)
            });
        if !in_proof_fee {
            validate_doesnt_modify_account(state, diff, account_id)?;
        }
    }
    Ok(())
}

/// Rejects a private transaction's diff unless it raises the fee inbox by exactly `reserve`.
///
/// Classify reads the reserve off the proof's one crossing into the inbox, but the public part may
/// also credit the inbox from public execution, which no crossing records. Any such extra would
/// leave the inbox above the block's revenue, which the fee distribution refuses.
pub fn validate_private_fee_credit(
    state: &V03State,
    diff: &ValidatedStateDiff,
    reserve: Balance,
) -> Result<(), lee::error::LeeError> {
    let fee_inbox = system_accounts::fee_inbox_account_id();
    let balance = |account: &lee::Account| account.data.native_balance().ok();
    let pre = state.get_account_by_id(fee_inbox);
    let credited = diff
        .public_diff()
        .get(&fee_inbox)
        .and_then(balance)
        .zip(balance(&pre))
        .and_then(|(after, before)| after.checked_sub(before));
    if credited == Some(reserve) {
        Ok(())
    } else {
        Err(lee::error::LeeError::InvalidInput(format!(
            "Private transaction credits the fee inbox {credited:?} instead of its reserve \
             {reserve}"
        )))
    }
}

fn validate_doesnt_modify_account(
    state: &V03State,
    diff: &ValidatedStateDiff,
    account_id: AccountId,
) -> Result<(), lee::error::LeeError> {
    if diff
        .public_diff()
        .get(&account_id)
        .is_some_and(|post| *post != state.get_account_by_id(account_id))
    {
        Err(lee::error::LeeError::InvalidInput(format!(
            "Transaction modifies restricted system account {account_id}"
        )))
    } else {
        Ok(())
    }
}

fn validate_bridge_account_modification(
    state: &V03State,
    diff: &ValidatedStateDiff,
    is_public_tx: bool,
) -> Result<(), lee::error::LeeError> {
    // Bridge state, deposit receipts included, is written only by an injected deposit.
    let bridge_program = programs::bridge_account_id();
    if let Some(account_id) = diff.public_diff().iter().find_map(|(account_id, post)| {
        (state
            .get_account_by_id_ref(*account_id)
            .and_then(|pre| pre.data.actor_states.get(&bridge_program))
            != post.data.actor_states.get(&bridge_program))
        .then_some(account_id)
    }) {
        return Err(lee::error::LeeError::InvalidInput(format!(
            "Transaction writes bridge state on {account_id}"
        )));
    }

    let bridge_account_id = system_accounts::bridge_account_id();
    let pre = state.get_account_by_id(bridge_account_id);
    let Some(post) = diff.public_diff().get(&bridge_account_id) else {
        return Ok(());
    };

    if !is_public_tx {
        return Err(lee::error::LeeError::InvalidInput(format!(
            "Non-public transaction cannot modify system bridge account {bridge_account_id}"
        )));
    }

    if native_balance_only_increased(&pre, post) {
        Ok(())
    } else {
        Err(lee::error::LeeError::InvalidInput(format!(
            "Transaction modifies restricted system bridge account {bridge_account_id}"
        )))
    }
}

/// Rejects a diff that writes system state a user transaction may not: the
/// clock and fee accounts never, the bridge only by a deposit's debit.
pub fn validate_user_state_modification(
    tx: &LeeTransaction,
    state: &V03State,
    diff: &ValidatedStateDiff,
) -> Result<(), lee::error::LeeError> {
    validate_no_restricted_account_modification(tx, state, diff)?;
    let injected_program = tx
        .public_call()
        .filter(|_| is_system_injection(tx))
        .map(|(to, _)| to.program_account_id);
    if injected_program != Some(programs::bridge_account_id()) {
        validate_bridge_account_modification(state, diff, matches!(tx, LeeTransaction::Public(_)))?;
    }
    if injected_program != Some(system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID) {
        validate_no_system_registry_modification(state, diff)?;
    }
    Ok(())
}

/// Rejects a diff that changes `system_upgrader`'s registry. Every `system_upgrader` message
/// changes it, so only a `system_upgrader` transaction in the producer's shape may reach
/// `system_upgrader`: not a private transaction's public root, which no entry point or placement
/// rule sees.
fn validate_no_system_registry_modification(
    state: &V03State,
    diff: &ValidatedStateDiff,
) -> Result<(), lee::error::LeeError> {
    let registry = system_upgrader_core::registry_account_id();
    let program = system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID;
    let modified = diff.public_diff().get(&registry).is_some_and(|post| {
        state
            .get_account_by_id(registry)
            .data
            .actor_states
            .get(&program)
            != post.data.actor_states.get(&program)
    });
    if modified {
        Err(lee::error::LeeError::InvalidInput(
            "Transaction modifies system_upgrader's registry".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Whether `pre` became `post` by a pure native balance increase: nonce and
/// every other shard unchanged.
///
/// The only change a user transaction may make to the bridge escrow (legit
/// deposits debit it, but they are sequencer-injected) or, for a private
/// transaction, to the fee inbox.
#[must_use]
fn native_balance_only_increased(pre: &lee::Account, post: &lee::Account) -> bool {
    fn non_native(
        account: &lee::Account,
    ) -> impl Iterator<Item = (&lee::AccountId, &lee::ActorState)> {
        account
            .data
            .actor_states
            .iter()
            .filter(|(program, _)| **program != NATIVE_TOKEN_PROGRAM_ID)
    }
    matches!(
        (pre.data.native_balance(), post.data.native_balance()),
        (Ok(before), Ok(after)) if before < after
    ) && pre.nonce == post.nonce
        && non_native(pre).eq(non_native(post))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lee::{
        Account, AccountId, Authority, DevProofs, V03State,
        test_utils::{TestSigner, witness_for},
    };
    use lee_core::{
        account::Nonce,
        native_token::{NATIVE_TOKEN_PROGRAM_ID, encode_balance},
    };

    use super::{
        validate_bridge_account_modification, validate_doesnt_modify_account,
        validate_private_fee_credit, validate_reward_target, validate_user_state_modification,
    };
    use crate::test_utils::{create_transaction_native_token_transfer, state_and_diff};

    #[test]
    fn a_restricted_system_account_is_not_a_valid_reward_target() {
        // A plain account is a fine reward target — a producer picks its own
        // payout account.
        validate_reward_target(AccountId::new([1; 32]))
            .expect("an ordinary account is a valid reward target");

        // The restricted system accounts are rejected.
        validate_reward_target(system_accounts::bridge_account_id())
            .expect_err("the bridge is not a valid reward target");
        for fee_account in system_accounts::fee_account_ids() {
            validate_reward_target(fee_account)
                .expect_err("a fee account is not a valid reward target");
        }
        validate_reward_target(system_accounts::clock_account_id())
            .expect_err("the clock account is not a valid reward target");
    }

    #[test]
    fn bridge_guard_allows_balance_only_increase() {
        // A diff that *only* increases the bridge balance (the legitimate deposit shape)
        // must be accepted.
        let bridge_id = system_accounts::bridge_account_id();
        let pre = Account {
            nonce: Nonce(7),
            ..Account::funded(500)
        };
        let post = Account {
            nonce: pre.nonce,
            data: {
                let mut data = pre.data.clone();
                data.set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(600));
                data
            },
        };
        let (state, diff) = state_and_diff(bridge_id, pre, post);

        assert!(
            validate_bridge_account_modification(&state, &diff, true).is_ok(),
            "a balance-only increase of the bridge account must be allowed",
        );
    }

    #[test]
    fn bridge_guard_rejects_data_modification_even_when_balance_increases() {
        // A diff that changes the bridge account's data (here: the nonce) while *also*
        // increasing its balance must be rejected.
        let bridge_id = system_accounts::bridge_account_id();
        let pre = Account {
            nonce: Nonce(7),
            ..Account::funded(500)
        };
        let post = Account {
            nonce: Nonce(8),
            data: {
                let mut data = pre.data.clone();
                data.set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(600));
                data
            },
        };
        let (state, diff) = state_and_diff(bridge_id, pre, post);

        assert!(
            validate_bridge_account_modification(&state, &diff, true).is_err(),
            "modifying bridge account data must be rejected even if the balance increases",
        );
    }

    #[test]
    fn bridge_guard_rejects_zero_value_deposit() {
        // A diff that touches the bridge account without *strictly* increasing its balance
        // must be rejected — a zero-value deposit is not a real credit.
        let bridge_id = system_accounts::bridge_account_id();
        let pre = Account {
            nonce: Nonce(7),
            ..Account::funded(500)
        };
        let post = pre.clone();
        let (state, diff) = state_and_diff(bridge_id, pre, post);

        assert!(
            validate_bridge_account_modification(&state, &diff, true).is_err(),
            "a bridge diff that does not strictly increase the balance must be rejected",
        );
    }

    #[test]
    fn bridge_guard_rejects_non_public_modification() {
        // Only a public transaction may touch the bridge account at all; a
        // non-public tx (private/deployment) that produces a bridge diff — even
        // a balance-only increase — must be rejected.
        let bridge_id = system_accounts::bridge_account_id();
        let pre = Account::funded(500);
        let post = Account {
            nonce: pre.nonce,
            data: {
                let mut data = pre.data.clone();
                data.set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(600));
                data
            },
        };
        let (state, diff) = state_and_diff(bridge_id, pre, post);

        assert!(
            validate_bridge_account_modification(&state, &diff, false).is_err(),
            "a non-public transaction must not be allowed to modify the bridge account",
        );
    }

    #[test]
    fn bridge_guard_rejects_writing_a_deposit_receipt() {
        let receipt_id =
            bridge_core::deposit_receipt_account_id(programs::bridge_account_id(), [3; 32]);
        let pre = Account::default();
        let post = Account {
            nonce: pre.nonce,
            data: pre
                .data
                .clone()
                .with_actor_state(programs::bridge_account_id(), vec![1].into()),
        };
        let (state, diff) = state_and_diff(receipt_id, pre, post);

        for is_public_tx in [true, false] {
            assert!(
                validate_bridge_account_modification(&state, &diff, is_public_tx).is_err(),
                "only an injected deposit may write a receipt",
            );
        }
        validate_user_state_modification(&injected_deposit(), &state, &diff)
            .expect("an injected deposit writes its receipt");
        assert!(validate_user_state_modification(&signed_transfer(), &state, &diff).is_err());
    }

    #[test]
    fn bridge_guard_rejects_balance_decrease() {
        // The drain: a diff that debits the bridge account. This is the attack a
        // malicious block author would attempt, and the guard must reject it on
        // the apply path so followers do not accept the drained state.
        let bridge_id = system_accounts::bridge_account_id();
        let pre = Account::funded(1_000);
        let post = Account {
            nonce: pre.nonce,
            data: {
                let mut data = pre.data.clone();
                data.set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(400));
                data
            },
        };
        let (state, diff) = state_and_diff(bridge_id, pre, post);

        assert!(
            validate_bridge_account_modification(&state, &diff, true).is_err(),
            "a debit of the bridge account (a drain) must be rejected",
        );
    }

    #[test]
    fn validate_doesnt_modify_account_flags_a_changed_account() {
        // Directly exercise the system-account guard with a diff that genuinely changes a
        // clock account, then with one that leaves it untouched. The inverted comparison would
        // treat a changed account as unchanged and wave it through (and would flag an *unchanged*
        // account instead).
        let clock_id = system_accounts::clock_account_id();
        let pre = Account::funded(1_000);

        let changed = Account::funded(2_000);
        let (state, diff) = state_and_diff(clock_id, pre.clone(), changed);
        assert!(
            validate_doesnt_modify_account(&state, &diff, clock_id).is_err(),
            "a diff that changes a system account must be rejected",
        );

        let (unchanged_state, unchanged_diff) = state_and_diff(clock_id, pre.clone(), pre);
        assert!(
            validate_doesnt_modify_account(&unchanged_state, &unchanged_diff, clock_id).is_ok(),
            "a diff that leaves a system account unchanged must be accepted",
        );
    }

    #[test]
    fn system_account_ids_are_distinct_and_non_default() {
        let bridge = system_accounts::bridge_account_id();
        let clock = system_accounts::clock_account_id();
        assert_ne!(bridge, AccountId::default());
        assert!(clock != bridge && clock != AccountId::default());
    }

    #[test]
    fn validate_on_state_rejects_modifying_a_fee_account() {
        // Fee accounts are restricted the same way the clock account is: a native
        // transfer crediting any of them must be rejected.
        let sender = TestSigner::new(5);
        let sender_id = sender.account_id();
        let state = V03State::new().with_public_account_balances([(sender_id, 10_000)]);

        for fee_id in system_accounts::fee_account_ids() {
            let tx = create_transaction_native_token_transfer(sender_id, 0, fee_id, 100, &sender);
            assert!(
                tx.validate_on_state(&state, 1, 0, DevProofs::Refused)
                    .is_err(),
                "validate_on_state must reject a transfer that credits fee account {fee_id}",
            );
        }
    }

    #[test]
    fn validate_on_state_rejects_modifying_a_system_account() {
        // A native transfer that credits the clock system account *changes* that
        // account, so `validate_doesnt_modify_account` must reject it.  Catches
        // the `!=` → `==` inversion at `validate_doesnt_modify_account` (a changed
        // account would no longer be flagged) and `public_diff → HashMap::new()`
        // (an empty diff hides the modification).
        let sender = TestSigner::new(5);
        let sender_id = sender.account_id();
        let state = V03State::new().with_public_account_balances([(sender_id, 10_000)]);

        let tx = create_transaction_native_token_transfer(
            sender_id,
            0,
            system_accounts::clock_account_id(),
            100,
            &sender,
        );

        assert!(
            tx.validate_on_state(&state, 1, 0, DevProofs::Refused)
                .is_err(),
            "validate_on_state must reject a transfer that credits the clock system account",
        );
    }

    /// A bridge `Deposit` in the injection shape: empty witness set.
    fn injected_deposit() -> super::LeeTransaction {
        let bridge = programs::bridge_account_id();
        let l1_deposit_op_id = [1; 32];
        let message = lee::public_transaction::Message::try_new(
            lee::Actor::new(
                bridge_core::deposit_receipt_account_id(bridge, l1_deposit_op_id),
                bridge,
            ),
            vec![],
            BTreeMap::new(),
            bridge_core::Message::Deposit {
                l1_deposit_op_id,
                recipient_id: AccountId::new([2; 32]),
                amount: 10,
            },
        )
        .expect("deposit message");
        let witness_set = witness_for(&message, &[]);
        super::LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set))
    }

    fn signed_transfer() -> super::LeeTransaction {
        let signer = TestSigner::new(3);
        create_transaction_native_token_transfer(
            signer.account_id(),
            0,
            AccountId::new([4; 32]),
            1,
            &signer,
        )
    }

    /// The bridge losing 100 of its balance.
    fn bridge_debit() -> (V03State, lee::ValidatedStateDiff) {
        let pre = Account::funded(500);
        let mut post = pre.clone();
        post.data
            .set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(400));
        state_and_diff(system_accounts::bridge_account_id(), pre, post)
    }

    #[test]
    fn a_private_transaction_credits_the_inbox_its_reserve_and_nothing_more() {
        let credit = |amount: u128| {
            let pre = Account::funded(1_000);
            let mut post = pre.clone();
            post.data
                .set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(1_000 + amount));
            state_and_diff(system_accounts::fee_inbox_account_id(), pre, post)
        };

        let (state, diff) = credit(50);
        validate_private_fee_credit(&state, &diff, 50).unwrap();
        // A public part crediting the inbox beside the reserve, or less than the reserve.
        assert!(validate_private_fee_credit(&state, &diff, 49).is_err());
        assert!(validate_private_fee_credit(&state, &diff, 51).is_err());
    }

    #[test]
    fn only_an_injected_deposit_may_debit_the_bridge() {
        let (state, diff) = bridge_debit();
        validate_user_state_modification(&injected_deposit(), &state, &diff)
            .expect("an injected deposit debits the bridge");
        assert!(validate_user_state_modification(&signed_transfer(), &state, &diff).is_err());
    }

    /// The registry gaining a scheduled upgrade.
    fn registry_write() -> (V03State, lee::ValidatedStateDiff) {
        let pre = Account::default();
        let mut post = pre.clone();
        post.data.set_actor_state(
            system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID,
            lee::ActorState::from(vec![1]),
        );
        state_and_diff(system_upgrader_core::registry_account_id(), pre, post)
    }

    fn registry_message() -> Vec<u8> {
        borsh::to_vec(&system_upgrader_core::Message::Apply {
            name: system_upgrader_core::SystemProgramName::new(b"clock"),
            activation_height: 1,
        })
        .unwrap()
    }

    /// A `system_upgrader` transaction as the producer builds it: public, unsigned.
    fn produced_system_upgrader_tx() -> super::LeeTransaction {
        let registry = system_upgrader_core::registry_actor();
        let message = lee::public_transaction::Message::new_preserialized(
            registry,
            registry_message(),
            [(registry, Authority::None)],
            BTreeMap::new(),
            None,
        );
        let witness_set = lee::public_transaction::WitnessSet::from_raw_parts(vec![]);
        super::LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set))
    }

    /// A private transaction whose public root sends to `system_upgrader`'s registry.
    fn private_tx_rooted_at_the_registry() -> super::LeeTransaction {
        let registry = system_upgrader_core::registry_actor();
        super::LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction {
            message: lee::privacy_preserving_transaction::Message {
                public_context: lee_core::execution_state::PublicExecutionContext::new(
                    vec![(registry, Authority::None)],
                    [],
                ),
                execution: lee_core::ProvenExecution {
                    boundary: Vec::new(),
                    async_messages: Vec::new(),
                    recovery_bindings: Vec::new(),
                    public_root: Some(lee::RootCall {
                        to: registry,
                        message: registry_message(),
                    }),
                    private_actions: Vec::new(),
                    validity: lee_core::program::ValidityWindows::new_unbounded(),
                    program_image_claims: Vec::new(),
                    proven_fee: None,
                },
                nonces: BTreeMap::new(),
                fee: None,
                admission_evidence: Vec::new(),
            },
            witness_set: lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
                Vec::new(),
                lee::privacy_preserving_transaction::circuit::Proof::from_inner(Vec::new()),
            ),
        })
    }

    /// Only the producer reaches `system_upgrader`: a private transaction's public root is seen by
    /// no entry point or placement rule, so it is refused at settlement.
    #[test]
    fn only_a_produced_system_upgrader_transaction_may_change_the_registry() {
        let (state, diff) = registry_write();
        validate_user_state_modification(&produced_system_upgrader_tx(), &state, &diff)
            .expect("the producer's system_upgrader transaction changes the registry");
        assert!(
            validate_user_state_modification(&private_tx_rooted_at_the_registry(), &state, &diff)
                .is_err()
        );
        assert!(validate_user_state_modification(&signed_transfer(), &state, &diff).is_err());
    }

    fn private_transaction(steps: usize, fallback_steps: usize) -> super::LeeTransaction {
        let step = lee_core::execution_state::BoundaryStep::EndPublicSubtree;
        let mut message = lee::privacy_preserving_transaction::Message::default();
        message.execution.boundary = vec![step.clone(); steps];
        message.execution.proven_fee = Some(lee_core::ProvenFee {
            refund_to: None,
            tip: 0,
            fallback: Some(lee_core::FeeFallback {
                boundary: vec![step; fallback_steps],
                ..lee_core::FeeFallback::default()
            }),
        });
        super::LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
            message,
            lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
                vec![],
                lee::privacy_preserving_transaction::circuit::Proof::from_inner(vec![]),
            ),
        ))
    }

    #[test]
    fn a_submitted_boundary_over_the_cap_is_refused_and_an_included_one_still_decodes() {
        let json = |tx: &super::LeeTransaction| serde_json::to_value(tx).unwrap();
        for over_cap in [
            private_transaction(super::MAX_BOUNDARY_STEPS + 1, 0),
            private_transaction(0, super::MAX_BOUNDARY_STEPS + 1),
        ] {
            assert!(
                serde_json::from_value::<super::SubmittedTransaction>(json(&over_cap)).is_err()
            );
            assert_eq!(
                serde_json::from_value::<super::LeeTransaction>(json(&over_cap)).unwrap(),
                over_cap
            );
            assert_eq!(
                serde_json::to_value(super::SubmittedTransaction(over_cap.clone())).unwrap(),
                json(&over_cap)
            );
        }
    }

    #[test]
    fn a_submitted_payload_over_the_largest_block_is_refused_before_decoding() {
        let decode_error = |base64_len: u64| {
            let encoded = "A".repeat(usize::try_from(base64_len).unwrap());
            serde_json::from_value::<super::SubmittedTransaction>(serde_json::Value::String(
                encoded,
            ))
            .unwrap_err()
            .to_string()
        };
        let at_cap = super::MAX_SUBMITTED_LEN.div_euclid(3) * 4;

        assert!(!decode_error(at_cap).contains("exceeds"));
        assert!(decode_error(at_cap + 4).contains("exceeds"));
    }

    #[test]
    fn the_stateless_check_refuses_a_boundary_over_the_cap() {
        for (steps, fallback_steps) in [
            (super::MAX_BOUNDARY_STEPS + 1, 0),
            (0, super::MAX_BOUNDARY_STEPS + 1),
        ] {
            assert!(matches!(
                private_transaction(steps, fallback_steps).transaction_stateless_check(),
                Err(super::TransactionMalformationError::BoundaryTooLong { .. })
            ));
        }
    }
}
