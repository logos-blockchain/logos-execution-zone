//! The single validate-then-apply entry point used by the sequencer.
//! Pure and storage-free: callers apply on a scratch clone of state and
//! commit only on `Ok`.

use std::collections::{BTreeSet, HashSet};

use common::{
    HashType,
    block::{Block, BlockMeta, FeeReceipt, TransactionReceipt},
    transaction::{
        LeeTransaction, TxEvents, clock_invocation, fee_invocation, fee_refund_invocation,
        fee_reserve_invocation, injected_deposit_op_id, private_fee_refund_invocation,
        validate_private_fee_credit, validate_user_state_modification,
    },
};
use fee_core::{
    BlockFeeSummary,
    assess::{
        FeeTxView, fee_actual_base, fee_reserve, private_cycles_affordable, private_fee_required,
    },
    market,
    state::FeeState,
    validity::{FeeError, accumulate_exec_gas, accumulate_stor_gas, validate_static_tx},
};
use lee::{DevProofs, GENESIS_BLOCK_ID, V03State, error::LeeError};
use lee_core::{BlockId, Timestamp, program::TransactionEvent};
use sequencer_stake_core::SequencerKey;
use sha2::{Digest as _, Sha256};

use crate::{
    classify::{ClassifyError, FeeClass, classify},
    full_stake_releases,
    ingest_error::BlockIngestError,
};

/// The parent the next block must chain on.
// `l1_slot` will be added here when the `ChainState` anchor layer lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    pub block_id: u64,
    pub hash: HashType,
}

impl From<&Block> for Tip {
    fn from(block: &Block) -> Self {
        Self {
            block_id: block.header.block_id,
            hash: block.header.hash,
        }
    }
}

impl From<BlockMeta> for Tip {
    fn from(meta: BlockMeta) -> Self {
        Self {
            block_id: meta.id,
            hash: meta.hash,
        }
    }
}

impl From<&Tip> for BlockMeta {
    fn from(tip: &Tip) -> Self {
        Self {
            id: tip.block_id,
            hash: tip.hash,
        }
    }
}

/// Outcome of feeding a parsed L2 block to a validated tip.
pub enum AcceptOutcome {
    /// Chained and applied; the tip advances.
    Applied(Vec<(BlockId, Vec<TxEvents>)>),
    /// A duplicate re-delivery of an already-applied block. No state change.
    AlreadyApplied,
    /// Did not chain or failed to apply; the tip stays frozen.
    Parked(BlockIngestError),
}

/// A host failure of the executor is this node's, so it never counts against the block.
fn transition_error(tx_index: u64, err: LeeError) -> BlockIngestError {
    if let LeeError::HostFailure(reason) = err {
        BlockIngestError::HostFailure { tx_index, reason }
    } else {
        BlockIngestError::StateTransition {
            tx_index,
            reason: format!("{:#}", anyhow::Error::from(err)),
        }
    }
}

fn fallback_error(tx_index: u64, err: LeeError, broken: &BlockIngestError) -> BlockIngestError {
    let error = transition_error(tx_index, err);
    let BlockIngestError::StateTransition { reason, .. } = error else {
        return error;
    };
    BlockIngestError::StateTransition {
        tx_index,
        reason: format!("{reason}, in the fee fallback after: {broken}"),
    }
}

fn fee_error(tx_index: u64, step: &str, err: LeeError) -> BlockIngestError {
    if matches!(err, LeeError::HostFailure(_)) {
        transition_error(tx_index, err)
    } else {
        BlockIngestError::InvalidFeeClass {
            tx_index,
            reason: format!("{step} failed: {err}"),
        }
    }
}

/// Validates `block` against `tip`, then applies it to `state`.
///
/// Mutates `state` in place, so callers pass a scratch clone and commit on `Ok`.
pub fn apply_block(
    tip: Option<&Tip>,
    block: &Block,
    state: &mut V03State,
    dev_proofs: DevProofs,
) -> Result<Vec<TxEvents>, BlockIngestError> {
    validate_against_tip(tip, block)?;
    apply_block_to_state(block, state, dev_proofs)
}

/// Checks that `block` is the valid continuation of `tip`: hash integrity,
/// then block-id continuity, then `prev_block_hash` linkage. A `None` tip
/// (cold state) expects the genesis block.
pub fn validate_against_tip(tip: Option<&Tip>, block: &Block) -> Result<(), BlockIngestError> {
    let computed = block.recompute_hash();
    if computed != block.header.hash {
        return Err(BlockIngestError::HashMismatch {
            computed,
            header: block.header.hash,
        });
    }

    match tip {
        None => {
            if block.header.block_id != GENESIS_BLOCK_ID {
                return Err(BlockIngestError::UnexpectedBlockId {
                    expected: GENESIS_BLOCK_ID,
                    got: block.header.block_id,
                });
            }
        }
        Some(tip) => {
            let expected = tip
                .block_id
                .checked_add(1)
                .expect("block id should not overflow");
            if block.header.block_id != expected {
                return Err(BlockIngestError::UnexpectedBlockId {
                    expected,
                    got: block.header.block_id,
                });
            }
            if block.header.prev_block_hash != tip.hash {
                return Err(BlockIngestError::BrokenChainLink {
                    expected_prev: tip.hash,
                    got_prev: block.header.prev_block_hash,
                });
            }
        }
    }
    Ok(())
}

/// Applies a block's transactions to `state`, mapping every failure to a
/// [`BlockIngestError`] so the caller can park rather than crash. Operates in
/// place; the caller commits only on `Ok`.
///
/// On `Ok` also returns the indexed transaction events in emission order.
pub fn apply_block_to_state(
    block: &Block,
    state: &mut V03State,
    dev_proofs: DevProofs,
) -> Result<Vec<TxEvents>, BlockIngestError> {
    apply_judged_block_to_state(block, state, None, dev_proofs)
}

/// Refuses `block` unless each deposit it injects is byte for byte the one `expected` rebuilt from
/// this node's own view of L1, by deposit op id. Genesis mints are exempt.
pub fn check_injected_deposits(
    block: &Block,
    expected: impl Fn(&[u8; 32]) -> Option<HashType>,
) -> Result<(), BlockIngestError> {
    if block.header.block_id == GENESIS_BLOCK_ID {
        return Ok(());
    }
    for (tx_index, tx) in block.body.transactions.iter().enumerate() {
        let Some(op_id) = injected_deposit_op_id(tx) else {
            continue;
        };
        if expected(&op_id) != Some(tx.hash()) {
            return Err(BlockIngestError::UnbackedDeposit {
                tx_index: u64::try_from(tx_index).expect("transaction index fits in u64"),
                op_id: hex::encode(op_id),
            });
        }
    }
    Ok(())
}

/// [`apply_block_to_state`], refusing a full stake release of a key outside `finally_absent_keys`
/// when it is given.
pub fn apply_judged_block_to_state(
    block: &Block,
    state: &mut V03State,
    finally_absent_keys: Option<&BTreeSet<SequencerKey>>,
    dev_proofs: DevProofs,
) -> Result<Vec<TxEvents>, BlockIngestError> {
    let (clock_entry, front) = block
        .body
        .transactions
        .split_last()
        .ok_or(BlockIngestError::EmptyBlock)?;

    let LeeTransaction::Public(clock_tx) = clock_entry else {
        return Err(BlockIngestError::InvalidClockTransaction);
    };
    if *clock_tx != clock_invocation(block.header.block_id, block.header.timestamp) {
        return Err(BlockIngestError::InvalidClockTransaction);
    }

    let (fee_entry, user_txs) = front
        .split_last()
        .ok_or(BlockIngestError::InvalidFeeTransaction)?;
    let LeeTransaction::Public(fee_tx) = fee_entry else {
        return Err(BlockIngestError::InvalidFeeTransaction);
    };
    // The fee tx is byte-compared only after the user transactions have been
    // settled: its summary is derived from their execution.

    // At most one `system_upgrader` transaction, directly before the fee: a change takes effect
    // after every transaction in its block except the fee and clock transactions, which already
    // run the new code.
    let last_index = user_txs.len().checked_sub(1);
    if let Some(tx_index) = user_txs.iter().enumerate().position(|(index, tx)| {
        common::system_upgrades::is_system_upgrader_tx(tx) && Some(index) != last_index
    }) {
        return Err(BlockIngestError::MisplacedSystemUpgraderTransaction {
            tx_index: tx_index.try_into().expect("tx index fits in u64"),
        });
    }

    let opening = opening_fee_state(state);
    let mut summary = BlockFeeSummary::default();
    let mut block_events = Vec::new();
    let mut receipts = Vec::with_capacity(user_txs.len());

    let is_genesis = block.header.block_id == GENESIS_BLOCK_ID;
    for (tx_index, transaction) in user_txs.iter().enumerate() {
        let tx_index_u64 = u64::try_from(tx_index).expect("tx index fits in u64");

        // Genesis transactions transition directly; every other user transaction
        // settles its fee. Both surface the events their execution emitted.
        let (events, receipt) = if is_genesis {
            let LeeTransaction::Public(public_tx) = transaction else {
                return Err(BlockIngestError::NonPublicGenesisTransaction);
            };
            let events = state
                .transition_from_public_transaction(
                    public_tx,
                    block.header.block_id,
                    block.header.timestamp,
                )
                .map_err(|err| transition_error(tx_index_u64, err))?;
            (events, TransactionReceipt::EXEMPT)
        } else {
            let entries_before = finally_absent_keys
                .filter(|_| !full_stake_releases::releases_no_stake(transaction))
                .map(|_| full_stake_releases::stake_entries(state));
            let (events, receipt) = settle_transaction(
                transaction,
                state,
                &opening,
                block.header.block_id,
                block.header.timestamp,
                tx_index_u64,
                &mut summary,
                dev_proofs,
            )?;
            if let (Some(allowed), Some(before)) = (finally_absent_keys, entries_before) {
                let after = full_stake_releases::stake_entries(state);
                let released = full_stake_releases::full_releases(&before, &after);
                if let Some(key) = released.iter().find(|key| !allowed.contains(key)) {
                    return Err(BlockIngestError::UnfinalizedRelease {
                        tx_index: tx_index_u64,
                        key: hex::encode(key.to_bytes()),
                    });
                }
            }
            (events, receipt)
        };
        receipts.push(receipt);
        collect_tx_events(&mut block_events, tx_index, transaction, events);
    }
    let listed = &block.body.receipts;
    if let Some(tx_index) =
        (0..listed.len().max(receipts.len())).find(|&i| listed.get(i) != receipts.get(i))
    {
        return Err(BlockIngestError::ReceiptMismatch {
            tx_index: u64::try_from(tx_index).expect("tx index fits in u64"),
            listed: listed.get(tx_index).copied().map(Box::new),
            settled: receipts.get(tx_index).copied().map(Box::new),
        });
    }

    // The block an upgrade activates in must carry its `Apply`.
    if let Some(name) = common::system_upgrades::due_at(state, block.header.block_id)? {
        return Err(BlockIngestError::MissedSystemUpgrade {
            name: String::from_utf8_lossy(name.as_bytes())
                .trim_end_matches('\0')
                .to_owned(),
        });
    }

    // The forced fee transaction must carry exactly the summary this block's
    // settlement produced. Its reward target rides inside the tx; the
    // byte-compare pins the summary and tx shape. The producer chooses that
    // account freely, like a coinbase output, but it must not be a restricted
    // system account: the fee tx settles via the direct transition, bypassing
    // the user-tx restricted-account guards, so without this floor a producer
    // could credit the bridge and decouple its balance from L1 deposits.
    let payee = common::transaction::fee_invocation_payee(fee_tx)
        .ok_or(BlockIngestError::InvalidFeeTransaction)?;
    if *fee_tx != fee_invocation(summary, block_payout(&opening, &summary), payee) {
        return Err(BlockIngestError::InvalidFeeTransaction);
    }
    common::transaction::validate_reward_target(payee.producer())
        .map_err(|reason| BlockIngestError::InvalidRewardTarget { reason })?;

    let fee_events = state
        .transition_from_public_transaction(fee_tx, block.header.block_id, block.header.timestamp)
        .map_err(|err| {
            transition_error(
                user_txs.len().try_into().expect("tx index fits in u64"),
                err,
            )
        })?;
    collect_tx_events(&mut block_events, user_txs.len(), fee_entry, fee_events);

    // Clock events are collected separately. The clock program currently emits
    // none; this future-proofs the design with no bearing on current semantics.
    let clock_events = state
        .transition_from_public_transaction(clock_tx, block.header.block_id, block.header.timestamp)
        .map_err(|err| {
            transition_error(
                (user_txs.len().saturating_add(1))
                    .try_into()
                    .expect("tx index fits in u64"),
                err,
            )
        })?;
    collect_tx_events(
        &mut block_events,
        user_txs.len().saturating_add(1),
        clock_entry,
        clock_events,
    );

    if is_genesis {
        let zone = genesis_zone(&state.zone(), &block.header.hash);
        *state = std::mem::take(state).with_zone(zone);
    }

    Ok(block_events)
}

/// The zone a chain enters once its genesis applies; a re-genesis on the channel gets a new zone,
/// so old signatures do not replay.
#[must_use]
pub fn genesis_zone(channel_id: &[u8; 32], genesis_hash: &HashType) -> [u8; 32] {
    const DOMAIN: &[u8] = b"/LEZ/v0.4/GenesisZone";

    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(channel_id);
    hasher.update(genesis_hash.0);
    hasher.finalize().into()
}

/// Collects a transaction's events into the block's event list, stamped with
/// the emitting transaction's index and hash.
fn collect_tx_events(
    block_events: &mut Vec<TxEvents>,
    tx_index: usize,
    transaction: &LeeTransaction,
    events: Vec<TransactionEvent>,
) {
    if events.is_empty() {
        return;
    }
    block_events.push(TxEvents {
        tx_index: tx_index.try_into().expect("tx index fits in u32"),
        tx_hash: transaction.hash(),
        events,
    });
}

/// Reads the fee state a block opening on `state` prices against.
///
/// A malformed fee-state account is consensus-critical corruption (only the
/// fee guest may write it), so the panic inside `from_bytes` is the
/// halt-the-node behavior the spec prescribes for consensus faults.
#[must_use]
pub fn opening_fee_state(state: &V03State) -> FeeState {
    FeeState::from_bytes(
        state
            .get_account_by_id(system_accounts::fee_state_account_id())
            .data
            .actor_state(system_accounts::fee_program_id()),
    )
}

/// The producer payout a block settling to `summary` pays out of the escrow.
///
/// The fee state is written only by the forced fee transaction, so the state a block opens on
/// is still the state that transaction applies against; the fee guest recomputes this against
/// it and refuses a proposal that does not match.
#[must_use]
pub fn block_payout(opening: &FeeState, summary: &BlockFeeSummary) -> u128 {
    opening.clone().apply_block(summary)
}

/// The fee summary, producer payout and receipts a block of `transactions` settles to on
/// `state`.
pub fn derive_block_summary(
    state: &V03State,
    transactions: &[LeeTransaction],
    block_id: BlockId,
    timestamp: Timestamp,
    dev_proofs: DevProofs,
) -> Result<(BlockFeeSummary, u128, Vec<TransactionReceipt>), BlockIngestError> {
    let mut scratch = state.clone();
    let opening = opening_fee_state(&scratch);
    let mut summary = BlockFeeSummary::default();
    let mut receipts = Vec::with_capacity(transactions.len());
    for (tx_index, transaction) in transactions.iter().enumerate() {
        let tx_index = u64::try_from(tx_index).expect("tx index fits in u64");
        let (_events, receipt) = settle_transaction(
            transaction,
            &mut scratch,
            &opening,
            block_id,
            timestamp,
            tx_index,
            &mut summary,
            dev_proofs,
        )?;
        receipts.push(receipt);
    }
    let payout = block_payout(&opening, &summary);
    Ok((summary, payout, receipts))
}

/// Classifies and applies one user transaction at its turn, accumulating the
/// block summary. Returns its events and receipt.
///
/// Shared by the apply path (any `Err` invalidates the block), the sequencer's
/// builder (which runs it on a scratch clone and drops the transaction on
/// `Err`), and block-building test helpers.
#[expect(
    clippy::too_many_arguments,
    reason = "the block-transition context plus the node's proof policy"
)]
pub fn settle_transaction(
    transaction: &LeeTransaction,
    state: &mut V03State,
    opening: &FeeState,
    block_id: BlockId,
    timestamp: Timestamp,
    tx_index: u64,
    summary: &mut BlockFeeSummary,
    dev_proofs: DevProofs,
) -> Result<(Vec<TransactionEvent>, TransactionReceipt), BlockIngestError> {
    let class = classify(transaction, false).map_err(|err| match err {
        ClassifyError::Unserializable(err) => BlockIngestError::InvalidFeeClass {
            tx_index,
            reason: format!("unserializable transaction: {err}"),
        },
        ClassifyError::MissingFeeDeclaration => {
            BlockIngestError::MissingFeeDeclaration { tx_index }
        }
        ClassifyError::MissingPrivateFee
        | ClassifyError::TooManyPrivateActions { .. }
        | ClassifyError::OversizedProof { .. }
        | ClassifyError::InvalidRefundTarget { .. }
        | ClassifyError::InvalidFeeFallback
        | ClassifyError::DoubleFee
        | ClassifyError::GasLimitBelowVerification { .. } => BlockIngestError::InvalidFeeClass {
            tx_index,
            reason: err.to_string(),
        },
    })?;
    let settled = match class {
        FeeClass::Exempt => {
            let diff = transaction
                .compute_state_diff(state, block_id, timestamp, dev_proofs)
                .map_err(|err| transition_error(tx_index, err))?;

            // An injected deposit matches this node's L1 view: `check_injected_deposits` checked
            // an adopted block's, and the builder mints only from its own L1 records.
            validate_user_state_modification(transaction, state, &diff).map_err(|err| {
                BlockIngestError::RestrictedAccountModification {
                    tx_index,
                    reason: err.to_string(),
                }
            })?;

            let events = state
                .apply_state_diff(diff)
                .map_err(|err| transition_error(tx_index, err))?;
            (events, TransactionReceipt::EXEMPT)
        }
        FeeClass::Charged(view @ FeeTxView::Private { .. }) => settle_private_transaction(
            transaction,
            &view,
            state,
            opening,
            block_id,
            timestamp,
            tx_index,
            summary,
            dev_proofs,
        )?,
        FeeClass::Charged(view) => settle_charged_transaction(
            transaction,
            &view,
            state,
            opening,
            block_id,
            timestamp,
            tx_index,
            summary,
            dev_proofs,
        )?,
    };
    Ok(settled)
}

/// Settles one private transaction against the reserve it paid inside its proof.
///
/// The actual fee is priced at the opening base fees and taken from the
/// reserve; a surplus above [`market::MIN_PRIVATE_REFUND`] is refunded to the
/// proof's public refund target if it names one, else published to the payer's
/// bound alias, and a smaller or unrefundable one is kept as tip. A public part
/// failing in a chargeable way or breaking a settlement guard reverts to the
/// proof's fee fallback, which still pays the reserve in; a proof without one has
/// no revert that keeps the fee, so its failure invalidates the transaction, as
/// every other failure does.
///
/// Also returns its receipt.
#[expect(
    clippy::too_many_arguments,
    reason = "the settlement threads exactly the block-transition context"
)]
fn settle_private_transaction(
    transaction: &LeeTransaction,
    view: &FeeTxView,
    state: &mut V03State,
    opening: &FeeState,
    block_id: BlockId,
    timestamp: Timestamp,
    tx_index: u64,
    summary: &mut BlockFeeSummary,
    dev_proofs: DevProofs,
) -> Result<(Vec<TransactionEvent>, TransactionReceipt), BlockIngestError> {
    let fee_validity = |reason: String| BlockIngestError::InvalidFeeClass { tx_index, reason };
    let gas_cap = |err: FeeError| BlockIngestError::GasCapExceeded {
        tx_index,
        reason: err.to_string(),
    };
    let (
        LeeTransaction::PrivacyPreserving(private_tx),
        FeeTxView::Private {
            payer,
            reserve,
            data_bytes,
            tip: proven_tip,
        },
    ) = (transaction, view)
    else {
        unreachable!("only private transactions classify as a private fee view");
    };

    validate_static_tx(view, opening).map_err(|err| fee_validity(err.to_string()))?;

    // The verification cost is charged up front.
    let gas_used_exec =
        accumulate_exec_gas(summary.gas_used_exec, market::PRIVATE_VERIFY_GAS).map_err(gas_cap)?;
    let gas_used_stor = accumulate_stor_gas(summary.gas_used_stor, *data_bytes).map_err(gas_cap)?;
    // The effects may use what is left of the block's execution gas, up to what the reserve
    // pays for past the tip, so running out of it is a charged revert.
    let proven_tip = u128::from(*proven_tip);
    let cycle_budget = market::MAX_GAS_EXEC
        .checked_sub(gas_used_exec)
        .expect("the accumulator is cap-checked")
        .min(private_cycles_affordable(
            reserve.saturating_sub(proven_tip),
            *data_bytes,
            opening.base_fee_exec,
            opening.base_fee_stor,
        ));
    let (diff, charge) = lee::ValidatedStateDiff::from_privacy_preserving_transaction_metered(
        private_tx,
        state,
        block_id,
        timestamp,
        cycle_budget,
        dev_proofs,
    )
    .map_err(|err| transition_error(tx_index, err))?;
    // The cycle count can overshoot the budget it ran out of.
    let charged_cycles = charge.cycles.min(cycle_budget);
    let gas_used_exec = accumulate_exec_gas(gas_used_exec, charged_cycles).map_err(gas_cap)?;

    let actual = private_fee_required(
        charged_cycles,
        *data_bytes,
        opening.base_fee_exec,
        opening.base_fee_stor,
    );
    let required = actual
        .checked_add(proven_tip)
        .expect("a fee and a u64 tip fit u128");
    let surplus = reserve.checked_sub(required).ok_or_else(|| {
        fee_validity(
            FeeError::PrivateFeeBelowRequired {
                required,
                reserve: *reserve,
            }
            .to_string(),
        )
    })?;

    let guards = |checked: &lee::ValidatedStateDiff| {
        validate_user_state_modification(transaction, state, checked)
            .and_then(|()| validate_private_fee_credit(state, checked, *reserve))
            .map_err(|err| BlockIngestError::RestrictedAccountModification {
                tx_index,
                reason: err.to_string(),
            })
    };
    let (diff, guard_reverted) = match guards(&diff) {
        Ok(()) => (diff, false),
        Err(broken) if charge.revert.is_none() => {
            let Some(fallback) = diff
                .into_fee_fallback(private_tx, state, block_id, timestamp, cycle_budget)
                .map_err(|err| fallback_error(tx_index, err, &broken))?
            else {
                return Err(broken);
            };
            guards(&fallback)?;
            (fallback, true)
        }
        Err(err) => return Err(err),
    };
    let events = state
        .apply_state_diff(diff)
        .map_err(|err| fee_error(tx_index, "private action", err))?;

    // A surplus worth a note goes to the refund target, else to a bound payer; otherwise it
    // adds to the tip.
    let refund_to = private_tx
        .message()
        .execution
        .proven_fee
        .as_ref()
        .and_then(|fee| fee.refund_to);
    let refundable = refund_to.is_some() || state.recovery_binding(*payer).is_some();
    let (refund, tip) = if surplus > market::MIN_PRIVATE_REFUND && refundable {
        (surplus, proven_tip)
    } else {
        (
            0,
            proven_tip
                .checked_add(surplus)
                .expect("the tip and surplus fit in the reserve"),
        )
    };
    if refund > 0 {
        let refund_msg = refund_to.map_or_else(
            || private_fee_refund_invocation(*payer, refund),
            |target| fee_refund_invocation(target, refund),
        );
        let refund_diff = lee::ValidatedStateDiff::from_fee_settlement_invocation(
            refund_msg.execution.root.to,
            &refund_msg.execution.root.message,
            refund_msg.public_context.actors.clone(),
            &HashSet::new(),
            state,
            block_id,
            timestamp,
        )
        .map_err(|err| fee_error(tx_index, "private fee refund", err))?;
        state
            .apply_state_diff(refund_diff)
            .map_err(|err| fee_error(tx_index, "private fee refund", err))?;
    }

    summary.gas_used_exec = gas_used_exec;
    summary.gas_used_stor = gas_used_stor;
    summary.revenue_base = summary
        .revenue_base
        .checked_add(actual)
        .expect("block revenue fits u128");
    summary.revenue_tip = summary
        .revenue_tip
        .checked_add(tip)
        .expect("block tips fit u128");
    let receipt = TransactionReceipt {
        success: charge.revert.is_none() && !guard_reverted,
        fee: FeeReceipt {
            gas_exec: market::PRIVATE_VERIFY_GAS
                .checked_add(charged_cycles)
                .expect("the accumulator is cap-checked"),
            gas_stor: *data_bytes,
            fee_base: actual,
            tip,
            refund,
        },
    };
    Ok((events, receipt))
}

/// The reserve → action → refund cycle for one charged transaction.
///
/// The two failure modes sit on opposite sides of the line on purpose:
/// - A precondition failure (unaffordable reserve, missing authorization, malformed signatures)
///   means the transaction should never have been *included* — a correct proposer would not build
///   this block, so the whole block is invalid.
/// - A failed *action* is ordinary execution semantics: the transaction was validly included and
///   paid its fee, its effects just did not take. It reverts, keeping the fee and burning the
///   signers' replay nonces.
///
/// Also returns its receipt.
#[expect(
    clippy::too_many_arguments,
    reason = "the settlement threads exactly the block-transition context the spec names"
)]
fn settle_charged_transaction(
    transaction: &LeeTransaction,
    view: &FeeTxView,
    state: &mut V03State,
    opening: &FeeState,
    block_id: BlockId,
    timestamp: Timestamp,
    tx_index: u64,
    summary: &mut BlockFeeSummary,
    dev_proofs: DevProofs,
) -> Result<(Vec<TransactionEvent>, TransactionReceipt), BlockIngestError> {
    let fee_validity = |reason: String| BlockIngestError::InvalidFeeClass { tx_index, reason };
    let FeeTxView::Public { payer, .. } = view else {
        unreachable!("only a declared fee classifies as a public fee view");
    };
    let payer = *payer;

    validate_static_tx(view, opening).map_err(|err| fee_validity(err.to_string()))?;
    if !transaction.is_fee_authorized() {
        return Err(fee_validity(
            "designated payer's authorization is missing".into(),
        ));
    }

    // Phase 1: Reserve
    //
    // hold `reserved` from the payer in the inbox via a native transfer,
    // authorized by the fee declaration.
    //
    // This does NOT advance the nonce, invalidates the tx if the payer cannot afford it.
    let reserved = fee_reserve(view, opening);
    let reserve_msg = fee_reserve_invocation(payer, reserved);
    let payer_authorized = HashSet::from([payer]);
    let reserve_diff = lee::ValidatedStateDiff::from_fee_settlement_invocation(
        reserve_msg.execution.root.to,
        &reserve_msg.execution.root.message,
        reserve_msg.public_context.actors.clone(),
        &payer_authorized,
        state,
        block_id,
        timestamp,
    )
    .map_err(|err| fee_error(tx_index, "fee reserve", err))?;
    // Reserve is a fee-internal move; its events are not the user's.
    state
        .apply_state_diff(reserve_diff)
        .map_err(|err| fee_error(tx_index, "fee reserve", err))?;

    // Phase 2: Action
    //
    // Runs the metered execution at `gas_limit`. The returned diff carries the
    // action's effects on success or only the signers' nonce advances on a
    // revert; either way the reserved fee stays committed. An authentication
    // failure is a malformed transaction that invalidates the whole block.
    //
    // A private transaction's gas limit also covers its proof's verification;
    // its public part runs on the gas limit less that cost.
    let gas_limit = view.gas_limit();
    let (charge, result, verify_gas) = match transaction {
        LeeTransaction::Public(public_tx) => {
            let (charge, result) = lee::ValidatedStateDiff::from_public_transaction_metered(
                public_tx, state, block_id, timestamp, gas_limit,
            );
            (charge, result, 0)
        }
        LeeTransaction::PrivacyPreserving(private_tx) => {
            // Classify holds a declared gas limit to the verification cost.
            let budget = gas_limit.saturating_sub(market::PRIVATE_VERIFY_GAS);
            let (charge, result) =
                match lee::ValidatedStateDiff::from_privacy_preserving_transaction_metered(
                    private_tx, state, block_id, timestamp, budget, dev_proofs,
                ) {
                    Ok((diff, charge)) => (charge, Ok(diff)),
                    Err(err) => (lee::ExecutionCharge::FREE, Err(err)),
                };
            (charge, result, market::PRIVATE_VERIFY_GAS)
        }
    };
    let action_diff = result.map_err(|err| fee_error(tx_index, "fee action", err))?;
    // r0 cycle count can overshoot, clamp to `gas_limit`
    let charged_cycles = charge.cycles.saturating_add(verify_gas).min(gas_limit);

    summary.gas_used_exec =
        accumulate_exec_gas(summary.gas_used_exec, charged_cycles).map_err(|err| {
            BlockIngestError::GasCapExceeded {
                tx_index,
                reason: err.to_string(),
            }
        })?;
    summary.gas_used_stor =
        accumulate_stor_gas(summary.gas_used_stor, view.gas_stor()).map_err(|err| {
            BlockIngestError::GasCapExceeded {
                tx_index,
                reason: err.to_string(),
            }
        })?;

    // A reverted action's diff is nonce-only; a successful one is held to the user-state guard.
    // One that breaks it reverts the same way and still pays, so it cannot be resent for free.
    let guard_reverted =
        validate_user_state_modification(transaction, state, &action_diff).is_err();
    let action_diff = if guard_reverted {
        action_diff.into_signers_only()
    } else {
        action_diff
    };
    // The action's events are the transaction's user-facing events.
    let action_events = state
        .apply_state_diff(action_diff)
        .map_err(|err| fee_error(tx_index, "fee action", err))?;

    // Phase 3: Refund
    //
    // Return the unspent reserve to the payer via the fee program,
    // leaving the inbox holding exactly this transaction's actual fee.
    let fee_base = fee_actual_base(charged_cycles, view, opening);
    let fee_total = fee_base
        .checked_add(u128::from(view.tip()))
        .expect("fee_base + tip fits u128");
    let refund = reserved
        .checked_sub(fee_total)
        .expect("the reserve prices gas_limit, which bounds the actual fee");
    if refund > 0 {
        let refund_msg = fee_refund_invocation(payer, refund);
        let refund_diff = lee::ValidatedStateDiff::from_fee_settlement_invocation(
            refund_msg.execution.root.to,
            &refund_msg.execution.root.message,
            refund_msg.public_context.actors.clone(),
            &HashSet::new(),
            state,
            block_id,
            timestamp,
        )
        .map_err(|err| fee_error(tx_index, "fee refund", err))?;
        // Refund is a fee-internal move; its events are not the user's.
        state
            .apply_state_diff(refund_diff)
            .map_err(|err| fee_error(tx_index, "fee refund", err))?;
    }

    summary.revenue_base = summary
        .revenue_base
        .checked_add(fee_base)
        .expect("block revenue fits u128");
    summary.revenue_tip = summary
        .revenue_tip
        .checked_add(u128::from(view.tip()))
        .expect("block tips fit u128");
    let receipt = TransactionReceipt {
        success: charge.revert.is_none() && !guard_reverted,
        fee: FeeReceipt {
            gas_exec: charged_cycles,
            gas_stor: view.gas_stor(),
            fee_base,
            tip: u128::from(view.tip()),
            refund,
        },
    };
    Ok((action_events, receipt))
}

#[cfg(test)]
mod tests {
    use std::{
        borrow::Cow,
        collections::{BTreeMap, BTreeSet, HashMap},
    };

    use common::{
        block::HashableBlockData,
        test_utils::{
            create_transaction_native_token_transfer_in, produce_dummy_block,
            produce_dummy_empty_transaction, producer_account_for_testing, test_fee_declaration,
        },
        transaction::FeePayee,
    };
    use lee::{
        AccountId, Actor, PublicTransaction, RootCall, TransactionEntry,
        privacy_preserving_transaction::circuit::{Dependency, ProgramCatalog, ProgramKind},
        program::Program,
        public_transaction,
        test_utils::{TestPrivateKeys, TestSigner, no_seal, update_witness, witness_for_zone},
    };
    use lee_core::{
        EphemeralSecretKey, PrivateAccountKind, PublicationMode, Recipient, RecipientEncryption,
        SenderPresentation,
        account::Nonce,
        native_token,
        program::{ProgramEvent, Publication, Response, SYSTEM_UPGRADER_ACCOUNT_ID},
    };
    use test_guest_core::Script;
    use testnet_initial_state::{initial_pub_accounts_private_keys, test_initial_state};

    use super::*;

    /// The alias a private sender presents under; its opening is bound for refunds.
    const ALIAS_OPENING: [u8; 32] = [9; 32];

    #[must_use]
    const fn event_emitter() -> Program {
        Program::new_unchecked(
            test_methods::SCRIPTED_ID,
            Cow::Borrowed(test_methods::SCRIPTED_ELF),
        )
    }

    fn emitted(n: u8) -> ProgramEvent {
        ProgramEvent {
            selector: [n; 8],
            data: vec![n; 4],
        }
    }

    fn tip_of(block: &Block) -> Tip {
        Tip::from(block)
    }

    #[test]
    fn genesis_applies_on_empty_tip() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
    }

    #[test]
    fn non_genesis_first_block_is_unexpected_id() {
        let mut state = test_initial_state();
        let block = produce_dummy_block(2, None, vec![]);
        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(
            err,
            BlockIngestError::UnexpectedBlockId {
                expected: 1,
                got: 2
            }
        ));
    }

    #[test]
    fn skip_ahead_block_is_unexpected_id() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        // Tip is at 1; a block with id 3 skips ahead.
        let bad = produce_dummy_block(3, Some(genesis.header.hash), vec![]);
        let err = apply_block(
            Some(&tip_of(&genesis)),
            &bad,
            &mut state,
            DevProofs::Allowed,
        )
        .expect_err("should reject");
        assert!(matches!(
            err,
            BlockIngestError::UnexpectedBlockId {
                expected: 2,
                got: 3
            }
        ));
    }

    #[test]
    fn broken_chain_link_detected() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        // Correct id (2), wrong parent hash.
        let block2 = produce_dummy_block(2, Some(HashType([9_u8; 32])), vec![]);
        let err = apply_block(
            Some(&tip_of(&genesis)),
            &block2,
            &mut state,
            DevProofs::Allowed,
        )
        .expect_err("should reject");
        assert!(matches!(err, BlockIngestError::BrokenChainLink { .. }));
    }

    #[test]
    fn hash_mismatch_detected() {
        let mut state = test_initial_state();
        let mut genesis = produce_dummy_block(1, None, vec![]);
        // Tampering with the header invalidates the stored hash.
        genesis.header.timestamp = 999;
        let err =
            apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(err, BlockIngestError::HashMismatch { .. }));
    }

    #[test]
    fn empty_block_rejected() {
        let mut state = test_initial_state();
        // A block with no transactions at all (not even the mandatory clock tx).
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 1,
            prev_block_hash: HashType([0_u8; 32]),
            timestamp: 0,
            transactions: vec![],
        }
        .into_pending_block();
        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(err, BlockIngestError::EmptyBlock));
    }

    #[test]
    fn fee_state_advances_with_the_chain() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let mut tip = tip_of(&genesis);
        for id in 2..=5_u64 {
            let block = produce_dummy_block(id, Some(tip.hash), vec![]);
            apply_block(Some(&tip), &block, &mut state, DevProofs::Allowed).expect("block applies");
            tip = tip_of(&block);
        }

        let fee_state = fee_core::state::FeeState::from_bytes(
            state
                .get_account_by_id(system_accounts::fee_state_account_id())
                .data
                .actor_state(system_accounts::fee_program_id()),
        );
        // Five blocks applied: height tracks the chain; zero load holds the floor.
        assert_eq!(fee_state.height, 5);
        assert_eq!(fee_state.base_fee_exec, fee_core::market::BASE_FEE_EXEC_MIN);
        assert_eq!(fee_state.base_fee_stor, fee_core::market::BASE_FEE_STOR_MIN);
        assert_eq!(fee_state.payout_carry, 0);
        // Escrow and inbox hold no balance.
        assert_eq!(
            state
                .get_account_by_id(system_accounts::fee_escrow_account_id())
                .data
                .native_balance()
                .unwrap(),
            0
        );
        assert_eq!(
            state
                .get_account_by_id(system_accounts::fee_inbox_account_id())
                .data
                .native_balance()
                .unwrap(),
            0
        );
    }

    #[test]
    fn missing_fee_tx_is_invalid_fee() {
        let mut state = test_initial_state();
        // Correct clock tail but no fee tx before it.
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 1,
            prev_block_hash: HashType([0_u8; 32]),
            timestamp: 100,
            transactions: vec![
                produce_dummy_empty_transaction(),
                LeeTransaction::Public(clock_invocation(1, 100)),
            ],
        }
        .into_pending_block();
        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(err, BlockIngestError::InvalidFeeTransaction));
    }

    #[test]
    fn nonzero_fee_summary_is_invalid_fee() {
        let mut state = test_initial_state();
        let bad_summary = fee_core::BlockFeeSummary {
            gas_used_exec: 1,
            ..fee_core::BlockFeeSummary::default()
        };
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 1,
            prev_block_hash: HashType([0_u8; 32]),
            timestamp: 100,
            transactions: vec![
                LeeTransaction::Public(fee_invocation(
                    bad_summary,
                    0,
                    FeePayee::Present(producer_account_for_testing()),
                )),
                LeeTransaction::Public(clock_invocation(1, 100)),
            ],
        }
        .into_pending_block();
        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(err, BlockIngestError::InvalidFeeTransaction));
    }

    fn system_upgrader_tx() -> LeeTransaction {
        LeeTransaction::Public(PublicTransaction::new(
            public_transaction::Message::new_preserialized(
                Actor::new(AccountId::new([1; 32]), SYSTEM_UPGRADER_ACCOUNT_ID),
                vec![],
                [],
                BTreeMap::new(),
                None,
            ),
            public_transaction::WitnessSet::from_raw_parts(vec![]),
        ))
    }

    fn block_with(transactions: Vec<LeeTransaction>) -> Block {
        let fee = LeeTransaction::Public(fee_invocation(
            fee_core::BlockFeeSummary::default(),
            0,
            FeePayee::Present(producer_account_for_testing()),
        ));
        let receipts = vec![TransactionReceipt::EXEMPT; transactions.len()];
        HashableBlockData {
            block_id: 1,
            prev_block_hash: HashType([0_u8; 32]),
            timestamp: 100,
            transactions: [
                transactions,
                vec![fee, LeeTransaction::Public(clock_invocation(1, 100))],
            ]
            .concat(),
            receipts,
        }
        .into_pending_block()
    }

    #[test]
    fn a_system_upgrader_tx_before_other_transactions_is_misplaced() {
        let mut state = test_initial_state();
        let block = block_with(vec![
            system_upgrader_tx(),
            produce_dummy_empty_transaction(),
        ]);

        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(
            err,
            BlockIngestError::MisplacedSystemUpgraderTransaction { tx_index: 0 }
        ));
    }

    #[test]
    fn a_second_system_upgrader_tx_is_misplaced() {
        let mut state = test_initial_state();
        let block = block_with(vec![system_upgrader_tx(), system_upgrader_tx()]);

        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(
            err,
            BlockIngestError::MisplacedSystemUpgraderTransaction { tx_index: 0 }
        ));
    }

    #[test]
    fn a_block_missing_its_due_apply_is_invalid() {
        use system_upgrader_core::{
            Registry, ScheduledUpgrade, SystemProgramName, registry_account_id,
        };

        let mut registry = common::system_upgrades::registry(&test_initial_state()).unwrap();
        registry.programs.insert(
            SystemProgramName::new(b"clock"),
            Some(ScheduledUpgrade {
                first_segment: AccountId::new([9; 32]),
                image_id: [0; 8],
                immutable: false,
                activation_height: 1,
            }),
        );
        let mut state = test_initial_state().with_public_accounts([(
            registry_account_id(),
            lee::Account::default().with_actor_state(
                SYSTEM_UPGRADER_ACCOUNT_ID,
                Registry::to_bytes(&registry).into(),
            ),
        )]);

        let err = apply_block(None, &block_with(vec![]), &mut state, DevProofs::Allowed)
            .expect_err("should reject");
        assert!(matches!(
            err,
            BlockIngestError::MissedSystemUpgrade { name } if name == "clock"
        ));
    }

    #[test]
    fn a_clock_upgrade_runs_its_own_activation_blocks_tick() {
        use program_loader_core::LoaderActorState as _;
        use system_upgrader_core::{
            Message, Registry, ScheduledUpgrade, loader_actor, registry_account_id, registry_actor,
        };

        // `bridge` can't handle the clock's tick, so the first tick it runs fails.
        let new_code = programs::bridge();
        let user_elf = new_code.user_elf().unwrap();
        let ids: Vec<AccountId> = (0..program_loader_core::segment_count(&user_elf))
            .map(|i| AccountId::new([0x40_u8.wrapping_add(u8::try_from(i).unwrap()); 32]))
            .collect();
        let segments = program_loader_core::build_segments(&user_elf, &ids).unwrap();
        let mut registry = common::system_upgrades::registry(&test_initial_state()).unwrap();
        registry.programs.insert(
            clock_core::CLOCK_NAME,
            Some(ScheduledUpgrade {
                first_segment: ids[0],
                image_id: new_code.id(),
                immutable: false,
                activation_height: 1,
            }),
        );
        let mut state = test_initial_state()
            .with_public_accounts([(
                registry_account_id(),
                lee::Account::default().with_actor_state(
                    SYSTEM_UPGRADER_ACCOUNT_ID,
                    Registry::to_bytes(&registry).into(),
                ),
            )])
            .with_public_accounts(ids.iter().zip(segments).map(|(id, segment)| {
                (
                    *id,
                    lee::Account::default().with_actor_state(
                        lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
                        segment.to_loader_actor_state().into(),
                    ),
                )
            }));
        let apply = LeeTransaction::Public(PublicTransaction::new(
            public_transaction::Message::try_new(
                registry_actor(),
                [
                    (registry_actor(), lee::Authority::None),
                    (loader_actor(&clock_core::CLOCK_NAME), lee::Authority::None),
                ],
                BTreeMap::new(),
                Message::Apply {
                    name: clock_core::CLOCK_NAME,
                    activation_height: 1,
                },
            )
            .unwrap(),
            public_transaction::WitnessSet::from_raw_parts(vec![]),
        ));

        let err = apply_block(
            None,
            &block_with(vec![apply]),
            &mut state,
            DevProofs::Allowed,
        )
        .expect_err("should reject");
        assert!(
            matches!(err, BlockIngestError::StateTransition { tx_index: 2, .. }),
            "the Apply and the fee settle; the clock's tick fails: {err:?}"
        );
    }

    #[test]
    fn a_block_over_an_undecodable_registry_parks_without_blaming_its_producer() {
        let mut state = test_initial_state().with_public_accounts([(
            system_upgrader_core::registry_account_id(),
            lee::Account::default().with_actor_state(SYSTEM_UPGRADER_ACCOUNT_ID, vec![0xFF].into()),
        )]);

        let err = apply_block(None, &block_with(vec![]), &mut state, DevProofs::Allowed)
            .expect_err("should reject");
        assert!(matches!(err, BlockIngestError::UndecodableSystemRegistry));
        assert!(!err.blames_producer());
        assert!(!err.is_invalid_block());
    }

    #[test]
    fn an_injected_deposit_must_be_the_mint_this_node_rebuilt() {
        let receipt = Actor::new(AccountId::new([1; 32]), programs::bridge_account_id());
        let mint = LeeTransaction::Public(PublicTransaction::new(
            lee::public_transaction::Message::try_new(
                receipt,
                vec![(receipt, lee::Authority::None)],
                BTreeMap::new(),
                bridge_core::Message::Deposit {
                    l1_deposit_op_id: [7; 32],
                    recipient_id: AccountId::new([3; 32]),
                    amount: 5,
                },
            )
            .unwrap(),
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ));
        let hash = mint.hash();
        let block = produce_dummy_block(2, None, vec![mint.clone()]);

        assert!(check_injected_deposits(&block, |_| Some(hash)).is_ok());
        for expected in [None, Some(HashType([9; 32]))] {
            assert!(matches!(
                check_injected_deposits(&block, |_| expected),
                Err(BlockIngestError::UnbackedDeposit { tx_index: 0, .. })
            ));
        }
        let genesis = produce_dummy_block(1, None, vec![mint]);
        assert!(check_injected_deposits(&genesis, |_| None).is_ok());
    }

    #[test]
    fn missing_clock_tail_is_invalid_clock() {
        let mut state = test_initial_state();
        // Last tx is not the expected clock invocation for the timestamp.
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 1,
            prev_block_hash: HashType([0_u8; 32]),
            timestamp: 50,
            transactions: vec![produce_dummy_empty_transaction()],
        }
        .into_pending_block();
        let err =
            apply_block(None, &block, &mut state, DevProofs::Allowed).expect_err("should reject");
        assert!(matches!(err, BlockIngestError::InvalidClockTransaction));
    }

    #[test]
    fn applies_transfers_and_advances_state() {
        // The producer's reward account is claimed from genesis, simulating the
        // stake a real sequencer holds before producing, so the charged blocks
        // below can credit it (crediting an unclaimed account is rejected).
        let mut state =
            test_initial_state().with_public_accounts([common::test_utils::producer_seed()]);
        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let to = accounts[1].account_id;
        let signer = TestSigner::from(&accounts[0].secret);
        let initial_from = state.get_account_by_id(from).data.native_balance().unwrap();
        let initial_to = state.get_account_by_id(to).data.native_balance().unwrap();

        // Genesis (block 1): fee/clock only.
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let mut tip = tip_of(&genesis);

        // Blocks 2..=11: one charged native transfer of 10 each (nonces 0..=9).
        for i in 0..10_u64 {
            let tx = create_transaction_native_token_transfer_in(
                &state.zone(),
                from,
                i.into(),
                to,
                10,
                &signer,
            );
            let block = settled_block(i + 2, tip.hash, vec![tx], &state);
            apply_block(Some(&tip), &block, &mut state, DevProofs::Allowed)
                .expect("transfer applies");
            tip = tip_of(&block);
        }

        // The recipient gained exactly the transferred amount; the sender lost
        // it plus real fees; every fee unit is accounted for in the fee flow:
        // the inbox drained each block, so all revenue sits in escrow plus what
        // the guest already paid the producer.
        assert_eq!(
            state.get_account_by_id(to).data.native_balance().unwrap(),
            initial_to + 100
        );
        let from_final = state.get_account_by_id(from).data.native_balance().unwrap();
        let fees_paid = initial_from - 100 - from_final;
        assert!(fees_paid > 0, "charged transfers must pay a nonzero fee");

        let producer = producer_account_for_testing();
        let escrow = state
            .get_account_by_id(system_accounts::fee_escrow_account_id())
            .data
            .native_balance()
            .unwrap();
        let producer_balance = state
            .get_account_by_id(producer)
            .data
            .native_balance()
            .unwrap();
        let inbox = state
            .get_account_by_id(system_accounts::fee_inbox_account_id())
            .data
            .native_balance()
            .unwrap();
        assert_eq!(inbox, 0, "the inbox must drain every block");
        assert_eq!(
            fees_paid,
            escrow + producer_balance,
            "all fees flow to escrow plus the producer",
        );
        assert!(
            producer_balance > 0,
            "smoothed payouts must have started paying the producer",
        );
    }

    #[test]
    fn a_user_fee_program_invocation_cannot_drain_the_inbox() {
        // Critical A: the forced fee invocation is the block tail, byte-compared
        // separately, so any fee-program call in the user section is
        // illegitimate. Left unguarded on the apply path, a block author could
        // invoke the fee program's Refund to sweep the inbox to an attacker
        // account, and honest followers would apply the block. The apply-path
        // guard reverts it.
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        let accounts = initial_pub_accounts_private_keys();
        let attacker = accounts[0].account_id;
        let attacker_signer = TestSigner::from(&accounts[0].secret);
        let recipient = accounts[1].account_id;

        let opening = FeeState::from_bytes(
            state
                .get_account_by_id(system_accounts::fee_state_account_id())
                .data
                .actor_state(system_accounts::fee_program_id()),
        );

        // Accrue real revenue in the inbox with one legitimate charged transfer.
        let mut summary = BlockFeeSummary::default();
        let transfer = create_transaction_native_token_transfer_in(
            &state.zone(),
            attacker,
            0,
            recipient,
            10,
            &attacker_signer,
        );
        settle_transaction(
            &transfer,
            &mut state,
            &opening,
            2,
            200,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("the legitimate transfer settles");
        let inbox_revenue = state
            .get_account_by_id(system_accounts::fee_inbox_account_id())
            .data
            .native_balance()
            .unwrap();
        assert!(inbox_revenue > 0, "the transfer must have funded the inbox");

        // The drain: invoke the fee program's Refund to sweep the accrued inbox
        // revenue to the attacker. The guest accepts it — the fee program owns
        // the inbox it debits — producing a diff that modifies the restricted
        // inbox, which the apply-path guard reverts.
        let fee_state = fee_invocation(BlockFeeSummary::default(), 0, FeePayee::Present(attacker))
            .message()
            .execution
            .root
            .to;
        let message = lee::public_transaction::Message::try_new_with_fees(
            fee_state,
            vec![
                (fee_state, lee::Authority::None),
                (
                    lee::Actor::native_balance(system_accounts::fee_inbox_account_id()),
                    lee::Authority::None,
                ),
                (lee::Actor::native_balance(attacker), lee::Authority::Signer),
            ],
            BTreeMap::from([(attacker, state.get_account_by_id(attacker).nonce)]),
            fee_core::Message::Refund {
                amount: inbox_revenue,
                payer: attacker,
            },
            common::test_utils::test_fee_declaration(attacker),
        )
        .expect("drain message builds");
        let witness = witness_for_zone(&message, &state.zone(), &[&attacker_signer]);
        let drain = LeeTransaction::Public(lee::PublicTransaction::new(message, witness));

        let nonce_before = state.get_account_by_id(attacker).nonce;
        let mut drain_acc = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &drain,
            &mut state,
            &opening,
            3,
            200,
            1,
            &mut drain_acc,
            DevProofs::Allowed,
        )
        .expect("a guard-breaking charged invocation settles as a paid revert");
        assert!(!receipt.success);
        assert_eq!(
            state
                .get_account_by_id(system_accounts::fee_inbox_account_id())
                .data
                .native_balance()
                .unwrap(),
            inbox_revenue + receipt.fee.fee_base + receipt.fee.tip,
            "the drain moves nothing out of the inbox and pays its own fee into it"
        );
        assert_eq!(
            state.get_account_by_id(attacker).nonce.0,
            nonce_before.0 + 1
        );
    }

    #[test]
    fn a_user_transaction_writing_the_clock_reverts_and_pays() {
        let mut state =
            test_initial_state().with_public_accounts([common::test_utils::producer_seed()]);
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        let accounts = initial_pub_accounts_private_keys();
        let payer = accounts[0].account_id;
        let payer_key = TestSigner::from(&accounts[0].secret);
        let payer_nonce = state.get_account_by_id(payer).nonce;
        let clock = system_accounts::clock_actor();
        // A tick for block 2 passes the clock's own check, so only the restricted-account guard
        // can stop it.
        let message = public_transaction::Message::try_new_with_fees(
            clock,
            vec![(clock, lee::Authority::None)],
            BTreeMap::from([(payer, payer_nonce)]),
            clock_core::Message::Tick {
                timestamp: 200,
                block_id: 2,
            },
            test_fee_declaration(payer),
        )
        .expect("clock message builds");
        let witness = witness_for_zone(&message, &state.zone(), &[&payer_key]);
        let tick = LeeTransaction::Public(PublicTransaction::new(message, witness));
        let clock_before = state.get_account_by_id(system_accounts::clock_account_id());
        let opening = opening_fee_state(&state);
        let (_, receipt) = settle_transaction(
            &tick,
            &mut state,
            &opening,
            2,
            200,
            0,
            &mut BlockFeeSummary::default(),
            DevProofs::Allowed,
        )
        .expect("a user transaction writing the clock settles as a paid revert");
        assert!(!receipt.success);
        assert!(receipt.fee.fee_base > 0, "the revert still pays");
        assert_eq!(
            state.get_account_by_id(system_accounts::clock_account_id()),
            clock_before
        );
        assert_eq!(state.get_account_by_id(payer).nonce.0, payer_nonce.0 + 1);
    }

    #[test]
    fn a_signed_public_transfer_without_a_fee_is_rejected_not_executed_for_free() {
        // Exempt means executed-and-included for free. If a fee-less public
        // transfer were classified exempt, any signer could opt out of fees by
        // dropping the declaration. A correctly-signed transfer that omits the
        // fee must be rejected outright, and must move nothing.
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        let accounts = initial_pub_accounts_private_keys();
        let sender = accounts[0].account_id;
        let sender_signer = TestSigner::from(&accounts[0].secret);
        let recipient = accounts[1].account_id;

        let opening = FeeState::from_bytes(
            state
                .get_account_by_id(system_accounts::fee_state_account_id())
                .data
                .actor_state(system_accounts::fee_program_id()),
        );
        let sender_before = state
            .get_account_by_id(sender)
            .data
            .native_balance()
            .unwrap();
        let recipient_before = state
            .get_account_by_id(recipient)
            .data
            .native_balance()
            .unwrap();

        let free = common::test_utils::create_transaction_native_token_transfer_without_fee(
            sender,
            0,
            recipient,
            10,
            &sender_signer,
        );
        let mut summary = BlockFeeSummary::default();
        let err = settle_transaction(
            &free,
            &mut state,
            &opening,
            2,
            200,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect_err("a fee-less public transfer must be rejected");
        assert!(
            matches!(err, BlockIngestError::MissingFeeDeclaration { .. }),
            "expected MissingFeeDeclaration, got {err:?}",
        );
        // The rejection happens before any state mutation: nothing moved.
        assert_eq!(
            state
                .get_account_by_id(sender)
                .data
                .native_balance()
                .unwrap(),
            sender_before
        );
        assert_eq!(
            state
                .get_account_by_id(recipient)
                .data
                .native_balance()
                .unwrap(),
            recipient_before
        );
    }

    #[test]
    fn a_host_failure_is_not_taken_as_the_blocks() {
        assert!(matches!(
            transition_error(3, LeeError::HostFailure("broken pipe".into())),
            BlockIngestError::HostFailure { tx_index: 3, .. }
        ));
        assert!(matches!(
            transition_error(3, LeeError::ProgramExecutionFailed("guest panicked".into())),
            BlockIngestError::StateTransition { tx_index: 3, .. }
        ));
        assert!(matches!(
            fee_error(3, "fee refund", LeeError::HostFailure("broken pipe".into())),
            BlockIngestError::HostFailure { tx_index: 3, .. }
        ));
        assert!(matches!(
            fee_error(
                3,
                "fee refund",
                LeeError::ProgramExecutionFailed("guest panicked".into())
            ),
            BlockIngestError::InvalidFeeClass { tx_index: 3, .. }
        ));
    }

    #[test]
    fn a_charged_action_that_reverts_is_charged_not_block_rejected() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");

        let accounts = initial_pub_accounts_private_keys();
        let payer = accounts[0].account_id;
        let payer_signer = TestSigner::from(&accounts[0].secret);
        let recipient = accounts[1].account_id;

        let opening = FeeState::from_bytes(
            state
                .get_account_by_id(system_accounts::fee_state_account_id())
                .data
                .actor_state(system_accounts::fee_program_id()),
        );

        let payer_before = state
            .get_account_by_id(payer)
            .data
            .native_balance()
            .unwrap();
        let payer_nonce_before = u128::from(state.get_account_by_id(payer).nonce);
        let recipient_before = state
            .get_account_by_id(recipient)
            .data
            .native_balance()
            .unwrap();

        // Move more than the payer owns: the guest's `checked_sub` panics, so the
        // action reverts after the reserve has already been taken.
        let over_balance = payer_before.checked_add(1).expect("balance + 1 fits u128");
        let tx = create_transaction_native_token_transfer_in(
            &state.zone(),
            payer,
            payer_nonce_before,
            recipient,
            over_balance,
            &payer_signer,
        );

        let mut summary = BlockFeeSummary::default();
        let (events, receipt) = settle_transaction(
            &tx,
            &mut state,
            &opening,
            2,
            200,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a reverted action is charged, not block-rejected");
        assert!(events.is_empty(), "a reverted action emits no user events");
        assert!(
            !receipt.success,
            "the revert is reported for the block to list"
        );

        // The transfer moved nothing.
        assert_eq!(
            state
                .get_account_by_id(recipient)
                .data
                .native_balance()
                .unwrap(),
            recipient_before
        );
        // The nonce advanced, so the transaction cannot be replayed.
        assert_eq!(
            u128::from(state.get_account_by_id(payer).nonce),
            payer_nonce_before
                .checked_add(1)
                .expect("nonce + 1 fits u128"),
        );
        // The fee was charged: the payer paid, and it accrued as real revenue.
        assert!(
            state
                .get_account_by_id(payer)
                .data
                .native_balance()
                .unwrap()
                < payer_before,
            "the reverted action still pays a fee",
        );
        assert!(
            summary.revenue_base > 0,
            "the charged revert accrues real fee revenue",
        );
        assert_eq!(receipt.fee.gas_exec, summary.gas_used_exec);
        assert_eq!(receipt.fee.fee_base, summary.revenue_base);
        assert_eq!(
            payer_before
                - state
                    .get_account_by_id(payer)
                    .data
                    .native_balance()
                    .unwrap(),
            receipt.fee.fee_base + receipt.fee.tip,
            "the receipt's fee is what the payer paid",
        );
    }

    #[test]
    fn a_non_genesis_block_rewarding_a_system_account_is_rejected() {
        let mut state = test_initial_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let tip = tip_of(&genesis);

        // A non-genesis block whose forced fee tx credits the bridge — a system
        // account — must be rejected before the fee settlement runs.
        let block = settled_block_rewarding(
            2,
            tip.hash,
            vec![],
            &state,
            FeePayee::Present(system_accounts::bridge_account_id()),
        );
        let err = apply_block(Some(&tip), &block, &mut state, DevProofs::Allowed)
            .expect_err("a reward to a system account is rejected");
        assert!(matches!(err, BlockIngestError::InvalidRewardTarget { .. }));
    }

    #[test]
    fn a_block_crediting_an_absent_producer_it_cannot_reach_is_rejected() {
        let mut state = test_initial_state();
        let accounts = initial_pub_accounts_private_keys();
        let signer = TestSigner::from(&accounts[0].secret);
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let tip = tip_of(&genesis);
        let producer = common::test_utils::producer_account_for_testing();
        // Its tip makes the fee transaction credit the producer.
        let transfer = common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &state.zone(),
            accounts[0].account_id,
            0,
            accounts[1].account_id,
            10,
            &signer,
            lee::FeeDeclaration::new(accounts[0].account_id, 2_000_000, 1, u128::MAX >> 1),
        );

        for (payee, refusal) in [
            (
                FeePayee::Present(producer),
                "declared public but not admitted",
            ),
            (FeePayee::Bound(producer), "without a recovery binding"),
        ] {
            let block = settled_block_rewarding(2, tip.hash, vec![transfer.clone()], &state, payee);
            let err = apply_block(Some(&tip), &block, &mut state.clone(), DevProofs::Allowed)
                .expect_err("an absent, unbound producer cannot be paid");

            assert!(matches!(
                err,
                BlockIngestError::StateTransition { reason, .. } if reason.contains(refusal)
            ));
        }
    }

    #[test]
    fn creates_events_for_transactions() {
        // The producer's reward account is claimed from genesis, simulating the
        // stake a real sequencer holds before producing, so the charged blocks
        // below can credit it (crediting an unclaimed account is rejected).
        let mut state = test_initial_state()
            .with_public_accounts([common::test_utils::producer_seed()])
            .with_programs(vec![event_emitter()]);

        // Genesis (block 1): fee/clock only.
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let tip = tip_of(&genesis);

        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let signer = TestSigner::from(&accounts[0].secret);
        let emitter_id = AccountId::for_test_program(event_emitter().id());

        let emitter = Actor::new(from, emitter_id);
        let message = public_transaction::Message::try_new_with_fees(
            emitter,
            vec![(emitter, lee::Authority::Signer)],
            BTreeMap::from([(from, Nonce(0))]),
            Script {
                response: Response::keep_state().event(emitted(5)),
                ..Script::default()
            },
            test_fee_declaration(from),
        )
        .expect("test instruction must serialize");
        let witness_set = witness_for_zone(&message, &state.zone(), &[&signer]);
        let pub_tx = PublicTransaction::new(message, witness_set).into();

        let block = settled_block(2, tip.hash, vec![pub_tx], &state);
        let events = apply_block(Some(&tip), &block, &mut state, DevProofs::Allowed)
            .expect("transfer applies");

        assert_eq!(events.len(), 1, "There should be exactly one event emitted");
        assert_eq!(
            events[0].events.len(),
            1,
            "There should be exactly one transaction event emitted"
        );
        assert_eq!(events[0].events[0].event.data, vec![5; 4]);
        assert_eq!(events[0].events[0].event.selector, [5; 8]);
    }

    /// A funded private sender next to the initial state, for in-proof fee tests.
    fn private_sender_state(seeds: &[u8]) -> (V03State, Vec<(TestPrivateKeys, lee::Account)>) {
        let senders: Vec<_> = seeds
            .iter()
            .map(|&seed| {
                (
                    TestPrivateKeys {
                        ask: lee_core::AuthorizationSecretKey([seed; 32]),
                        d: [seed.wrapping_add(1); 32],
                        z: [seed.wrapping_add(2); 32],
                    },
                    lee::Account::funded(1_000_000_000),
                )
            })
            .collect();
        let state =
            // Block payouts credit the producer, which settlement admits only once it exists.
            test_initial_state()
                .with_public_accounts([common::test_utils::producer_seed()])
                .with_private_accounts(senders.iter().map(|(keys, account)| {
                (
                    lee_core::Commitment::new(&keys.account_id(), account),
                    lee_core::Nullifier::for_account_initialization(
                        &keys.account_id(),
                        &keys.nsk(),
                    ),
                )
            }));
        (state, senders)
    }

    /// A deshielding transfer of `amount` from the private `sender` to a public `recipient`,
    /// paying `fee` inside the proof from the sender presented under [`ALIAS_OPENING`].
    fn private_tx(
        state: &V03State,
        sender: &(TestPrivateKeys, lee::Account),
        recipient: AccountId,
        amount: u128,
        fee: Option<lee_core::FeeTransfer>,
    ) -> LeeTransaction {
        private_tx_presented(state, sender, recipient, amount, fee, true)
    }

    /// [`private_tx`] with the sender presented under its alias and bound for refunds, or
    /// canonically and unbound.
    fn private_tx_presented(
        state: &V03State,
        (keys, funded): &(TestPrivateKeys, lee::Account),
        recipient: AccountId,
        amount: u128,
        fee: Option<lee_core::FeeTransfer>,
        bound: bool,
    ) -> LeeTransaction {
        let public_actors = vec![
            Actor::native_balance(recipient),
            Actor::native_balance(system_accounts::fee_inbox_account_id()),
        ];
        let public_actor_states = public_actors
            .iter()
            .map(|actor| {
                (
                    *actor,
                    state
                        .get_account_by_id(actor.account_id)
                        .data
                        .actor_state(actor.program_account_id)
                        .clone(),
                )
            })
            .collect();
        let membership_proof = state
            .get_proof_for_commitment(&lee_core::Commitment::new(&keys.account_id(), funded))
            .expect("the sender's commitment is in state");
        let (output, proof) = lee::execute_and_prove(
            lee::ProvingInput {
                claims: Vec::new(),
                root: TransactionEntry::Sync(RootCall {
                    to: Actor::native_balance(keys.account_id()),
                    message: borsh::to_vec(&native_token::Message::Transfer {
                        to: recipient,
                        amount,
                    })
                    .unwrap(),
                }),
                fee,
                public_context: lee::PublicExecutionContext::new(
                    lee::test_utils::signed_by(public_actors, []),
                    [],
                ),
                private_witnesses: vec![update_witness(keys, funded.clone(), membership_proof)],
                dummy_inputs: Vec::new(),
                ciphertext_padding: None,
                recoveries: bound
                    .then(|| RecipientEncryption {
                        recipient: Recipient {
                            npk: keys.npk(),
                            vpk: keys.vpk(),
                            kind: PrivateAccountKind::Regular,
                            opening: Some(ALIAS_OPENING),
                        },
                        esk: EphemeralSecretKey([1; 32]),
                    })
                    .into_iter()
                    .collect(),
                private_promotions: BTreeSet::new(),
            },
            &lee::Simulation {
                public_actor_states,
                admitted_accounts: None,
            },
            &ProgramCatalog::default(),
            |_| {
                if bound {
                    SenderPresentation::Blinded(ALIAS_OPENING)
                } else {
                    SenderPresentation::Canonical
                }
            },
            |_, _| false,
            no_seal,
        )
        .expect("the private transfer proves");
        let message = lee::privacy_preserving_transaction::Message::from_circuit_output(
            BTreeMap::new(),
            output,
        );
        LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
            message,
            lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(vec![], proof),
        ))
    }

    /// A transfer of `amount` from the private `sender` to the undeclared address `to`, its
    /// credit published clear, paying `fee` as [`private_tx`] does.
    fn clear_credit_tx(
        state: &V03State,
        (keys, funded): &(TestPrivateKeys, lee::Account),
        to: AccountId,
        amount: u128,
        fee: lee_core::FeeTransfer,
    ) -> LeeTransaction {
        let public_actors = vec![Actor::native_balance(
            system_accounts::fee_inbox_account_id(),
        )];
        let public_actor_states = public_actors
            .iter()
            .map(|actor| {
                (
                    *actor,
                    state
                        .get_account_by_id(actor.account_id)
                        .data
                        .actor_state(actor.program_account_id)
                        .clone(),
                )
            })
            .collect();
        let membership_proof = state
            .get_proof_for_commitment(&lee_core::Commitment::new(&keys.account_id(), funded))
            .expect("the sender's commitment is in state");
        let (output, proof) = lee::execute_and_prove(
            lee::ProvingInput {
                claims: Vec::new(),
                root: TransactionEntry::Sync(RootCall {
                    to: Actor::native_balance(keys.account_id()),
                    message: borsh::to_vec(&native_token::Message::Transfer { to, amount })
                        .unwrap(),
                }),
                fee: Some(fee),
                public_context: lee::PublicExecutionContext::new(
                    lee::test_utils::signed_by(public_actors, []),
                    [],
                ),
                private_witnesses: vec![update_witness(keys, funded.clone(), membership_proof)],
                dummy_inputs: Vec::new(),
                ciphertext_padding: None,
                recoveries: vec![RecipientEncryption {
                    recipient: Recipient {
                        npk: keys.npk(),
                        vpk: keys.vpk(),
                        kind: PrivateAccountKind::Regular,
                        opening: Some(ALIAS_OPENING),
                    },
                    esk: EphemeralSecretKey([1; 32]),
                }],
                private_promotions: BTreeSet::new(),
            },
            &lee::Simulation {
                public_actor_states,
                admitted_accounts: None,
            },
            &ProgramCatalog::default(),
            |_| SenderPresentation::Blinded(ALIAS_OPENING),
            |_, _| false,
            |bodies| Ok(bodies.iter().map(|_| PublicationMode::Clear).collect()),
        )
        .expect("the clear credit proves");
        let message = lee::privacy_preserving_transaction::Message::from_circuit_output(
            BTreeMap::new(),
            output,
        );
        LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
            message,
            lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(vec![], proof),
        ))
    }

    fn size_of(tx: &LeeTransaction) -> u64 {
        tx.charged_bytes().unwrap()
    }

    /// The base fee the transaction `build` makes owes for `cycles` at genesis, measured on a
    /// build paying nothing: the amount is fixed-width, so it leaves the size alone.
    fn required_for(cycles: u64, build: impl Fn(u128) -> LeeTransaction) -> u128 {
        fee_core::assess::private_fee_required(cycles, size_of(&build(0)), 8, 8)
    }

    fn inbox_fee(amount: u128, payer: AccountId) -> lee_core::FeeTransfer {
        lee_core::FeeTransfer {
            payer,
            recipient: system_accounts::fee_inbox_account_id(),
            amount,
            refund_to: None,
            tip: 0,
        }
    }

    /// A call of the scripted program at `scripted`, which keeps its state, from a private sender
    /// that only pays `fee`, presented under [`ALIAS_OPENING`] and bound for refunds.
    fn public_root_private_tx(
        state: &V03State,
        sender: &(TestPrivateKeys, lee::Account),
        scripted: Actor,
        fee: lee_core::FeeTransfer,
    ) -> LeeTransaction {
        public_root_private_tx_paid(state, sender, scripted_call(scripted), Some(fee), None)
    }

    /// A state holding one private sender and the scripted program, which it calls.
    fn publicly_paid_setup(seed: u8) -> (V03State, (TestPrivateKeys, lee::Account), Actor) {
        let (state, mut senders) = private_sender_state(&[seed]);
        let scripted = Actor::new(
            initial_pub_accounts_private_keys()[0].account_id,
            AccountId::for_test_program(event_emitter().id()),
        );
        (
            state.with_programs(vec![event_emitter()]),
            senders.remove(0),
            scripted,
        )
    }

    /// The public account that signs [`publicly_paid_private_tx`].
    fn public_payer() -> AccountId {
        initial_pub_accounts_private_keys()[1].account_id
    }

    /// [`public_root_private_tx`] paying no fee in its proof: [`public_payer`] signs it and `fee`
    /// is declared instead.
    fn publicly_paid_private_tx(
        state: &V03State,
        sender: &(TestPrivateKeys, lee::Account),
        scripted: Actor,
        fee: lee::FeeDeclaration,
    ) -> LeeTransaction {
        public_root_private_tx_paid(state, sender, scripted_call(scripted), None, Some(fee))
    }

    /// A call of the scripted program at `scripted` that keeps its state.
    fn scripted_call(scripted: Actor) -> RootCall {
        RootCall {
            to: scripted,
            message: borsh::to_vec(&Script::default()).unwrap(),
        }
    }

    fn public_root_private_tx_paid(
        state: &V03State,
        sender: &(TestPrivateKeys, lee::Account),
        root: RootCall,
        fee: Option<lee_core::FeeTransfer>,
        declared: Option<lee::FeeDeclaration>,
    ) -> LeeTransaction {
        public_root_private_tx_signed(state, sender, root, fee, declared, declared.is_some())
    }

    fn public_root_private_tx_signed(
        state: &V03State,
        (keys, funded): &(TestPrivateKeys, lee::Account),
        root: RootCall,
        fee: Option<lee_core::FeeTransfer>,
        declared: Option<lee::FeeDeclaration>,
        signed: bool,
    ) -> LeeTransaction {
        let signer_key =
            signed.then(|| TestSigner::from(&initial_pub_accounts_private_keys()[1].secret));
        let signer = signed.then(public_payer);
        let public_actors = vec![
            root.to,
            Actor::native_balance(system_accounts::fee_inbox_account_id()),
        ];
        let public_actor_states = public_actors
            .iter()
            .map(|actor| {
                (
                    *actor,
                    state
                        .get_account_by_id(actor.account_id)
                        .data
                        .actor_state(actor.program_account_id)
                        .clone(),
                )
            })
            .collect();
        let membership_proof = state
            .get_proof_for_commitment(&lee_core::Commitment::new(&keys.account_id(), funded))
            .expect("the sender's commitment is in state");
        let (output, proof) = lee::execute_and_prove(
            lee::ProvingInput {
                root: TransactionEntry::Sync(root),
                claims: Vec::new(),
                fee,
                public_context: lee::PublicExecutionContext::new(
                    lee::test_utils::signed_by(public_actors, signer),
                    signer,
                ),
                private_witnesses: vec![update_witness(keys, funded.clone(), membership_proof)],
                dummy_inputs: Vec::new(),
                ciphertext_padding: None,
                recoveries: vec![RecipientEncryption {
                    recipient: Recipient {
                        npk: keys.npk(),
                        vpk: keys.vpk(),
                        kind: PrivateAccountKind::Regular,
                        opening: Some(ALIAS_OPENING),
                    },
                    esk: EphemeralSecretKey([1; 32]),
                }],
                private_promotions: BTreeSet::new(),
            },
            &lee::Simulation {
                public_actor_states,
                admitted_accounts: None,
            },
            &ProgramCatalog {
                programs: HashMap::from([(
                    AccountId::for_test_program(event_emitter().id()),
                    Dependency {
                        program: event_emitter(),
                        kind: ProgramKind::Disclosed,
                    },
                )]),
            },
            |_| SenderPresentation::Blinded(ALIAS_OPENING),
            |_, _| false,
            no_seal,
        )
        .expect("the scripted call proves");
        let message = lee::privacy_preserving_transaction::Message {
            fee: declared,
            ..lee::privacy_preserving_transaction::Message::from_circuit_output(
                signer
                    .map(|signer| (signer, state.get_account_by_id(signer).nonce))
                    .into_iter()
                    .collect(),
                output,
            )
        };
        let signers: Vec<&TestSigner> = signer_key.iter().collect();
        LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
            message.clone(),
            lee::test_utils::privacy_witness_for(&message, proof, &signers),
        ))
    }

    fn native_balance(state: &V03State, account_id: AccountId) -> u128 {
        state
            .get_account_by_id(account_id)
            .data
            .native_balance()
            .unwrap()
    }

    /// The native credit published to `alias`, if any.
    fn published_credit(state: &V03State, alias: AccountId) -> Option<u128> {
        state
            .publications_from(0)
            .find_map(|(_, publication)| match publication {
                Publication::Clear(body) if body.to == Actor::native_balance(alias) => {
                    match borsh::from_slice(&body.message).unwrap() {
                        native_token::Message::Credit(amount) => Some(amount),
                        native_token::Message::Transfer { .. }
                        | native_token::Message::ReadState => None,
                    }
                }
                Publication::Clear(_) | Publication::Sealed(_) => None,
            })
    }

    #[test]
    fn a_private_transaction_pays_its_actual_fee_and_is_refunded_the_surplus() {
        let (state, senders) = private_sender_state(&[0x51]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(inbox_fee(amount, sender.0.account_id())),
            )
        };
        let required = required_for(0, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + surplus);
        let recipient_pre = native_balance(&state, recipient);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a reserve covering the fee settles");
        assert_eq!(summary.gas_used_exec, fee_core::market::PRIVATE_VERIFY_GAS);
        assert_eq!(summary.gas_used_stor, size_of(&tx));
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, 0);
        // The inbox keeps the actual fee; the surplus is published back to the alias.
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            required
        );
        assert_eq!(native_balance(&settled, recipient), recipient_pre + 10);
        assert_eq!(published_credit(&settled, alias), Some(surplus));
    }

    #[test]
    fn a_fake_proof_settles_only_under_a_policy_that_allows_it() {
        let (state, senders) = private_sender_state(&[0x5a]);
        let sender = &senders[0];
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(inbox_fee(amount, sender.0.account_id())),
            )
        };
        let tx = build(required_for(0, build));
        let settle = |dev_proofs| {
            settle_transaction(
                &tx,
                &mut state.clone(),
                &FeeState::genesis(),
                1,
                100,
                0,
                &mut BlockFeeSummary::default(),
                dev_proofs,
            )
        };

        settle(DevProofs::Allowed).expect("an allowing policy settles it");
        let refused = settle(DevProofs::Refused);
        // Only a dev mode prover emits a fake proof.
        let dev_mode = std::env::var("RISC0_DEV_MODE")
            .is_ok_and(|value| ["1", "true", "yes"].contains(&value.to_lowercase().as_str()));
        if dev_mode {
            let Err(BlockIngestError::StateTransition { reason, .. }) = &refused else {
                panic!("{refused:?}");
            };
            assert_eq!(
                *reason,
                lee::error::LeeError::InvalidPrivacyPreservingProof.to_string()
            );
        } else {
            refused.expect("a real proof settles under either policy");
        }
    }

    #[test]
    fn a_private_transaction_pays_its_proven_tip_before_the_refund() {
        const TIP: u64 = 5;
        let (state, senders) = private_sender_state(&[0x58]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(lee_core::FeeTransfer {
                    tip: TIP,
                    ..inbox_fee(amount, sender.0.account_id())
                }),
            )
        };
        let required = required_for(0, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + u128::from(TIP) + surplus);

        let mut settled = state.clone();
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a reserve covering the fee and tip settles");
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, u128::from(TIP));
        assert_eq!(receipt.fee.tip, u128::from(TIP));
        assert_eq!(receipt.fee.refund, surplus);
        assert_eq!(published_credit(&settled, alias), Some(surplus));

        // A dust surplus adds to the proven tip.
        let dust = fee_core::market::MIN_PRIVATE_REFUND;
        let mut dust_summary = BlockFeeSummary::default();
        let (_, dust_receipt) = settle_transaction(
            &build(required + u128::from(TIP) + dust),
            &mut state.clone(),
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut dust_summary,
            DevProofs::Allowed,
        )
        .expect("settles");
        assert_eq!(dust_summary.revenue_tip, u128::from(TIP) + dust);
        assert_eq!(dust_receipt.fee.tip, u128::from(TIP) + dust);
        assert_eq!(dust_receipt.fee.refund, 0);

        // A reserve covering the fee but not the tip is not admissible.
        let short = build(required + u128::from(TIP) - 1);
        assert!(matches!(
            settle_transaction(
                &short,
                &mut state.clone(),
                &FeeState::genesis(),
                1,
                100,
                0,
                &mut BlockFeeSummary::default(),
                DevProofs::Allowed,
            ),
            Err(BlockIngestError::InvalidFeeClass { .. })
        ));
    }

    #[test]
    fn an_unbound_payers_surplus_is_kept_as_tip() {
        let (state, senders) = private_sender_state(&[0x56]);
        let sender = &senders[0];
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx_presented(
                &state,
                sender,
                recipient,
                10,
                Some(inbox_fee(amount, sender.0.account_id())),
                false,
            )
        };
        let required = required_for(0, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + surplus);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("settles");
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, surplus);
        assert_eq!(published_credit(&settled, sender.0.account_id()), None);
    }

    #[test]
    fn a_dust_surplus_is_kept_as_tip() {
        let (state, senders) = private_sender_state(&[0x52]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(inbox_fee(amount, sender.0.account_id())),
            )
        };
        let required = required_for(0, build);
        let reserve = required + fee_core::market::MIN_PRIVATE_REFUND;
        let tx = build(reserve);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("settles");
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, fee_core::market::MIN_PRIVATE_REFUND);
        assert_eq!(
            receipt,
            TransactionReceipt {
                success: true,
                fee: FeeReceipt {
                    gas_exec: summary.gas_used_exec,
                    gas_stor: summary.gas_used_stor,
                    fee_base: required,
                    tip: fee_core::market::MIN_PRIVATE_REFUND,
                    refund: 0,
                },
            }
        );
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            reserve
        );
        assert_eq!(published_credit(&settled, alias), None);
    }

    #[test]
    fn a_surplus_is_refunded_to_the_proofs_public_target() {
        let (state, senders) = private_sender_state(&[0x57]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let build = |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(lee_core::FeeTransfer {
                    refund_to: Some(recipient),
                    ..inbox_fee(amount, sender.0.account_id())
                }),
            )
        };
        let required = required_for(0, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + surplus);
        let recipient_pre = native_balance(&state, recipient);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("settles");
        assert_eq!(
            receipt,
            TransactionReceipt {
                success: true,
                fee: FeeReceipt {
                    gas_exec: summary.gas_used_exec,
                    gas_stor: summary.gas_used_stor,
                    fee_base: required,
                    tip: 0,
                    refund: surplus,
                },
            }
        );
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, 0);
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            required
        );
        // The target gets the transfer and the surplus; nothing is published to the alias.
        assert_eq!(
            native_balance(&settled, recipient),
            recipient_pre + 10 + surplus
        );
        assert_eq!(published_credit(&settled, alias), None);
    }

    #[test]
    fn a_private_transaction_whose_public_part_fails_reverts_to_its_fee_fallback() {
        let (state, senders) = private_sender_state(&[0x58]);
        let state = state.with_programs(vec![event_emitter()]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        let scripted = Actor::new(
            initial_pub_accounts_private_keys()[0].account_id,
            AccountId::for_test_program(event_emitter().id()),
        );
        // The block has `budget` execution gas left after the proof's verification: the
        // scripted public root runs out of it, which settlement charges in full.
        let budget = 5_000;
        let tip = 5;
        let build = |amount| {
            public_root_private_tx(
                &state,
                sender,
                scripted,
                lee_core::FeeTransfer {
                    tip,
                    ..inbox_fee(amount, sender.0.account_id())
                },
            )
        };
        let required = required_for(budget, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + u128::from(tip) + surplus);
        let LeeTransaction::PrivacyPreserving(private_tx) = &tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let fallback = private_tx
            .message
            .execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref())
            .expect("the payer's pre-state covers the reserve");

        let mut settled = state;
        let mut summary = BlockFeeSummary {
            gas_used_exec: fee_core::market::MAX_GAS_EXEC
                - fee_core::market::PRIVATE_VERIFY_GAS
                - budget,
            ..BlockFeeSummary::default()
        };
        let (events, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a failing public part reverts to the fallback");
        assert_eq!(
            receipt,
            TransactionReceipt {
                success: false,
                fee: FeeReceipt {
                    gas_exec: fee_core::market::PRIVATE_VERIFY_GAS + budget,
                    gas_stor: summary.gas_used_stor,
                    fee_base: required,
                    tip: u128::from(tip),
                    refund: surplus,
                },
            }
        );
        assert!(events.is_empty());
        assert_eq!(summary.gas_used_exec, fee_core::market::MAX_GAS_EXEC);
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, u128::from(tip));
        // The reserve reached the inbox and the surplus went back to the alias.
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            required + u128::from(tip)
        );
        assert_eq!(published_credit(&settled, alias), Some(surplus));
        // The payer's note is spent for the fallback's state; none of the other proven
        // commitments land. (The root kept the payer's state, so its proven post-state is the
        // fallback's own.)
        assert!(
            settled
                .get_proof_for_commitment(&fallback.commitment)
                .is_some()
        );
        for commitment in private_tx.message.execution.commitments() {
            if commitment != fallback.commitment {
                assert!(settled.get_proof_for_commitment(&commitment).is_none());
            }
        }
    }

    /// A private transaction paying `fee` whose public root writes a scripted shard on the inbox.
    fn guard_breaking_private_tx(
        state: &V03State,
        sender: &(TestPrivateKeys, lee::Account),
        fee: lee_core::FeeTransfer,
    ) -> LeeTransaction {
        public_root_private_tx_paid(
            state,
            sender,
            RootCall {
                to: Actor::new(
                    system_accounts::fee_inbox_account_id(),
                    AccountId::for_test_program(event_emitter().id()),
                ),
                message: borsh::to_vec(&Script::write(vec![7; 4])).unwrap(),
            },
            Some(fee),
            None,
        )
    }

    fn main_run_cycles(state: &V03State, tx: &LeeTransaction) -> u64 {
        let LeeTransaction::PrivacyPreserving(private_tx) = tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let (_, charge) = lee::ValidatedStateDiff::from_privacy_preserving_transaction_metered(
            private_tx,
            state,
            1,
            100,
            lee::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
            DevProofs::Allowed,
        )
        .expect("the public part runs");
        assert_eq!(charge.revert, None);
        assert!(charge.cycles < 1_000_000);
        charge.cycles
    }

    fn assert_guard_reverts_to_fallback(
        state: V03State,
        tx: &LeeTransaction,
        build: impl Fn(u128) -> LeeTransaction,
        reserve: u128,
        tip: u64,
        alias: AccountId,
    ) -> V03State {
        let LeeTransaction::PrivacyPreserving(private_tx) = tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let fallback = private_tx
            .message
            .execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref())
            .expect("the payer's pre-state covers the reserve");
        let inbox = system_accounts::fee_inbox_account_id();
        let inbox_pre = state.get_account_by_id(inbox);
        let cycles = main_run_cycles(&state, tx);
        let fee_base = required_for(cycles, build);
        let paid = fee_base.checked_add(u128::from(tip)).unwrap();
        let refund = reserve
            .checked_sub(paid)
            .expect("the reserve covers the fee and tip");
        assert!(refund > fee_core::market::MIN_PRIVATE_REFUND);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (events, receipt) = settle_transaction(
            tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a guard breaking private transaction reverts to the fallback");
        assert_eq!(
            receipt,
            TransactionReceipt {
                success: false,
                fee: FeeReceipt {
                    gas_exec: fee_core::market::PRIVATE_VERIFY_GAS
                        .checked_add(cycles)
                        .unwrap(),
                    gas_stor: size_of(tx),
                    fee_base,
                    tip: u128::from(tip),
                    refund,
                },
            }
        );
        assert_eq!(summary.revenue_base, fee_base);
        assert!(events.is_empty());
        let inbox_post = settled.get_account_by_id(inbox);
        assert_eq!(
            inbox_post.data.native_balance().unwrap(),
            inbox_pre
                .data
                .native_balance()
                .unwrap()
                .checked_add(paid)
                .unwrap()
        );
        let non_native = |account: &lee::Account| {
            account
                .data
                .actor_states
                .iter()
                .filter(|(program, _)| **program != native_token::NATIVE_TOKEN_PROGRAM_ID)
                .map(|(program, shard)| (*program, shard.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(non_native(&inbox_post), non_native(&inbox_pre));
        assert_eq!(published_credit(&settled, alias), Some(refund));
        assert!(
            settled
                .get_proof_for_commitment(&fallback.commitment)
                .is_some()
        );
        for commitment in private_tx.message.execution.commitments() {
            if commitment != fallback.commitment {
                assert!(settled.get_proof_for_commitment(&commitment).is_none());
            }
        }

        let replay = settle_transaction(
            tx,
            &mut settled.clone(),
            &FeeState::genesis(),
            2,
            200,
            0,
            &mut BlockFeeSummary::default(),
            DevProofs::Allowed,
        );
        assert!(
            matches!(replay, Err(BlockIngestError::StateTransition { .. })),
            "a settled revert cannot be replayed"
        );
        settled
    }

    #[test]
    fn a_failing_fee_fallback_reports_the_broken_guard() {
        let broken = BlockIngestError::RestrictedAccountModification {
            tx_index: 3,
            reason: "inbox state written".to_owned(),
        };
        let BlockIngestError::StateTransition { tx_index, reason } = fallback_error(
            3,
            LeeError::InvalidInput("commitment seen".to_owned()),
            &broken,
        ) else {
            panic!("a fallback refused by lee is a state transition error");
        };
        assert_eq!(tx_index, 3);
        assert!(reason.contains("commitment seen"), "{reason}");
        assert!(reason.contains("inbox state written"), "{reason}");
        let BlockIngestError::HostFailure {
            tx_index: host_index,
            reason: host_reason,
        } = fallback_error(3, LeeError::HostFailure("broken pipe".to_owned()), &broken)
        else {
            panic!("a host failure stays a host failure");
        };
        assert_eq!((host_index, host_reason.as_str()), (3, "broken pipe"));
    }

    #[test]
    fn a_private_transaction_breaking_a_guard_reverts_to_its_fee_fallback() {
        let (state, senders) = private_sender_state(&[0x5b]);
        let state = state.with_programs(vec![event_emitter()]);
        let sender = &senders[0];
        let tip = 5;
        let build = |amount| {
            guard_breaking_private_tx(
                &state,
                sender,
                lee_core::FeeTransfer {
                    tip,
                    ..inbox_fee(amount, sender.0.account_id())
                },
            )
        };
        let reserve = required_for(1_000_000, build) + u128::from(tip);
        let tx = build(reserve);
        let settled = assert_guard_reverts_to_fallback(
            state.clone(),
            &tx,
            build,
            reserve,
            tip,
            sender.0.account_id().blinded(&ALIAS_OPENING),
        );
        assert_eq!(
            settled
                .get_account_by_id(system_accounts::fee_inbox_account_id())
                .data
                .actor_states
                .get(&AccountId::for_test_program(event_emitter().id())),
            None
        );
    }

    #[test]
    fn a_private_transaction_crediting_the_inbox_past_its_reserve_reverts_to_its_fee_fallback() {
        let (state, senders) = private_sender_state(&[0x5d]);
        let sender = &senders[0];
        let payer = public_payer();
        let tip = 5;
        let build = |amount| {
            public_root_private_tx_signed(
                &state,
                sender,
                RootCall {
                    to: Actor::native_balance(payer),
                    message: borsh::to_vec(&native_token::Message::Transfer {
                        to: system_accounts::fee_inbox_account_id(),
                        amount: 1,
                    })
                    .unwrap(),
                },
                Some(lee_core::FeeTransfer {
                    tip,
                    ..inbox_fee(amount, sender.0.account_id())
                }),
                None,
                true,
            )
        };
        let reserve = required_for(1_000_000, build) + u128::from(tip);
        let tx = build(reserve);
        let payer_pre = state.get_account_by_id(payer);
        let settled = assert_guard_reverts_to_fallback(
            state.clone(),
            &tx,
            build,
            reserve,
            tip,
            sender.0.account_id().blinded(&ALIAS_OPENING),
        );
        // The signer's nonce still advances; its transfer does not land.
        let payer_post = settled.get_account_by_id(payer);
        assert_eq!(payer_post.nonce.0, payer_pre.nonce.0 + 1);
        assert_eq!(
            payer_post.data.native_balance(),
            payer_pre.data.native_balance()
        );
    }

    #[test]
    fn a_block_carrying_a_guard_reverted_private_transaction_applies() {
        let (state, senders) = private_sender_state(&[0x5c]);
        let mut state = state.with_programs(vec![event_emitter()]);
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let sender = &senders[0];
        let build = |amount| {
            guard_breaking_private_tx(&state, sender, inbox_fee(amount, sender.0.account_id()))
        };
        let tx = build(required_for(1_000_000, build));

        let block = settled_block(2, genesis.header.hash, vec![tx], &state);
        assert!(!block.body.receipts[0].success);
        assert!(block.body.receipts[0].fee.fee_base > 0);
        apply_block(
            Some(&tip_of(&genesis)),
            &block,
            &mut state,
            DevProofs::Allowed,
        )
        .expect("the validator settles the revert as the builder did");
    }

    #[test]
    fn a_failing_public_part_is_bounded_by_what_its_reserve_pays_for() {
        let (state, senders) = private_sender_state(&[0x58]);
        let state = state.with_programs(vec![event_emitter()]);
        let sender = &senders[0];
        let scripted = Actor::new(
            initial_pub_accounts_private_keys()[0].account_id,
            AccountId::for_test_program(event_emitter().id()),
        );
        // The block is empty, but the reserve pays for only `budget` cycles past the tip, which
        // the scripted public root runs out of: a charged revert, not a fee above the reserve.
        let budget = 5_000;
        // Worth 100 cycles at the genesis base fee, so a budget that ignored it would show.
        let tip = 800;
        let build = |amount| {
            public_root_private_tx(
                &state,
                sender,
                scripted,
                lee_core::FeeTransfer {
                    tip,
                    ..inbox_fee(amount, sender.0.account_id())
                },
            )
        };
        let required = required_for(budget, build);
        let reserve = required + u128::from(tip);
        let tx = build(reserve);

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a public part out of its reserve's cycles reverts to the fallback");
        assert!(!receipt.success);
        assert_eq!(
            summary.gas_used_exec,
            fee_core::market::PRIVATE_VERIFY_GAS + budget
        );
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, u128::from(tip));
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            reserve
        );
    }

    #[test]
    fn a_private_transaction_declaring_its_fee_charges_its_public_signer() {
        let (state, sender, scripted) = publicly_paid_setup(0x5a);
        let payer = public_payer();
        let gas_limit = fee_core::market::PRIVATE_VERIFY_GAS + 1_000_000;
        let tx = publicly_paid_private_tx(
            &state,
            &sender,
            scripted,
            lee::FeeDeclaration::new(payer, gas_limit, 3, u128::MAX),
        );
        let LeeTransaction::PrivacyPreserving(private_tx) = &tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let payer_pre = native_balance(&state, payer);
        let nonce_pre = state.get_account_by_id(payer).nonce;

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a declared fee settles");
        assert!(receipt.success);
        // The root needs more than the 5,000 cycles the revert test leaves it.
        let cycles = summary.gas_used_exec - fee_core::market::PRIVATE_VERIFY_GAS;
        assert!(cycles > 5_000 && cycles < fee_core::market::PRIVATE_VERIFY_GAS);
        let base = fee_core::assess::fee_for(summary.gas_used_exec, size_of(&tx), 0, 8, 8);
        assert_eq!(summary.gas_used_stor, size_of(&tx));
        assert_eq!(summary.revenue_base, base);
        assert_eq!(summary.revenue_tip, 3);
        assert_eq!(
            receipt.fee.gas_exec, summary.gas_used_exec,
            "verification gas included"
        );
        assert_eq!(receipt.fee.gas_stor, size_of(&tx));
        assert_eq!((receipt.fee.fee_base, receipt.fee.tip), (base, 3));
        // The signer pays the actual fee and its tip; the proof pays nothing.
        assert_eq!(native_balance(&settled, payer), payer_pre - base - 3);
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            base + 3
        );
        assert_eq!(
            settled.get_account_by_id(payer).nonce,
            Nonce(nonce_pre.0 + 1)
        );
        for commitment in private_tx.message.execution.commitments() {
            assert!(settled.get_proof_for_commitment(&commitment).is_some());
        }
    }

    #[test]
    fn a_declared_fee_pays_for_a_reverted_private_transaction_that_spends_no_note() {
        let (state, sender, scripted) = publicly_paid_setup(0x5b);
        let payer = public_payer();
        // The scripted public root runs out of the gas left after the proof's verification.
        let gas_limit = fee_core::market::PRIVATE_VERIFY_GAS + 5_000;
        let tx = publicly_paid_private_tx(
            &state,
            &sender,
            scripted,
            lee::FeeDeclaration::new(payer, gas_limit, 0, u128::MAX),
        );
        let LeeTransaction::PrivacyPreserving(private_tx) = &tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let payer_pre = native_balance(&state, payer);
        let nonce_pre = state.get_account_by_id(payer).nonce;

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (events, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a failing public part is a charged revert");
        assert!(!receipt.success);
        assert!(events.is_empty());
        assert_eq!(summary.gas_used_exec, gas_limit);
        let charged = fee_core::assess::fee_for(gas_limit, size_of(&tx), 0, 8, 8);
        assert_eq!(receipt.fee.gas_exec, gas_limit);
        assert_eq!(receipt.fee.fee_base + receipt.fee.tip, charged);
        assert_eq!(native_balance(&settled, payer), payer_pre - charged);
        assert_eq!(
            settled.get_account_by_id(payer).nonce,
            Nonce(nonce_pre.0 + 1)
        );
        // No proven note lands and the sender's note stays unspent.
        for commitment in private_tx.message.execution.commitments() {
            assert!(settled.get_proof_for_commitment(&commitment).is_none());
        }
        for (nullifier, _) in private_tx.message.execution.nullifiers() {
            assert!(!settled.is_spent(&nullifier));
        }
        // The advanced nonce stops the proof from being replayed.
        summary = BlockFeeSummary::default();
        let err = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            2,
            200,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .unwrap_err();
        assert!(
            matches!(&err, BlockIngestError::InvalidFeeClass { reason, .. } if reason.contains("Nonce mismatch")),
            "{err:?}"
        );
    }

    #[test]
    fn a_declared_fee_naming_a_payer_that_does_not_sign_is_rejected() {
        let (state, sender, scripted) = publicly_paid_setup(0x5c);
        let outsider = initial_pub_accounts_private_keys()[0].account_id;
        let tx = publicly_paid_private_tx(
            &state,
            &sender,
            scripted,
            lee::FeeDeclaration::new(
                outsider,
                fee_core::market::PRIVATE_VERIFY_GAS + 1_000_000,
                0,
                u128::MAX,
            ),
        );

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        assert!(matches!(
            settle_transaction(
                &tx,
                &mut settled,
                &FeeState::genesis(),
                1,
                100,
                0,
                &mut summary,
                DevProofs::Allowed,
            ),
            Err(BlockIngestError::InvalidFeeClass { reason, .. }) if reason.contains("authorization")
        ));
    }

    #[test]
    fn a_declared_fee_cannot_credit_the_fee_inbox_from_its_public_part() {
        // Only an in-proof fee may raise the inbox; a declared one is reserved from its payer, so
        // the credit reverts.
        let (state, sender, _) = publicly_paid_setup(0x5d);
        let payer = public_payer();
        let inbox = system_accounts::fee_inbox_account_id();
        let tx = public_root_private_tx_paid(
            &state,
            &sender,
            RootCall {
                to: Actor::native_balance(payer),
                message: borsh::to_vec(&native_token::Message::Transfer {
                    to: inbox,
                    amount: 1,
                })
                .unwrap(),
            },
            None,
            Some(lee::FeeDeclaration::new(
                payer,
                fee_core::market::PRIVATE_VERIFY_GAS + 1_000_000,
                0,
                u128::MAX,
            )),
        );

        let inbox_balance = |at: &V03State| {
            at.get_account_by_id(inbox)
                .data
                .native_balance()
                .unwrap_or(0)
        };
        let before = inbox_balance(&state);
        let payer_nonce = state.get_account_by_id(payer).nonce.0;
        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("the credit settles as a paid revert");

        assert!(!receipt.success);
        assert_eq!(
            inbox_balance(&settled),
            before + receipt.fee.fee_base + receipt.fee.tip
        );
        assert_eq!(settled.get_account_by_id(payer).nonce.0, payer_nonce + 1);
    }

    #[test]
    fn a_clear_credit_to_an_unbound_alias_reverts_at_its_metered_fee_and_is_refunded_the_surplus() {
        let (state, senders) = private_sender_state(&[0x59, 0x60]);
        let sender = &senders[0];
        let alias = sender.0.account_id().blinded(&ALIAS_OPENING);
        // The recipient's alias, which no recovery binds.
        let unbound = senders[1].0.account_id().blinded(&[10; 32]);
        let build = |amount| {
            clear_credit_tx(
                &state,
                sender,
                unbound,
                10,
                inbox_fee(amount, sender.0.account_id()),
            )
        };
        let required = required_for(0, build);
        let surplus = fee_core::market::MIN_PRIVATE_REFUND + 1;
        let tx = build(required + surplus);
        let LeeTransaction::PrivacyPreserving(private_tx) = &tx else {
            unreachable!("a privacy-preserving transaction was built");
        };
        let fallback = private_tx
            .message
            .execution
            .proven_fee
            .as_ref()
            .and_then(|fee| fee.fallback.as_ref())
            .expect("the payer's pre-state covers the reserve");
        // The payment's proven post-state is not the fallback's own.
        let paid = private_tx.message.execution.commitments();
        assert!(!paid.is_empty());
        assert!(!paid.contains(&fallback.commitment));

        let mut settled = state;
        let mut summary = BlockFeeSummary::default();
        let (_, receipt) = settle_transaction(
            &tx,
            &mut settled,
            &FeeState::genesis(),
            1,
            100,
            0,
            &mut summary,
            DevProofs::Allowed,
        )
        .expect("a clear credit to an unbound alias reverts to the fallback");
        assert!(!receipt.success);
        // The native public part meters nothing, so the proof's verification is all that is
        // charged.
        assert_eq!(summary.gas_used_exec, fee_core::market::PRIVATE_VERIFY_GAS);
        assert_eq!(summary.gas_used_stor, size_of(&tx));
        assert_eq!(summary.revenue_base, required);
        assert_eq!(summary.revenue_tip, 0);
        // The inbox keeps the actual fee; the surplus is published back to the payer's alias.
        assert_eq!(
            native_balance(&settled, system_accounts::fee_inbox_account_id()),
            required
        );
        assert_eq!(published_credit(&settled, alias), Some(surplus));
        // The payment is neither published nor committed: the payer's note is spent for the
        // fallback's state.
        assert_eq!(published_credit(&settled, unbound), None);
        assert!(
            settled
                .get_proof_for_commitment(&fallback.commitment)
                .is_some()
        );
        for commitment in paid {
            assert!(settled.get_proof_for_commitment(&commitment).is_none());
        }
    }

    #[test]
    fn a_block_with_a_tampered_receipt_is_rejected() {
        let mut state =
            test_initial_state().with_public_accounts([common::test_utils::producer_seed()]);
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let tip = tip_of(&genesis);

        let accounts = initial_pub_accounts_private_keys();
        let tx = create_transaction_native_token_transfer_in(
            &state.zone(),
            accounts[0].account_id,
            0,
            accounts[1].account_id,
            10,
            &TestSigner::from(&accounts[0].secret),
        );
        let block = settled_block(2, tip.hash, vec![tx], &state);
        let receipt = block.body.receipts[0];
        assert!(receipt.success);
        apply_block(Some(&tip), &block, &mut state.clone(), DevProofs::Allowed)
            .expect("the honest block applies");

        let wrong_fee = TransactionReceipt {
            fee: FeeReceipt {
                fee_base: receipt.fee.fee_base + 1,
                ..receipt.fee
            },
            ..receipt
        };
        let wrong_status = TransactionReceipt {
            success: false,
            ..receipt
        };
        let exempt = TransactionReceipt::EXEMPT;
        for (receipts, tx_index, listed, settled) in [
            (vec![wrong_fee], 0, Some(wrong_fee), Some(receipt)),
            (vec![wrong_status], 0, Some(wrong_status), Some(receipt)),
            (vec![exempt], 0, Some(exempt), Some(receipt)),
            (vec![], 0, None, Some(receipt)),
            (vec![receipt, receipt], 1, Some(receipt), None),
        ] {
            let tampered = HashableBlockData {
                receipts,
                ..HashableBlockData::from(block.clone())
            }
            .into_pending_block();
            let err = apply_block(
                Some(&tip),
                &tampered,
                &mut state.clone(),
                DevProofs::Allowed,
            )
            .expect_err("a tampered receipt is rejected");
            assert!(
                matches!(
                    &err,
                    BlockIngestError::ReceiptMismatch { tx_index: i, listed: l, settled: s }
                        if (*i, l.as_deref().copied(), s.as_deref().copied()) == (tx_index, listed, settled)
                ),
                "got {err:?}",
            );
        }
    }

    #[test]
    fn an_underpaid_or_unpaid_private_transaction_is_rejected() {
        let (state, senders) = private_sender_state(&[0x53]);
        let sender = &senders[0];
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        let required = required_for(0, |amount| {
            private_tx(
                &state,
                sender,
                recipient,
                10,
                Some(inbox_fee(amount, sender.0.account_id())),
            )
        });

        for fee in [
            None,
            Some(inbox_fee(required - 1, sender.0.account_id())),
            // Paid to another public account: the inbox sees no credit.
            Some(lee_core::FeeTransfer {
                recipient,
                ..inbox_fee(required, sender.0.account_id())
            }),
        ] {
            let tx = private_tx(&state, sender, recipient, 10, fee);
            let mut summary = BlockFeeSummary::default();
            let err = settle_transaction(
                &tx,
                &mut state.clone(),
                &FeeState::genesis(),
                1,
                100,
                0,
                &mut summary,
                DevProofs::Allowed,
            )
            .expect_err("an unpaid fee is rejected");
            assert!(
                matches!(err, BlockIngestError::InvalidFeeClass { .. }),
                "{err:?}"
            );
            assert_eq!(summary, BlockFeeSummary::default());
        }
    }

    #[test]
    fn two_private_transactions_settle_in_one_block_and_fund_the_producer() {
        let (mut state, senders) = private_sender_state(&[0x54, 0x55]);
        let genesis = produce_dummy_block(1, None, vec![]);
        apply_block(None, &genesis, &mut state, DevProofs::Allowed).expect("genesis applies");
        let recipient = initial_pub_accounts_private_keys()[0].account_id;
        // Both senders' transactions have the same shape, so the same size.
        let required = required_for(0, |amount| {
            private_tx(
                &state,
                &senders[0],
                recipient,
                10,
                Some(inbox_fee(amount, senders[0].0.account_id())),
            )
        });

        let txs: Vec<_> = senders
            .iter()
            .map(|sender| {
                private_tx(
                    &state,
                    sender,
                    recipient,
                    10,
                    Some(inbox_fee(required + 1, sender.0.account_id())),
                )
            })
            .collect();
        let producer = common::test_utils::producer_account_for_testing();
        let producer_pre = native_balance(&state, producer);
        let block = settled_block(2, genesis.header.hash, txs, &state);
        apply_block(
            Some(&tip_of(&genesis)),
            &block,
            &mut state,
            DevProofs::Allowed,
        )
        .expect("both settle");

        // The block tail drained the inbox: base revenue to escrow (minus this block's
        // smoothed payout), tips and payout to the producer. Nothing is lost.
        assert_eq!(
            native_balance(&state, system_accounts::fee_inbox_account_id()),
            0
        );
        let producer_gain = native_balance(&state, producer) - producer_pre;
        assert!(
            producer_gain >= 2,
            "the producer receives at least the tips"
        );
        assert_eq!(
            native_balance(&state, system_accounts::fee_escrow_account_id()) + producer_gain,
            2 * required + 2
        );
    }

    /// A block whose forced fee transaction carries the summary its user
    /// transactions actually settle to, signed by the shared test key.
    fn settled_block(
        id: u64,
        prev_hash: HashType,
        transactions: Vec<LeeTransaction>,
        state: &V03State,
    ) -> common::block::Block {
        settled_block_rewarding(
            id,
            prev_hash,
            transactions,
            state,
            FeePayee::Present(common::test_utils::producer_account_for_testing()),
        )
    }

    /// [`settled_block`] with an explicit reward target, for exercising the
    /// reward-target guard.
    fn settled_block_rewarding(
        id: u64,
        prev_hash: HashType,
        mut transactions: Vec<LeeTransaction>,
        state: &V03State,
        reward: FeePayee,
    ) -> common::block::Block {
        let timestamp = id.saturating_mul(100);
        let (summary, payout, receipts) =
            super::derive_block_summary(state, &transactions, id, timestamp, DevProofs::Allowed)
                .expect("test transactions settle");
        transactions.push(LeeTransaction::Public(fee_invocation(
            summary, payout, reward,
        )));
        transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
        HashableBlockData {
            block_id: id,
            prev_block_hash: prev_hash,
            timestamp,
            transactions,
            receipts,
        }
        .into_pending_block()
    }
}
