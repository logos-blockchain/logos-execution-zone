#![allow(dead_code, reason = "TODO")]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    path::Path,
    sync::Arc,
    time::Instant,
};

use anyhow::{Context as _, Result, anyhow};
use chain_state::{
    AcceptOutcome, BlockIngestError, ChainState, ChannelEntry, L1DepositRecord, L1Order,
    PublishRecord, full_stake_releases, note_key,
};
use common::{
    Finality, HashType,
    block::{BedrockStatus, Block, HashableBlockData, TransactionReceipt},
    system_upgrades::ProposalApprovals,
    transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation},
};
use config::SequencerConfig;
use kameo::actor::ActorRef;
use kameo_actors::pubsub::PubSub;
use lee::{AccountId, Actor, PublicTransaction, public_transaction::Message};
use lee_core::GENESIS_BLOCK_ID;
use logos_blockchain_zone_sdk::{
    Slot,
    key_management_system_service::keys::{ED25519_SECRET_KEY_SIZE, ZkPublicKey},
    sequencer::{DepositInfo, WithdrawArg, WithdrawInfo},
};
pub use logos_blockchain_zone_sdk::{
    core::mantle::{NoteId, ops::channel::MsgId},
    key_management_system_service::keys::Ed25519PublicKey,
};
use mempool::MemPool;
pub use mempool::Rejected;
use num_bigint::BigUint;
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{
        ChannelId, Ed25519Key, GetChannelNotes, IndexedSignature, LiveChannelConfig, PreparedPin,
        PublishOutcome, ViewChange,
    },
};
use sequencer_channel_signing_actor::{ChannelSigningActor, protocol as channel_signing};
use sequencer_slasher_actor::{
    SlasherActorTrait,
    protocol::{Propose, Report, ReportedOffence, SetCommittee},
};
use sequencer_storage_actor::{
    protocol::{Get, Store, WriteBatch},
    utils::Pages,
};
use sharding_pool_actor::ShardingPoolActor;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::{
    logging::{log_rewind, log_update},
    storage::{
        CoreStorage, FollowWrites, HeadStateRecord, PublishWrites,
        blocks::{BlockRecord, StoredChain, chain_writes},
        bridge::{
            PendingDepositEventRecord, WithdrawalReconciliationKey, deposit_writes,
            pending_deposits, withdrawal_writes,
        },
    },
};

pub mod committee_discovery;
pub mod config;
pub mod event_filter;
pub mod faults;
pub mod fees;
pub mod logging;
pub mod pending;
pub mod recovery;
pub mod release_finality;
pub mod storage;
pub mod system_approvals;

/// How many execution gas units one storage gas unit counts for in priority: the ratio of the
/// per-block caps, rounded up, so each budget weighs by how scarce it is.
const STOR_GAS_WEIGHT: u64 =
    fee_core::market::MAX_GAS_EXEC.div_ceil(fee_core::market::MAX_GAS_STOR);

/// File in a sequencer home holding the Ed25519 key the node signs its channel inscriptions with,
/// which is the key its stake accredits.
pub const CHANNEL_SIGNING_KEY_FILE: &str = "channel_signing_key";
/// The secret of the account owning a home's founding stake.
pub const STAKE_SIGNING_KEY_FILE: &str = "sequencer_stake_signing_key";
/// File in a sequencer home holding the salt of the genesis it creates, when its config sets none.
pub const GENESIS_SALT_FILE: &str = "genesis_salt";
/// File in a sequencer home holding the public key of the Bedrock wallet key that pays its
/// inscriptions, in hex.
pub const BEDROCK_FUNDING_PUBLIC_KEY_FILE: &str = "bedrock_funding_public_key";

/// How many stored blocks one read takes when going over all of them.
const BLOCKS_PAGE: usize = 64;

/// A number of Bedrock slots, as opposed to a [`Slot`] position.
type SlotCount = u64;

/// Why the builder left a mempool transaction out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skipped {
    /// Refused by the fee screen, as admission would refuse it at this head.
    FeeScreen,
    Invalid,
}

/// Pending transactions the mempool dropped before any block took them while they could still
/// become valid, for the gossip mesh to stop treating as seen.
#[derive(Clone, Debug)]
pub struct MempoolDropped(pub Vec<HashType>);

/// What the gossip mesh screens messages against, fed from the `sequencer_stake`
/// config by `refresh_committee`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StakeConfigUpdate {
    /// The committee, which slash approvals are accepted from.
    pub accredited: HashSet<[u8; 32]>,
    /// Every key with stake on record, which channel-config messages are
    /// accepted from.
    pub staked: HashSet<[u8; 32]>,
    /// The chain's `max_block_size`, which transactions are capped at; [`None`] if the config
    /// carries no channel params.
    pub max_block_size: Option<u64>,
    /// The genesis salt approvals bind.
    pub salt: [u8; 32],
}

/// The block's gas budget: the gas the included transactions were actually
/// charged (read off the settlement summary).
#[derive(Clone, Copy, Debug, Default)]
struct DeclaredGasBudget {
    exec: u64,
    stor: u64,
}

impl DeclaredGasBudget {
    /// Whether `view`'s declared gas fits the remaining budget.
    ///
    /// Saturating rather than checked: a sum that saturates is past its cap
    /// by construction, so the answer is the same and nothing can panic.
    const fn fits(self, view: &fee_core::assess::FeeTxView) -> bool {
        self.exec.saturating_add(view.gas_limit()) <= fee_core::market::MAX_GAS_EXEC
            && self.stor.saturating_add(view.gas_stor()) <= fee_core::market::MAX_GAS_STOR
    }

    /// Whether `view` fits an empty budget at all — i.e. its declared gas is
    /// within the per-block caps. A charged transaction that fails this can
    /// never be included in any block, so it must be dropped rather than
    /// deferred (a deferral would repeat for ever).
    const fn fits_empty(view: &fee_core::assess::FeeTxView) -> bool {
        view.gas_limit() <= fee_core::market::MAX_GAS_EXEC
            && view.gas_stor() <= fee_core::market::MAX_GAS_STOR
    }

    /// Snaps the budget to the gas the block's settled transactions were
    /// actually charged: the metered count for successes and non-zero exits,
    /// the full declared budget for panics and out-of-gas.
    const fn sync(&mut self, summary: &fee_core::BlockFeeSummary) {
        self.exec = summary.gas_used_exec;
        self.stor = summary.gas_used_stor;
    }
}

/// The origin of a transaction.
#[derive(Debug, Clone, Copy)]
pub enum TransactionOrigin {
    /// Basic transactions submitted by users via RPC.
    User,
    /// Transactions generated by the sequencer itself.
    Sequencer,
    /// Transactions received via p2p gossip from a peer sequencer.
    Gossip,
}

impl From<TransactionOrigin> for sequencer_core_metrics::TransactionOrigin {
    fn from(origin: TransactionOrigin) -> Self {
        match origin {
            TransactionOrigin::User => Self::User,
            TransactionOrigin::Sequencer => Self::Sequencer,
            TransactionOrigin::Gossip => Self::Gossip,
        }
    }
}

/// Why admission refused a transaction.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    #[error(transparent)]
    Fee(#[from] fees::Error),
    #[error(transparent)]
    Authentication(#[from] lee::HeadAuthError),
    #[error(transparent)]
    Pending(#[from] pending::PendingRefusal),
    #[error("Invalid privacy-preserving proof")]
    InvalidProof,
    /// A commitment, nullifier or recovery binding the head already holds.
    #[error(transparent)]
    AlreadySeen(lee::error::LeeError),
}

pub struct SequencerCore<S: CoreStorage, B: BedrockActorTrait, Sl: SlasherActorTrait> {
    // TODO: Remove in favor of `sequencer_config` field
    channel_id: ChannelId,
    /// Two-tier chain state: production builds on its head; the publisher's
    /// `on_follow` sink feeds adopted/orphaned/finalized peer blocks into it.
    chain: Arc<Mutex<ChainState>>,
    /// Ordered by tip per declared gas, one lane per signer's nonce sequence.
    mempool: SequencerMemPool,
    sequencer_config: SequencerConfig,
    /// Signs this node's approval of a slash.
    channel_signing_key: Ed25519Key,
    /// Collects the accredited signatures a channel config update or a pin needs.
    channel_signer: ActorRef<ChannelSigningActor>,
    /// The config draft zone-sdk last funded for us, submitted once its
    /// signatures are in.
    config_draft: Option<ConfigDraft>,
    finalized_config: MsgId,
    /// Committee approvals of `system_upgrader` changes, until a threshold builds one.
    system_approvals: system_approvals::SystemApprovals,
    /// Deposits seen on L1 but not yet final, minted in a block pinned on
    /// their notes. In memory only: after a restart they mint once final.
    observed_deposits: Vec<DepositInfo>,
    #[cfg(test)]
    fail_build: bool,
    #[cfg(test)]
    host_failure_on: Option<HashType>,
    /// The update last published to the gossip mesh.
    stake_config: StakeConfigUpdate,

    storage_ref: ActorRef<S>,
    bedrock_pool_ref: ActorRef<ShardingPoolActor<B, ChannelId>>,
    stake_config_pubsub_ref: ActorRef<PubSub<StakeConfigUpdate>>,
    mempool_dropped_pubsub_ref: ActorRef<PubSub<MempoolDropped>>,
    /// Records offending inscriptions and proposes the slashes for them.
    slasher_ref: ActorRef<Sl>,
}

/// A funded channel config, from the moment zone-sdk funds it to the moment it
/// lands or is given up on.
///
/// The fee note funding it is reserved only for a while, so a draft is
/// disposable.
struct ConfigDraft {
    prepared: sequencer_bedrock_actor::protocol::PreparedConfig,
    /// Submitted once; zone-sdk re-posts it from there on.
    submitted: bool,
    /// Channel slot the submission went out at, which starts the clock on
    /// [`SequencerCore::CONFIG_LANDING_DEADLINE`].
    submitted_at: Option<Slot>,
}

impl<S: CoreStorage, B: BedrockActorTrait, Sl: SlasherActorTrait> SequencerCore<S, B, Sl> {
    /// Channel slots a submitted config gets to land before this node funds
    /// another; a margin over observed Bedrock confirmation lag.
    const CONFIG_LANDING_DEADLINE: SlotCount = 30;

    #[expect(
        clippy::too_many_arguments,
        reason = "TODO: Refactor when SequencerCore will be implementation detail of ExecutorActor"
    )]
    pub async fn new(
        config: SequencerConfig,
        mempool: SequencerMemPool,
        chain: ChainState,
        finalized_config: MsgId,
        channel_signing_key: Ed25519Key,
        storage_ref: ActorRef<S>,
        bedrock_pool_ref: ActorRef<ShardingPoolActor<B, ChannelId>>,
        stake_config_pubsub_ref: ActorRef<PubSub<StakeConfigUpdate>>,
        mempool_dropped_pubsub_ref: ActorRef<PubSub<MempoolDropped>>,
        slasher_ref: ActorRef<Sl>,
        channel_signer: ActorRef<ChannelSigningActor>,
    ) -> Result<Self> {
        let channel_id = config.bedrock_config.channel_id;

        let state = storage_ref
            .ask(Get::<HeadStateRecord>::default())
            .await
            .context("Failed to read state from store")?
            .context("Store holds a chain but no state")?
            .into_state();

        let stake_config = committee_discovery::read_config(&state).context(
            "sequencer_stake config account is absent or undecodable; this chain's state is not \
             one this sequencer can operate on",
        )?;
        slasher_ref
            .tell(SetCommittee(stake_config))
            .await
            .context("Failed to hand the slasher its committee")?;

        let system_approvals = storage_ref
            .ask(Get::<storage::SystemApprovalsRecord>::default())
            .await
            .context("Failed to read the system_upgrader approvals")?
            .and_then(|storage::SystemApprovalsRecord { bytes }| {
                let approvals = system_approvals::SystemApprovals::from_bytes(&bytes);
                if approvals.is_none() {
                    warn!("Dropping persisted system_upgrader approvals that don't decode");
                }
                approvals
            })
            .unwrap_or_default();

        let mut sequencer = Self {
            channel_id,
            chain: Arc::new(Mutex::new(chain)),
            mempool,
            stake_config: StakeConfigUpdate::default(),
            storage_ref,
            bedrock_pool_ref,
            stake_config_pubsub_ref,
            mempool_dropped_pubsub_ref,
            slasher_ref,
            channel_signer,
            config_draft: None,
            finalized_config,
            channel_signing_key,
            sequencer_config: config,
            system_approvals,
            observed_deposits: Vec::new(),
            #[cfg(test)]
            fail_build: false,
            #[cfg(test)]
            host_failure_on: None,
        };
        sequencer_core_metrics::record_mempool_max_size(
            sequencer.sequencer_config.mempool_max_size,
        );
        sequencer_core_metrics::record_chain_height(sequencer.chain_height().await.unwrap_or(0));
        sequencer
            .refresh_committee()
            .await
            .context("Failed to refresh committee")?;

        Ok(sequencer)
    }

    /// Feeds one channel update into the chain state and mirrors it to the
    /// store: finalized entries first, then the view change. Production builds
    /// on this same head.
    pub async fn on_channel_update(
        &mut self,
        update: &sequencer_bedrock_actor::protocol::ChannelUpdate,
    ) {
        let sequencer_bedrock_actor::protocol::ChannelUpdate {
            lib_slot: _,
            finalized_config,
            view,
            finalized,
            deposits,
            pending_deposits,
            withdrawals,
            undecodable,
            finalized_signers,
        } = &update;
        if !pending_deposits.is_empty() {
            self.on_observed_deposits(pending_deposits).await;
        }

        let moved_head = !finalized.is_empty()
            || match view {
                ViewChange::Extension(adopted) => !adopted.is_empty(),
                ViewChange::Conflict { .. } => true,
            };

        // A final deposit is minted from its store record from here on.
        self.observed_deposits.retain(|observed_deposit| {
            deposits
                .iter()
                .all(|(_, deposit)| deposit.op_id != observed_deposit.op_id)
        });

        // Read off L1 before the lock is taken.
        let release_finality::JudgedUpdate {
            finalized,
            view,
            held_finally_absent_keys,
        } = &release_finality::judged_update(
            &self.bedrock_pool_ref,
            self.channel_id,
            &self.chain,
            |chain| record_l1_deposits(chain, deposits, &self.observed_deposits),
            finalized,
            view,
        )
        .await;

        // NOTE: Theoretically Zone SDK may re-deliver an already seen deposit or
        // finalization. Both are idempotent here: a deposit already on record is
        // not re-appended, and a finalization only ever moves the tier forward.
        let deposit_records: Vec<PendingDepositEventRecord> = deposits
            .iter()
            .map(|(_, deposit)| pending_deposit_event_record(deposit))
            .collect();
        // A set, because a released note identifies its withdrawal outright: the
        // chain releases a note once, so a repeat here is a re-delivery, not a
        // second withdrawal.
        let consumed_withdrawals: HashSet<WithdrawalReconciliationKey> =
            withdrawals.iter().flat_map(released_note_keys).collect();

        let own_key = self.channel_signing_key.public_key();

        // The lock is held across the persist below so disk writes land in apply
        // order — the produce path persists under this same lock.
        let (resubmit_txs, recorded_deposits, unmatched_withdrawals, head_height) = {
            let mut chain = self.chain.lock().await;

            let stored = StoredChain::of(&chain);
            let head_before: Vec<Block> = chain.head_blocks().cloned().collect();
            let head_tip_before = chain.head_tip().map(|tip| tip.block_id);
            let pin_before = chain.pin();
            log_update(view, finalized, head_tip_before);

            // Set before the finalized entries, which apply these held entries to the final tier.
            chain.set_finally_absent_keys(held_finally_absent_keys.iter().cloned());
            record_l1_deposits(&mut chain, deposits, &self.observed_deposits);

            // Finalized first: the view below is what lies above it.
            let mut irreversible_redelivered: Vec<Block> = Vec::new();
            let mut events = Vec::new();
            let mut judged = Vec::new();
            for entry in finalized {
                // A root lineage over a held tier is a store restored without its view.
                let judgeable = chain.final_tip().is_some() && chain.final_msg() != MsgId::root();
                let final_before = chain.final_msg();
                let outcome = chain.apply_finalized_at(
                    entry.msg,
                    entry.parent,
                    entry.block.as_ref(),
                    &entry.finally_absent_keys,
                    entry.final_order(),
                );
                let (Some(block), Some(outcome)) = (&entry.block, outcome) else {
                    continue;
                };
                match &outcome {
                    AcceptOutcome::Applied(entry_events) => {
                        events.extend(entry_events.clone());
                        // Counted once final: until then a conflict can orphan it.
                        if finalized_signers.contains(&(entry.msg, own_key)) {
                            sequencer_core_metrics::increment_blocks_produced_total();
                        }
                    }
                    // A re-delivery of the final tip: it is irreversible all the
                    // same, so it still settles its deposits.
                    AcceptOutcome::AlreadyApplied => {
                        irreversible_redelivered.push(block.clone());
                    }
                    AcceptOutcome::Parked(err) => {
                        warn!(
                            block_id = block.header.block_id,
                            final_tip = chain.final_tip().map(|tip| tip.block_id),
                            error = format_args!("{:#}", anyhow!(err.clone())),
                            "Finalized block did not apply, the final tier stays where it was"
                        );
                    }
                }
                judged.push(faults::Finalized {
                    msg: entry.msg,
                    outcome,
                    next: faults::became_next(
                        judgeable,
                        final_before,
                        chain.final_msg(),
                        entry.msg,
                    ),
                });
            }
            // Before the persist, as Bedrock stores the checkpoint past this update once it is.
            self.report_offences(faults::judge(undecodable, &judged, finalized_signers))
                .await;
            let newly_final = chain.take_newly_final();
            let irreversible: Vec<Block> = newly_final
                .iter()
                .chain(&irreversible_redelivered)
                .cloned()
                .collect();

            match view {
                ViewChange::Extension(adopted) => chain.apply_extension(adopted.clone()),
                ViewChange::Conflict { canonical, .. } => chain.apply_conflict(canonical.clone()),
            }

            let pin_after = chain.pin();
            if pin_before != pin_after {
                info!(pin = %pin_after, "Channel pin moved");
            }
            let head_tip_after = chain.head_tip().map(|tip| tip.block_id);
            log_rewind(head_tip_before, head_tip_after, pin_after);

            // User txs of blocks that left the head without finalizing, returned
            // to the mempool below. Matched by hash: a block that is still held,
            // or that finalized, keeps its transactions.
            let kept: HashSet<HashType> = chain
                .head_blocks()
                .chain(newly_final.iter())
                .map(|block| block.header.hash)
                .collect();
            let resubmit_txs: Vec<LeeTransaction> = head_before
                .iter()
                .filter(|block| !kept.contains(&block.header.hash))
                .flat_map(resubmittable_txs)
                .collect();

            let head_tip_id = head_tip_after.unwrap_or(0);

            // A deposit observed in a finalized block is permanently minted (its
            // receipt is now in the irreversible tier), so its pending record can be
            // dropped. Keyed by op id, not block id: a record only goes once its own
            // deposit finalizes, never because some other block finalized at its
            // height.
            let finalized_deposit_ids: HashSet<HashType> = irreversible
                .iter()
                .flat_map(|block| block.body.transactions.iter())
                .filter_map(extract_bridge_deposit_id)
                .collect();
            self.tell_final_mints(&finalized_deposit_ids).await;

            let persisted = async {
                let (deposit_records_writes, recorded_deposits) = deposit_writes(
                    &self.storage_ref,
                    deposit_records,
                    &finalized_deposit_ids,
                    |record| deposit_never_mints(chain.final_state(), record),
                )
                .await?;
                let (withdrawal_records_writes, unmatched_withdrawals) =
                    withdrawal_writes(&self.storage_ref, &HashSet::new(), &consumed_withdrawals)
                        .await?;
                self.storage_ref
                    .ask(WriteBatch(FollowWrites {
                        chain: chain_writes(&stored, &chain, &irreversible, events),
                        deposits: deposit_records_writes,
                        withdrawals: withdrawal_records_writes,
                    }))
                    .await?;
                anyhow::Ok((recorded_deposits, unmatched_withdrawals))
            }
            .await;
            let (recorded_deposits, unmatched_withdrawals) =
                persisted.unwrap_or_else(|err| panic!("Failed to persist follow update: {err:#}"));

            (
                resubmit_txs,
                recorded_deposits,
                unmatched_withdrawals,
                head_tip_id,
            )
        };

        sequencer_core_metrics::record_chain_height(head_height);

        log_recorded_deposits(recorded_deposits);
        log_unmatched_withdrawals(&unmatched_withdrawals);

        self.resubmit_orphaned(resubmit_txs);
        if moved_head {
            self.prune_mempool().await;
            self.expire_mempool();
        }

        self.finalized_config = *finalized_config;
        self.forget_dropped_deposits().await;

        if moved_head {
            self.refresh_committee()
                .await
                .expect("Failed to refresh committee");
        }
    }

    /// Drops pending txs a nonce of which the head already used: one a peer's block included, or
    /// another at its nonce. Orphaned ones are given back first, so a reorg loses none.
    async fn prune_mempool(&mut self) {
        let chain = self.chain.lock().await;
        let state = chain.head_state();
        let stale = self.mempool.prune(|lane| match lane {
            Lane::Account(account_id) => state
                .get_account_by_id_ref(*account_id)
                .map_or(0, |account| account.nonce.0),
            Lane::Nullifier(nullifier) => u128::from(state.is_spent(nullifier)),
        });
        self.mempool
            .recheck_waiting(|(_, tx)| awaits_nonces(state, tx));
        drop(chain);
        for (_, tx) in stale {
            debug!(tx_hash = %tx.hash(), "Dropping a pending transaction the head already used a nonce or nullifier of");
            sequencer_core_metrics::increment_mempool_dropped_transactions_total(
                sequencer_core_metrics::DropReason::Stale,
            );
        }
    }

    fn expire_mempool(&mut self) {
        let mut hashes = Vec::new();
        for (_, expired) in self.mempool.expire(self.sequencer_config.mempool_ttl) {
            let hash = expired.hash();
            debug!(tx_hash = %hash, "Dropping a pending transaction past the mempool TTL");
            sequencer_core_metrics::increment_mempool_dropped_transactions_total(
                sequencer_core_metrics::DropReason::Expired,
            );
            hashes.push(hash);
        }
        self.forget_seen(hashes);
    }

    /// Tells the gossip mesh to forget `hashes`. Best effort: a full mailbox only leaves a
    /// rebroadcast of them ignored.
    fn forget_seen(&self, hashes: Vec<HashType>) {
        if hashes.is_empty() {
            return;
        }
        if let Err(err) = self
            .mempool_dropped_pubsub_ref
            .tell(kameo_actors::pubsub::Publish(MempoolDropped(hashes)))
            .try_send()
        {
            debug!(%err, "Could not tell gossip about dropped transactions");
        }
    }

    /// Gives orphaned user txs back to the mempool, replacing any pending tx at their nonces, so
    /// the next on-turn production re-includes them on the new head. They were included once,
    /// so they go back past the size bound rather than being dropped.
    fn resubmit_orphaned(&mut self, txs: Vec<LeeTransaction>) {
        for tx in txs.into_iter().rev() {
            self.give_back(TransactionOrigin::User, tx);
        }
    }

    /// Holds deposits seen before finality, for production to mint pinned and
    /// for peers' pins to be checked against.
    pub async fn on_observed_deposits(&mut self, deposits: &[DepositInfo]) {
        let observed = channel_signing::ObservedDeposits(
            deposits
                .iter()
                .map(|deposit| channel_signing::ObservedDeposit {
                    op_id: deposit.op_id,
                    notes: deposit.notes.to_vec(),
                })
                .collect(),
        );
        if let Err(err) = self.channel_signer.tell(observed).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to tell the channel-signing actor of observed deposits"
            );
        }
        for deposit in deposits {
            if self
                .observed_deposits
                .iter()
                .all(|observed_deposit| observed_deposit.op_id != deposit.op_id)
            {
                self.observed_deposits.push(deposit.clone());
            }
        }
        record_l1_deposits(&mut *self.chain.lock().await, &[], deposits);
    }

    /// Forgets the observed deposits a reorg dropped, and the chain's records of them.
    async fn forget_dropped_deposits(&mut self) {
        if self.observed_deposits.is_empty() {
            self.chain
                .lock()
                .await
                .retain_unfinal_l1_deposits(|_| false);
            return;
        }
        let channel_notes = match self
            .bedrock_pool_ref
            .ask(GetChannelNotes {
                channel_id: self.channel_id,
            })
            .await
        {
            Ok(notes) => notes,
            Err(err) => {
                warn!(
                    error = format_args!("{:#}", anyhow!(err)),
                    "Keeping observed deposits this update"
                );
                return;
            }
        };
        let mut chain = self.chain.lock().await;
        retain_on_branch(
            &mut self.observed_deposits,
            chain.head_state(),
            &channel_notes,
        );
        let observed: HashSet<[u8; 32]> = self
            .observed_deposits
            .iter()
            .map(|deposit| deposit.op_id)
            .collect();
        chain.retain_unfinal_l1_deposits(|op_id| observed.contains(op_id));
    }

    /// Tells the channel-signing actor which deposits final blocks mint, so it
    /// stops holding their notes.
    async fn tell_final_mints(&self, op_ids: &HashSet<HashType>) {
        if op_ids.is_empty() {
            return;
        }
        let final_mints = channel_signing::FinalMints(op_ids.iter().map(|op_id| op_id.0).collect());
        if let Err(err) = self.channel_signer.tell(final_mints).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to tell the channel-signing actor of final mints"
            );
        }
    }

    /// Mints for the observed deposits that are unminted on `state`, not yet
    /// recorded as final, and have every note on the current L1 branch, each
    /// with the notes its block must pin. Forgets the unminted ones with a note
    /// off the branch, which can no longer be pinned.
    async fn pinnable_deposits(
        &mut self,
        state: &lee::V03State,
        recorded_op_ids: &HashSet<HashType>,
    ) -> Vec<(LeeTransaction, Vec<NoteId>)> {
        if self.observed_deposits.is_empty() {
            return Vec::new();
        }
        let channel_notes = match self
            .bedrock_pool_ref
            .ask(GetChannelNotes {
                channel_id: self.channel_id,
            })
            .await
        {
            Ok(notes) => notes,
            Err(err) => {
                warn!(
                    error = format_args!("{:#}", anyhow!(err)),
                    "Pinning no deposits this turn"
                );
                return Vec::new();
            }
        };
        retain_on_branch(&mut self.observed_deposits, state, &channel_notes);

        self.observed_deposits
            .iter()
            .filter(|deposit| {
                let op_id = HashType(deposit.op_id);
                !recorded_op_ids.contains(&op_id) && !deposit_already_minted(state, op_id)
            })
            .filter_map(|deposit| {
                let notes: Vec<NoteId> = deposit.notes.iter().map(|note| note.note_id).collect();
                if notes.is_empty() || !notes.iter().all(|note| channel_notes.contains(note)) {
                    return None;
                }
                build_bridge_deposit_tx_from_event(&pending_deposit_event_record(deposit))
                    .map_err(|err| {
                        warn!(
                            deposit = %hex::encode(deposit.op_id),
                            error = format_args!("{:#}", anyhow!(err)),
                            "Skipping observed deposit due to tx build failure"
                        );
                    })
                    .ok()
                    .map(|tx| (tx, notes))
            })
            .collect()
    }

    /// Hands the channel-signing actor the live channel and the config it should
    /// have. Sent from the follow path, turn or not: a peer only signs a draft
    /// matching the config it derived for itself.
    pub async fn on_channel_config_update(&mut self, live: &LiveChannelConfig) {
        let target = config_target(
            self.chain.lock().await.final_state(),
            live,
            self.finalized_config,
        );
        let view = channel_signing::ChannelView {
            live_keys: live.keys.clone(),
            required_signatures: live.required_signatures,
            transfer_signatures: live.transfer_threshold,
            target,
        };
        if let Err(err) = self.channel_signer.tell(view).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to refresh the channel-signing actor"
            );
        }
    }

    /// Runs everything this sequencer owes its turn: builds a block from
    /// mempool transactions, publishes it via zone-sdk, and submits any
    /// committee-config update the new state calls for.
    pub async fn run_production_turn(&mut self) -> Result<u64> {
        // A draft short of signatures is dropped here, before its fee-note
        // reservation lapses and the block below spends that note.
        if self
            .config_draft
            .as_ref()
            .is_some_and(|draft| !draft.submitted)
        {
            warn!("A channel-config draft is still unsigned, funding another");
            self.discard_config_draft().await;
        }

        let mut built = self
            .build_block_from_mempool()
            .await
            .context("Failed to build block from mempool transactions")?;

        let publish_res = if built.pinned_deposit_notes.is_empty() {
            self.publish_block(&built).await
        } else {
            let pinned = match self.sign_pin(&built).await {
                Ok(Some((prepared, signatures))) => self
                    .bedrock_pool_ref
                    .ask(sequencer_bedrock_actor::protocol::PublishPin {
                        channel_id: self.channel_id,
                        prepared,
                        signatures,
                    })
                    .await
                    .map(Some)
                    .map_err(|err| err.flatten().map_msg(|_| ())),
                Ok(None) => Ok(None),
                Err(err) => Err(err),
            };
            match pinned {
                Ok(Some(outcome)) => Ok(outcome),
                Err(
                    err @ kameo::error::SendError::HandlerError(
                        sequencer_bedrock_actor::error::Error::ChannelMoved,
                    ),
                ) => Err(err),
                // Any other failed pin goes out unpinned, its deposits left to finality.
                pinned => {
                    if let Err(err) = pinned {
                        warn!(
                            block_id = built.block.header.block_id,
                            error = format_args!("{:#}", anyhow!(err)),
                            "Failed to pin block"
                        );
                    }
                    built = self.build_block_without_pins(built).await?;
                    self.publish_block(&built).await
                }
            }
        };
        let BlockWithMeta {
            block,
            mempool_transactions,
            ..
        } = built;

        if publish_res.is_err() {
            // Nothing was inscribed, so the block's transactions go back in front.
            for (origin, tx) in mempool_transactions.into_iter().rev() {
                self.give_back(origin, tx);
            }
        }
        let outcome = match publish_res {
            Ok(outcome) => outcome,
            Err(kameo::error::SendError::HandlerError(
                sequencer_bedrock_actor::error::Error::ChannelMoved,
            )) => return Err(ChannelMovedWhileBuilding.into()),
            Err(err) => return Err(err).context("Failed to publish block to Bedrock"),
        };

        let block_id = block.header.block_id;
        self.record_produced_block(outcome, block).await?;

        // Independent Mantle tx, not bundled with the block above — join/exit
        // config updates don't need to be.
        self.advance_channel_config().await;

        Ok(block_id)
    }

    /// Publishes `built` chained on its pin, unless it carries withdrawals.
    async fn publish_block(&self, built: &BlockWithMeta) -> Result<PublishOutcome, PublishError> {
        // Height and pin together: both come from the view, read under one lock.
        // Bundled withdrawals take the unpinned path, where the sdk picks the parent.
        info!(
            block_id = built.block.header.block_id,
            pin = %built.parent,
            "Publishing block"
        );

        self.bedrock_pool_ref
            .ask(sequencer_bedrock_actor::protocol::PublishBlock {
                channel_id: self.channel_id,
                block: built.block.clone(),
                withdrawals: built.withdrawals.clone(),
                parent: built.withdrawals.is_empty().then_some(built.parent),
            })
            .await
            .map_err(|err| err.flatten().map_msg(|_| ()))
    }

    /// Funds the pin of `built` and collects the signatures its transfer needs,
    /// or `None` when it cannot be pinned or they are not all in within half a
    /// block interval.
    async fn sign_pin(
        &self,
        built: &BlockWithMeta,
    ) -> Result<Option<(PreparedPin, Vec<IndexedSignature>)>, PublishError> {
        let block_id = built.block.header.block_id;
        // A pin publishes on an explicit parent, which cannot carry withdrawals.
        if !built.withdrawals.is_empty() {
            error!(
                block_id,
                "Block pins deposits but carries withdrawals, not pinning it"
            );
            return Ok(None);
        }
        info!(
            block_id,
            deposit_notes = built.pinned_deposit_notes.len(),
            pin = %built.parent,
            "Pinning block on deposit notes"
        );
        let prepared = self
            .bedrock_pool_ref
            .ask(sequencer_bedrock_actor::protocol::PreparePin {
                channel_id: self.channel_id,
                block: built.block.clone(),
                parent: built.parent,
                notes: built.pinned_deposit_notes.clone(),
            })
            .await
            .map_err(|err| err.flatten().map_msg(|_| ()))?;

        // Half an interval, so a pin that misses delays its block by half an interval, not a
        // whole one.
        let wait = self
            .sequencer_config
            .block_create_timeout
            .checked_div(2)
            .expect("the divisor is not zero");
        match self
            .channel_signer
            .ask(channel_signing::SignPin(Box::new(prepared.tx().clone())))
            .reply_timeout(wait)
            .await
        {
            Ok(signatures) => Ok(signatures.map(|signatures| (prepared, signatures))),
            Err(kameo::error::SendError::Timeout(_)) => {
                warn!(
                    block_id,
                    ?wait,
                    "Pin signatures took too long, rebuilding the block without its pinned \
                     deposits, which mint once final"
                );
                Ok(None)
            }
            Err(err) => {
                warn!(
                    block_id,
                    error = format_args!("{:#}", anyhow!(err)),
                    "Failed to collect the pin signatures of block"
                );
                Ok(None)
            }
        }
    }

    /// Leaves the deposits `built` pinned to finality and builds the block
    /// again with no observed deposit in it, so nothing in it needs a pin.
    async fn build_block_without_pins(&mut self, built: BlockWithMeta) -> Result<BlockWithMeta> {
        let BlockWithMeta {
            block,
            mempool_transactions,
            pinned_deposit_notes,
            ..
        } = built;
        warn!(
            block_id = block.header.block_id,
            "Block goes out without its pin, its deposits mint once final"
        );
        self.observed_deposits.retain(|deposit| {
            deposit
                .notes
                .iter()
                .all(|note| !pinned_deposit_notes.contains(&note.note_id))
        });
        // Nothing was inscribed, so the block's transactions go back in front.
        for (origin, tx) in mempool_transactions.into_iter().rev() {
            self.give_back(origin, tx);
        }

        let observed_deposits = std::mem::take(&mut self.observed_deposits);
        let rebuilt = self.build_block_from_mempool().await;
        self.observed_deposits = observed_deposits;

        rebuilt.context("Failed to build block from mempool transactions")
    }

    /// Whether the channel has advanced far enough past `submitted_at` to call
    /// a submitted config lost. A missing tip or submission slot counts as no
    /// advance.
    fn landing_deadline_passed(submitted_at: Option<Slot>, tip: Option<Slot>) -> bool {
        let Some(submitted_at) = submitted_at else {
            return false;
        };
        tip.is_some_and(|tip| {
            tip.into_inner().saturating_sub(submitted_at.into_inner())
                >= Self::CONFIG_LANDING_DEADLINE
        })
    }

    /// One step of the config handshake, run on our turn only.
    async fn advance_channel_config(&mut self) {
        let action = match self.channel_signer.ask(channel_signing::Propose).await {
            Ok(action) => action,
            Err(err) => {
                warn!(
                    error = format_args!("{:#}", anyhow!(err)),
                    "Failed to ask the channel-signing actor what to do"
                );
                return;
            }
        };
        let target = match action {
            channel_signing::Action::Idle => return,
            channel_signing::Action::Submit(submission) => {
                info!(
                    draft_tx_hash = %hex::encode(submission.tx_hash),
                    "Channel-config draft was found complete on our turn"
                );
                return self.submit_config(*submission).await;
            }
            channel_signing::Action::Build(target) => target,
        };

        // Funding is a node round trip, which is why the actor asks for it
        // instead of doing it: the signatures are over the funded transaction.
        let prepared = match self
            .bedrock_pool_ref
            .ask(sequencer_bedrock_actor::protocol::PrepareConfig {
                channel_id: self.channel_id,
                keys: target.keys.clone(),
                posting_timeframe: target.posting_timeframe,
                posting_timeout: target.posting_timeout,
                configuration_threshold: target.configuration_threshold,
                transfer_threshold: target.transfer_threshold,
            })
            .await
        {
            Ok(prepared) => prepared,
            Err(err) => {
                warn!(
                    error = format_args!("{:#}", anyhow!(err)),
                    "Failed to fund a channel-config draft"
                );
                return;
            }
        };
        let message = channel_signing::FundedTx {
            target,
            tx: Box::new(prepared.tx().clone()),
            accredited_keys: prepared.accredited_keys().to_vec(),
            signing_threshold: prepared.signing_threshold(),
        };
        self.config_draft = Some(ConfigDraft {
            prepared,
            submitted: false,
            submitted_at: None,
        });
        // Answers as `Propose` would, so a single-signer channel is already
        // over its threshold on our own signature and lands this turn.
        match self.channel_signer.ask(message).await {
            Ok(channel_signing::Action::Submit(submission)) => {
                info!(
                    draft_tx_hash = %hex::encode(submission.tx_hash),
                    "Channel-config draft needs only our own signature"
                );
                self.submit_config(*submission).await;
            }
            Ok(_) => {}
            Err(err) => warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "The channel-signing actor is gone, dropping the draft"
            ),
        }
    }

    /// Submits the draft the signatures were collected over, once; zone-sdk
    /// re-posts it from there. A later call only asks whether it has landed,
    /// and discards it past the deadline.
    async fn submit_config(&mut self, submission: channel_signing::Submission) {
        let Some(draft) = self.config_draft.as_ref().filter(|draft| {
            logos_blockchain_zone_sdk::core::mantle::traits::Hashable::hash(draft.prepared.tx()).0
                == submission.tx_hash
        }) else {
            // The turn this raced funded a draft of its own.
            debug!("No funded channel-config draft matches the signatures, dropping them");
            return;
        };
        let submitted = draft.submitted;
        let prepared = draft.prepared.clone();

        // Only the deadline needs the slot, so an unreadable tip delays that
        // rather than the submission.
        let tip_slot = match self
            .bedrock_pool_ref
            .ask(sequencer_bedrock_actor::protocol::GetChannelTipSlot {
                channel_id: self.channel_id,
            })
            .await
        {
            Ok(tip_slot) => tip_slot,
            Err(err) => {
                warn!(
                    error = format_args!("{:#}", anyhow!(err)),
                    "Failed to read the channel tip slot"
                );
                None
            }
        };

        if submitted {
            let Some(in_flight) = self.config_draft.as_mut() else {
                return;
            };
            // A submission whose slot went unread starts the clock late rather
            // than never.
            in_flight.submitted_at = in_flight.submitted_at.or(tip_slot);
            if Self::landing_deadline_passed(in_flight.submitted_at, tip_slot) {
                warn!(
                    draft_tx_hash = %hex::encode(submission.tx_hash),
                    deadline_slots = Self::CONFIG_LANDING_DEADLINE,
                    "Channel-config draft has not landed in time, funding another"
                );
                self.discard_config_draft().await;
            }
            return;
        }

        if let Err(err) = self
            .bedrock_pool_ref
            .ask(sequencer_bedrock_actor::protocol::ChangeChannelConfig {
                channel_id: self.channel_id,
                prepared,
                signatures: submission.signatures,
            })
            .await
        {
            // Left unsubmitted: zone-sdk never took it, so the next turn
            // discards it and funds another.
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to submit the committee channel-config update"
            );
            return;
        }
        if let Some(in_flight) = self.config_draft.as_mut() {
            in_flight.submitted = true;
            in_flight.submitted_at = tip_slot;
        }
    }

    /// Drops the funded draft on both sides, so the next turn funds a fresh
    /// one. The signatures go with it: funding again changes the hash they
    /// cover.
    async fn discard_config_draft(&mut self) {
        self.config_draft = None;
        if let Err(err) = self.channel_signer.tell(channel_signing::Reset).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to reset the channel-signing actor"
            );
        }
    }

    /// Submits a draft the actor reports signed, turn or not: a config carries
    /// no inscription, so the channel does not gate it.
    pub async fn submit_signed_config(&mut self, submission: channel_signing::Submission) {
        info!(
            draft_tx_hash = %hex::encode(submission.tx_hash),
            "Channel-config draft was completed by a peer, it needs no turn"
        );
        self.submit_config(submission).await;
    }

    /// Records a block we published in the view and persists it.
    async fn record_produced_block(
        &self,
        outcome: sequencer_bedrock_actor::protocol::PublishOutcome,
        block: Block,
    ) -> Result<()> {
        let mut chain = self.chain.lock().await;
        let finally_absent_keys = full_stake_releases::finalize_unstake_keys(&block);
        record_published_block(
            &mut chain,
            &self.storage_ref,
            outcome,
            block,
            finally_absent_keys,
        )
        .await
    }

    /// Validates and applies a single mempool transaction to the current state.
    /// Returns its receipt if the transaction was valid and applied, or why it was skipped. Errs
    /// when the executor failed on this host, which says nothing about the transaction.
    #[expect(
        clippy::too_many_arguments,
        reason = "the settlement threads exactly the block-transition context the spec names"
    )]
    fn apply_mempool_transaction(
        state: &mut lee::V03State,
        origin: TransactionOrigin,
        tx: &LeeTransaction,
        block_height: u64,
        timestamp: u64,
        withdrawals: &mut Vec<WithdrawArg>,
        opening: &fee_core::state::FeeState,
        tx_index: u64,
        summary: &mut fee_core::BlockFeeSummary,
        dev_proofs: lee::DevProofs,
    ) -> Result<Result<TransactionReceipt, Skipped>, BlockIngestError> {
        let tx_hash = tx.hash();
        if !matches!(origin, TransactionOrigin::Sequencer) {
            // Only the sequencer mints deposits, from their L1 events.
            if extract_bridge_deposit_id(tx).is_some() {
                if matches!(origin, TransactionOrigin::Gossip) {
                    debug!(%tx_hash, "Dropping gossiped bridge deposit");
                } else {
                    warn!(%tx_hash, "Dropping user-submitted bridge deposit");
                }
                return Ok(Err(Skipped::Invalid));
            }
            // Slashes and stake releases are rebuilt from the store every turn.
            if is_stake_injection(tx) {
                debug!(%tx_hash, "Dropping submitted fee-exempt slash or stake release");
                return Ok(Err(Skipped::Invalid));
            }

            // The cheap admission screen first: an unfundable or fee-invalid
            // candidate is dropped before paying for the scratch clone and
            // the settlement's guest executions.
            if let Err(rejection) = fees::screen(tx, state) {
                debug!(
                    %tx_hash,
                    error = format_args!("{:#}", anyhow!(rejection)),
                    "Dropping candidate at the fee screen"
                );
                return Ok(Err(Skipped::FeeScreen));
            }
        }

        // Settle on a scratch clone, as every adopter does, so a block the
        // builder emits is one adopters accept.
        let mut scratch = state.clone();
        let mut scratch_summary = *summary;
        match chain_state::apply::settle_transaction(
            tx,
            &mut scratch,
            opening,
            block_height,
            timestamp,
            tx_index,
            &mut scratch_summary,
            dev_proofs,
        ) {
            Ok((_events, receipt)) => {
                if receipt.success
                    && let Some(withdraw_data) = extract_bridge_withdraw_data(tx)
                {
                    withdrawals.push(withdraw_data);
                }
                *state = scratch;
                *summary = scratch_summary;
                debug!(%tx_hash, "Validated transaction, including it in block");
                Ok(Ok(receipt))
            }
            Err(err @ BlockIngestError::HostFailure { .. }) => Err(err),
            Err(err) => {
                let error = format_args!("{:#}", anyhow!(err));
                match origin {
                    // A gossiped tx the leader already included is expected to
                    // fail here (e.g. on nonce) for every other node on its turn.
                    TransactionOrigin::Gossip => {
                        debug!(%tx_hash, error, "Transaction failed settlement, skipping it");
                    }
                    TransactionOrigin::User => {
                        warn!(%tx_hash, error, "Transaction failed settlement, skipping it");
                    }
                    // A drained record is re-fed from the store every turn, so
                    // a `?` would halt production on every sequencer.
                    TransactionOrigin::Sequencer => {
                        error!(
                            %tx_hash,
                            error,
                            "Sequencer-generated transaction failed settlement, skipping it"
                        );
                    }
                }
                Ok(Err(Skipped::Invalid))
            }
        }
    }

    /// Builds a block, giving back what it took from the mempool if it fails.
    async fn build_block_from_mempool(&mut self) -> Result<BlockWithMeta> {
        let mut taken = Vec::new();
        let built = self.build_block_from(&mut taken).await;
        if built.is_err() {
            for (origin, tx) in taken.into_iter().rev() {
                self.give_back(origin, tx);
            }
        }
        built
    }

    /// Builds a block, collecting in `taken` the mempool transactions it includes.
    async fn build_block_from(
        &mut self,
        taken: &mut Vec<(TransactionOrigin, LeeTransaction)>,
    ) -> Result<BlockWithMeta> {
        let now = Instant::now();
        let dev_proofs = self.sequencer_config.dev_proofs();
        self.expire_mempool();
        self.mempool.unpark();

        // Build on the head: its tip is the parent, its state the validation
        // base.
        let (prev_block_hash, new_block_height, mut working_state, parent) = {
            let chain = self.chain.lock().await;
            if let Some(entry) = chain.check_for_gaps_in_lineage() {
                error!(
                    msg_id = %entry.msg,
                    parent = %entry.parent,
                    "Channel view entry chains on a message the view does not hold before it, \
                     skipping the turn"
                );
                return Err(anyhow!("Channel view has a gap before entry {}", entry.msg));
            }
            let tip = chain.head_tip();
            let parent = chain.pin();
            let height = tip.as_ref().map_or(GENESIS_BLOCK_ID, |head| {
                head.block_id
                    .checked_add(1)
                    .expect("block id should not overflow")
            });
            let prev = tip.map_or(HashType([0; 32]), |head| head.hash);

            (prev, height, chain.head_state().clone(), parent)
        };

        // A Slash executes against the head config, so it is proposed from it.
        let slash_txs = match committee_discovery::read_config(&working_state) {
            Some(config) => self
                .slasher_ref
                .ask(Propose { config })
                .await
                .unwrap_or_else(|err| {
                    warn!(
                        error = format_args!("{:#}", anyhow!(err)),
                        "Proposing no slashes this turn"
                    );
                    Vec::new()
                }),
            None => Vec::new(),
        };

        let mut valid_transactions = Vec::new();
        let mut receipts = Vec::new();
        let mut withdrawals = Vec::new();
        let releasable_keys = release_finality::producible_releases(
            &self.bedrock_pool_ref,
            self.channel_id,
            &working_state,
        )
        .await;
        let finalize_unstake_txs = build_finalize_unstake_txs(&working_state, &releasable_keys);

        // Bridge deposit mints are drained from the store, not the mempool: the
        // follow path records the event durably but cannot enqueue the mint
        // itself. Draining here also subsumes the old
        // startup replay.
        //
        // Skip deposits whose receipt has a nonempty bridge actor state.
        // Reverting a block also reverts its receipts, allowing those deposits to be retried.
        let deposit_records = pending_deposits(&self.storage_ref)
            .await
            .context("Failed to load pending deposit events")?;
        let recorded_op_ids: HashSet<HashType> = deposit_records
            .iter()
            .map(|record| record.deposit_op_id)
            .collect();
        let mut pending_deposits: VecDeque<LeeTransaction> = deposit_records
            .into_iter()
            .filter(|record| !deposit_already_minted(&working_state, record.deposit_op_id))
            .filter_map(|record| {
                build_bridge_deposit_tx_from_event(&record)
                    .map_err(|err| {
                        warn!(
                            deposit = %hex::encode(record.deposit_op_id),
                            error = format_args!("{:#}", anyhow!(err)),
                            "Skipping pending deposit event due to tx build failure"
                        );
                    })
                    .ok()
            })
            .collect();

        // A deposit not yet final mints only in a block pinned on its notes.
        let mut pins: HashMap<HashType, Vec<NoteId>> = HashMap::new();
        for (tx, notes) in self
            .pinnable_deposits(&working_state, &recorded_op_ids)
            .await
        {
            pins.insert(tx.hash(), notes);
            pending_deposits.push_back(tx);
        }
        // A mint to a restricted account can never settle.
        pending_deposits.retain(|tx| {
            !extract_bridge_deposit_recipient(tx).is_some_and(is_restricted_recipient)
        });
        let mut pinned_deposit_notes = Vec::new();

        let max_block_size = usize::try_from(
            committee_discovery::channel_params(&working_state)
                .context("The chain holds no channel params")?
                .max_block_size,
        )
        .expect("`max_block_size` should fit into usize");

        let new_block_timestamp = u64::try_from(chrono::Utc::now().timestamp_millis())
            .expect("Timestamp must be positive");

        // Look up this sequencer's stake ownership account as the reward target.
        let own_sequencer_key = sequencer_stake_core::SequencerKey::new(
            self.channel_signing_key.public_key().to_bytes(),
        )
        .expect("our own channel signing public key is a valid Ed25519 public key");
        let payee = reward_payee(&working_state, own_sequencer_key)?;

        let opening = chain_state::apply::opening_fee_state(&working_state);
        let mut summary = fee_core::BlockFeeSummary::default();
        let mut gas_budget = DeclaredGasBudget::default();
        // The fee tx's summary and payout are only known after the loop; a default-summary,
        // zero-payout placeholder sizes identically (both are fixed-size).
        let placeholder_fee_lee_tx = LeeTransaction::Public(fee_invocation(
            fee_core::BlockFeeSummary::default(),
            0,
            payee,
        ));
        let clock_tx = clock_invocation(new_block_height, new_block_timestamp);
        let clock_lee_tx = LeeTransaction::Public(clock_tx.clone());
        // The slot before the fee takes one `system_upgrader` transaction: the due `Apply`, which
        // its block must carry, else the first approved change. Its room is held from the start,
        // with the fee's and the clock's; the slot itself is filled after the mempool.
        let due_apply = build_due_apply_tx(&working_state, new_block_height)?;
        let first_approved =
            committee_discovery::read_config(&working_state).and_then(|committee| {
                build_approved_txs(self.system_approvals.ready(&committee, new_block_height))
                    .into_iter()
                    .next()
                    .map(|(_, tx, _)| tx)
            });
        let trailing: Vec<LeeTransaction> = due_apply
            .clone()
            .or(first_approved)
            .into_iter()
            .chain([placeholder_fee_lee_tx.clone(), clock_lee_tx.clone()])
            .collect();

        sequencer_core_metrics::record_mempool_size(self.mempool.len());
        // Everything drained from the store first, then user work. Only a mempool
        // transaction has a `ticket`: one drained from the store has a record behind
        // it and so needs no requeue, whatever its origin.
        // `system_upgrader` changes in the mempool, returned by a reorg, wait for the one slot
        // before the fee.
        let mut upgrade_candidates = Vec::new();
        let mut pending_from_store = pending_deposits;
        pending_from_store.extend(slash_txs);
        pending_from_store.extend(finalize_unstake_txs);
        // Failed candidates count toward no cap, so time bounds what the mempool adds.
        let budget = self
            .sequencer_config
            .block_create_timeout
            .checked_div(2)
            .expect("the divisor is not zero");
        let loop_start = Instant::now();
        let mut host_failure = None;
        while let Some((origin, tx, ticket)) = pending_from_store
            .pop_front()
            .map(|tx| (TransactionOrigin::Sequencer, tx, None))
            .or_else(|| {
                // One ahead of its signers' nonces waits, holding its lanes, for the gap to fill.
                (loop_start.elapsed() < budget)
                    .then(|| {
                        self.mempool
                            .pop_unless(|(_, tx)| awaits_nonces(&working_state, tx))
                    })
                    .flatten()
                    .map(|((origin, tx), ticket)| (origin, tx, Some(ticket)))
            })
        {
            let tx_hash = tx.hash();

            if common::system_upgrades::is_system_upgrader_tx(&tx) {
                upgrade_candidates.push((origin, tx));
                continue;
            }

            // A deposit whose notes would take the pin past Bedrock's input limit waits for the
            // next block.
            if pins.get(&tx_hash).is_some_and(|notes| {
                pinned_deposit_notes.len().saturating_add(notes.len())
                    > logos_blockchain_zone_sdk::core::mantle::ledger::MAX_TRANSACTION_INPUTS
            }) {
                continue;
            }

            // A block pinning deposits publishes on an explicit parent, which
            // cannot carry withdrawals.
            if !pinned_deposit_notes.is_empty() && extract_bridge_withdraw_data(&tx).is_some() {
                if let Some(ticket) = ticket {
                    self.defer(origin, tx, ticket);
                }
                continue;
            }

            // A whole stake cannot be released before its key's removal is final on L1.
            // Skipped here, before it is executed.
            if let Some(key) = unfinalized_release_key(&tx, &working_state, &releasable_keys) {
                debug!(
                    %tx_hash,
                    sequencer_key = %hex::encode(key.to_bytes()),
                    "Dropping a release of a whole stake before its removal is final on L1"
                );
                continue;
            }

            // Declared-gas pre-screen, before the size check that serializes the
            // whole block: a charged transaction whose signed limits do not fit
            // this block's remaining budget is deferred with nothing executed —
            // unless they exceed the caps outright, in which case it fits no
            // budget and is dropped rather than deferred for ever (the RPC door
            // screens these out, but gossip ingest does not). One that does not
            // even classify (an unserializable transaction) falls through: the
            // settlement below rejects it and it is dropped like any other
            // failed application.
            let charged_view = match chain_state::classify::classify(&tx, false) {
                Ok(chain_state::classify::FeeClass::Charged(view)) => Some(view),
                Ok(chain_state::classify::FeeClass::Exempt) | Err(_) => None,
            };
            if let Some(view) = &charged_view
                && !gas_budget.fits(view)
            {
                // A transaction whose declared gas exceeds the caps fits no
                // budget, not even an empty one, so deferring it would stall the
                // builder behind it for ever. The RPC door screens these out,
                // but gossip ingest does not, so drop it here instead.
                if !DeclaredGasBudget::fits_empty(view) {
                    warn!(
                        %tx_hash,
                        gas_limit = view.gas_limit(),
                        gas_stor = view.gas_stor(),
                        "Transaction declares gas beyond the block caps, dropping it rather than \
                         stalling production"
                    );
                    continue;
                }
                warn!(
                    %tx_hash,
                    gas_limit = view.gas_limit(),
                    gas_stor = view.gas_stor(),
                    "Transaction deferred to next block: its declared gas would exceed the block \
                     gas caps"
                );
                // Anything drained from the store needs no requeue: its record
                // stays there and is drained again on the next turn. Smaller ones
                // behind it may still fit, so the block keeps filling.
                if let Some(ticket) = ticket {
                    self.defer(origin, tx, ticket);
                }
                continue;
            }

            let temp_valid_transactions = [
                valid_transactions.as_slice(),
                std::slice::from_ref(&tx),
                trailing.as_slice(),
            ]
            .concat();
            let temp_hashable_data = HashableBlockData {
                block_id: new_block_height,
                transactions: temp_valid_transactions,
                prev_block_hash,
                timestamp: new_block_timestamp,
                // Receipts are fixed-size, so placeholders size them exactly: one for this
                // transaction and one for the reserved `system_upgrader` slot, if any.
                receipts: receipts
                    .iter()
                    .copied()
                    .chain(reserved_receipts(&trailing))
                    .collect(),
            };

            let block_size = borsh::to_vec(&temp_hashable_data)
                .expect("Autoderived borsh serialization failure")
                .len();

            if block_size > max_block_size {
                // Would a block carrying nothing but this still be too big? Then
                // it does not fit in any block and deferring it defers it for
                // ever, coming back first every turn. Give up on it instead.
                //
                // Measured on its own rather than from `block_size`, which also
                // counts whatever this block already holds: a transaction that
                // merely does not fit *today* is the ordinary deferral below.
                if !Self::fits_in_an_empty_block(
                    &tx,
                    &trailing,
                    max_block_size,
                    new_block_height,
                    prev_block_hash,
                    new_block_timestamp,
                ) {
                    warn!(
                        %tx_hash,
                        max_block_size,
                        "Transaction cannot fit in any block, giving up on it rather than stalling \
                         production"
                    );
                    continue;
                }

                warn!(
                    %tx_hash,
                    block_size,
                    max_block_size,
                    "Transaction deferred to next block: it would exceed the block size limit"
                );
                // Anything drained from the store needs no requeue: its record
                // stays there and is drained again on the next turn. Smaller ones
                // behind it may still fit, so the block keeps filling.
                if let Some(ticket) = ticket {
                    self.defer(origin, tx, ticket);
                }
                continue;
            }

            let before_tx_apply = Instant::now();
            // Taken before a transaction that may release a stake.
            let snapshot = (!full_stake_releases::releases_no_stake(&tx)).then(|| {
                (
                    full_stake_releases::stake_entries(&working_state),
                    working_state.clone(),
                    summary,
                    withdrawals.len(),
                )
            });
            let applied = Self::apply_mempool_transaction(
                &mut working_state,
                origin,
                &tx,
                new_block_height,
                new_block_timestamp,
                &mut withdrawals,
                &opening,
                valid_transactions.len().try_into().expect("fits u64"),
                &mut summary,
                dev_proofs,
            );
            #[cfg(test)]
            let applied = if self.host_failure_on == Some(tx_hash) {
                Err(BlockIngestError::HostFailure {
                    tx_index: 0,
                    reason: "injected".to_owned(),
                })
            } else {
                applied
            };
            let applied = match applied {
                Ok(applied) => applied,
                Err(err) => {
                    if let Some(ticket) = ticket {
                        self.defer(origin, tx, ticket);
                    }
                    host_failure = Some(err);
                    break;
                }
            };
            if applied.is_ok()
                && let Some((stake_entries_before, state, summary_before, withdrawal_count)) =
                    snapshot
            {
                let stake_entries_after = full_stake_releases::stake_entries(&working_state);
                let released =
                    full_stake_releases::full_releases(&stake_entries_before, &stake_entries_after);
                // Only a public `FinalizeUnstake` call's own key may be released.
                let refused = released.into_iter().find(|key| {
                    full_stake_releases::finalize_unstake_key(&tx) != Some(*key)
                        || !releasable_keys.contains(key)
                });
                if let Some(key) = refused {
                    info!(
                        %tx_hash,
                        sequencer_key = %hex::encode(key.to_bytes()),
                        "Leaving out a transaction releasing a whole stake before its removal is final"
                    );
                    working_state = state;
                    summary = summary_before;
                    withdrawals.truncate(withdrawal_count);
                    continue;
                }
            }
            if let Ok(receipt) = applied {
                receipts.push(receipt);
                // track the charged gas
                gas_budget.sync(&summary);
                sequencer_core_metrics::record_mempool_transaction_application_time(
                    origin.into(),
                    tx.kind().into(),
                    sequencer_core_metrics::ApplyStatus::Applied,
                    before_tx_apply.elapsed(),
                );
                if ticket.is_some() {
                    taken.push((origin, tx.clone()));
                }
                if let Some(notes) = pins.remove(&tx_hash) {
                    pinned_deposit_notes.extend(notes);
                }
                valid_transactions.push(tx);
            } else {
                // The same refusal at admission leaves it unseen, so a rebroadcast is admitted
                // again once it is fundable.
                if applied == Err(Skipped::FeeScreen) {
                    self.forget_seen(vec![tx_hash]);
                }
                sequencer_core_metrics::increment_mempool_failed_transactions_total();
                sequencer_core_metrics::record_mempool_transaction_application_time(
                    origin.into(),
                    tx.kind().into(),
                    sequencer_core_metrics::ApplyStatus::Failed,
                    before_tx_apply.elapsed(),
                );
                // A failed transaction is simply left out of the block.
            }

            if valid_transactions.len() >= self.sequencer_config.max_num_tx_in_block {
                break;
            }
        }
        if let Some(err) = host_failure {
            for (origin, tx) in upgrade_candidates.into_iter().rev() {
                if !matches!(origin, TransactionOrigin::Sequencer) {
                    self.give_back(origin, tx);
                }
            }
            return Err(anyhow!(err)).context("Executor failed on this host, skipping the turn");
        }

        // At most one `system_upgrader` transaction, directly before the fee: the due `Apply`
        // first, then changes a threshold of collected approvals carries, then approved changes a
        // reorg returned, the first that fits and applies. Untried returned changes go back to
        // the mempool.
        let approved = committee_discovery::read_config(&working_state)
            .map(|committee| self.system_approvals.ready(&committee, new_block_height))
            .unwrap_or_default();
        let mut candidates = due_apply
            .into_iter()
            .map(|tx| (TransactionOrigin::Sequencer, tx, None))
            .chain(build_approved_txs(approved))
            .chain(
                upgrade_candidates
                    .into_iter()
                    .map(|(origin, tx)| (origin, tx, None)),
            )
            .collect::<VecDeque<_>>();
        while let Some((origin, tx, proposal)) = candidates.pop_front() {
            let block_size = borsh::to_vec(&HashableBlockData {
                block_id: new_block_height,
                transactions: [
                    valid_transactions.as_slice(),
                    &[
                        tx.clone(),
                        placeholder_fee_lee_tx.clone(),
                        clock_lee_tx.clone(),
                    ],
                ]
                .concat(),
                prev_block_hash,
                timestamp: new_block_timestamp,
                receipts: receipts
                    .iter()
                    .copied()
                    .chain([TransactionReceipt::EXEMPT])
                    .collect(),
            })
            .expect("Autoderived borsh serialization failure")
            .len();
            if block_size > max_block_size {
                warn!(
                    tx_hash = %tx.hash(),
                    "system_upgrader transaction deferred: block is full"
                );
                if !matches!(origin, TransactionOrigin::Sequencer) {
                    self.give_back(origin, tx);
                }
                continue;
            }
            let applied = match Self::apply_mempool_transaction(
                &mut working_state,
                origin,
                &tx,
                new_block_height,
                new_block_timestamp,
                &mut withdrawals,
                &opening,
                valid_transactions.len().try_into().expect("fits u64"),
                &mut summary,
                dev_proofs,
            ) {
                Ok(applied) => applied,
                Err(err) => {
                    candidates.push_front((origin, tx, proposal));
                    host_failure = Some(err);
                    break;
                }
            };
            if let Ok(receipt) = applied {
                receipts.push(receipt);
                if !matches!(origin, TransactionOrigin::Sequencer) {
                    taken.push((origin, tx.clone()));
                }
                valid_transactions.push(tx);
                break;
            }
            warn!(tx_hash = %tx.hash(), "system_upgrader transaction failed to apply");
            // An approved change that no longer applies (already carried out, or invalid) is
            // dropped; one that applied stays until a later attempt finds it done, so an orphaned
            // block doesn't lose it.
            if let Some(proposal) = proposal {
                self.system_approvals.remove(&proposal);
            }
        }
        for (origin, tx, _) in candidates.into_iter().rev() {
            if !matches!(origin, TransactionOrigin::Sequencer) {
                self.give_back(origin, tx);
            }
        }
        if let Some(err) = host_failure {
            return Err(anyhow!(err)).context("Executor failed on this host, skipping the turn");
        }
        #[cfg(test)]
        if self.fail_build {
            anyhow::bail!("Injected block build failure");
        }
        if let Err(err) = self.persist_system_approvals().await {
            warn!(
                error = format_args!("{err:#}"),
                "system_upgrader approvals not persisted"
            );
        }
        // Peers reject a block that leaves its due upgrade pending, so never publish one.
        if let Some(name) = common::system_upgrades::due_at(&working_state, new_block_height)? {
            anyhow::bail!(
                "Block {new_block_height} would leave system program {}'s upgrade unapplied; \
                 aborting block production",
                String::from_utf8_lossy(name.as_bytes()).trim_end_matches('\0')
            );
        }

        let fee_tx = fee_invocation(
            summary,
            chain_state::apply::block_payout(&opening, &summary),
            payee,
        );
        working_state
            .transition_from_public_transaction(&fee_tx, new_block_height, new_block_timestamp)
            .context("Fee transaction failed. Aborting block production.")?;
        valid_transactions.push(LeeTransaction::Public(fee_tx));

        working_state
            .transition_from_public_transaction(&clock_tx, new_block_height, new_block_timestamp)
            .context("Clock transaction failed. Aborting block production.")?;
        valid_transactions.push(clock_lee_tx);
        sequencer_core_metrics::record_transactions_per_block(valid_transactions.len());

        let hashable_data = HashableBlockData {
            block_id: new_block_height,
            transactions: valid_transactions,
            prev_block_hash,
            timestamp: new_block_timestamp,
            receipts,
        };

        let block = hashable_data.clone().into_pending_block();

        info!(
            transactions = hashable_data.transactions.len(),
            elapsed = ?now.elapsed(),
            "Created block"
        );

        sequencer_core_metrics::record_block_creation_time(now.elapsed());

        Ok(BlockWithMeta {
            block,
            withdrawals,
            parent,
            mempool_transactions: std::mem::take(taken),
            pinned_deposit_notes,
        })
    }

    /// Reads the current state at `finality` under the lock without cloning it, so callers
    /// reuse `V03State`'s own API (accounts, nonces, proofs) with no whole-state copy.
    ///
    /// `finality`: `None` means head state.
    pub async fn with_state<R>(
        &self,
        f: impl FnOnce(&lee::V03State) -> R,
        finality: Option<Finality>,
    ) -> R {
        match finality.unwrap_or(Finality::Head) {
            Finality::Head => f(self.chain.lock().await.head_state()),
            Finality::Final => f(self.chain.lock().await.final_state()),
        }
    }

    /// Admission against the head state and the mempool's pending slots: a privacy-preserving
    /// transaction's replay check, then the fee screen and the signers' authentication (against
    /// pending keys ahead of the head), then the slots, and a new one's proof, which its
    /// signatures do not cover.
    /// Admits nothing: the mempool does, once it takes the transaction.
    pub async fn admit(&self, tx: &LeeTransaction) -> Result<pending::Admission, AdmissionError> {
        let admission = {
            let chain = self.chain.lock().await;
            let state = chain.head_state();
            // First, so a replay is refused as one however its proof or fee was altered.
            if let LeeTransaction::PrivacyPreserving(tx) = tx {
                tx.check_unseen(state)
                    .map_err(AdmissionError::AlreadySeen)?;
            }
            fees::screen(tx, state)?;
            tx.authenticate_at_head(state, |account, nonce| {
                pending::key_at(&self.mempool, account, nonce)
            })?;
            pending::check(
                &self.mempool,
                tx,
                state,
                self.sequencer_config.mempool_max_per_account,
            )?
        };
        if admission == pending::Admission::New
            && let LeeTransaction::PrivacyPreserving(tx) = tx
            && !tx.has_valid_proof(self.sequencer_config.dev_proofs())
        {
            return Err(AdmissionError::InvalidProof);
        }
        Ok(admission)
    }

    /// Puts a mempool transaction this block leaves for a later one back where it stood, keeping
    /// its place in the tip order and its age.
    fn defer(&mut self, origin: TransactionOrigin, tx: LeeTransaction, ticket: mempool::Ticket) {
        if let Err((_, tx)) = self.mempool.defer((origin, tx), ticket) {
            warn!(
                tx_hash = %tx.hash(),
                "Dropping a deferred transaction another took the nonces of"
            );
            self.forget_seen(vec![tx.hash()]);
        }
    }

    /// Gives a transaction back to the mempool, logging what that drops.
    fn give_back(&mut self, origin: TransactionOrigin, tx: LeeTransaction) {
        match self.mempool.give_back((origin, tx)) {
            Ok(replaced) => {
                let mut hashes = Vec::new();
                for (_, dropped) in replaced {
                    let hash = dropped.hash();
                    warn!(tx_hash = %hash, "Dropping a pending transaction a given back one replaces");
                    sequencer_core_metrics::increment_mempool_dropped_transactions_total(
                        sequencer_core_metrics::DropReason::Replaced,
                    );
                    hashes.push(hash);
                }
                // The given back one may still expire or be evicted, freeing their nonces.
                self.forget_seen(hashes);
            }
            Err((_, tx)) => warn!(
                tx_hash = %tx.hash(),
                "Dropping a given back transaction whose nonces would deadlock pending ones"
            ),
        }
    }

    /// Adds an admitted transaction to the mempool, logging what it evicts.
    pub fn admit_to_mempool(
        &mut self,
        origin: TransactionOrigin,
        tx: LeeTransaction,
    ) -> Result<(), Rejected> {
        if let Some((_, evicted)) = self.mempool.insert((origin, tx))? {
            debug!(tx_hash = %evicted.hash(), "Evicting a pending transaction from a full mempool");
            sequencer_core_metrics::increment_mempool_dropped_transactions_total(
                sequencer_core_metrics::DropReason::Evicted,
            );
            self.forget_seen(vec![evicted.hash()]);
        }
        Ok(())
    }

    pub const fn mempool_mut(&mut self) -> &mut SequencerMemPool {
        &mut self.mempool
    }

    #[must_use]
    pub const fn storage_ref(&self) -> &ActorRef<S> {
        &self.storage_ref
    }

    /// Verifies a committee member's approval of a `system_upgrader` change against the head's
    /// committee, and keeps it until a threshold of approvals lets the producer build the change.
    pub async fn submit_system_approval(
        &mut self,
        signed: system_upgrader_core::SignedApproval,
    ) -> Result<()> {
        let (committee, next_block) = {
            let chain = self.chain.lock().await;
            let committee = committee_discovery::read_config(chain.head_state())
                .context("the head state has no committee config")?;
            let next_block = chain
                .head_tip()
                .map_or(GENESIS_BLOCK_ID, |tip| tip.block_id.saturating_add(1));
            (committee, next_block)
        };
        self.system_approvals.add(signed, &committee, next_block)?;
        self.persist_system_approvals().await
    }

    /// The approvals the head's committee must reach for a change, and every proposal held with
    /// its approvals.
    pub async fn system_proposals(&self) -> Result<system_approvals::SystemProposals> {
        let committee = committee_discovery::read_config(self.chain.lock().await.head_state())
            .context("the head state has no committee config")?;
        let members = committee.accredited_committee_members_count();
        let threshold = sequencer_stake_core::Quorum::TwoThirds.threshold(members);
        let cancel_threshold = sequencer_stake_core::Quorum::Minority.threshold(members);
        let proposals = self
            .system_approvals
            .proposals()
            .map(|(proposal, approvals)| ProposalApprovals {
                proposal: *proposal,
                approvals: approvals.cloned().collect(),
            })
            .collect();
        Ok(system_approvals::SystemProposals {
            threshold,
            cancel_threshold,
            proposals,
        })
    }

    /// Writes the approval pool to storage if it changed, so a restart keeps it.
    async fn persist_system_approvals(&mut self) -> Result<()> {
        if self.system_approvals.take_changed() {
            self.storage_ref
                .ask(Store::from_value(storage::SystemApprovalsRecord {
                    bytes: self.system_approvals.to_bytes(),
                }))
                .await
                .context("Failed to persist the system_upgrader approvals")?;
        }
        Ok(())
    }

    pub async fn chain_height(&self) -> Option<u64> {
        self.chain.lock().await.head_tip().map(|tip| tip.block_id)
    }

    pub async fn chain_finalized_height(&self) -> Option<u64> {
        self.chain.lock().await.final_tip().map(|tip| tip.block_id)
    }

    #[must_use]
    pub const fn sequencer_config(&self) -> &SequencerConfig {
        &self.sequencer_config
    }

    /// This node's channel signing public key, hex — the identity the channel's
    /// accredited keys and round-robin are keyed by.
    #[must_use]
    pub fn channel_signing_public_key_hex(&self) -> String {
        hex::encode(self.channel_signing_key.public_key().to_bytes())
    }

    /// Returns the list of stored pending blocks.
    pub async fn get_pending_blocks(&self) -> Result<Vec<Block>> {
        let mut pending = Vec::new();
        let mut pages = Pages::<_, BlockRecord>::new(&self.storage_ref, None, None, BLOCKS_PAGE);
        while let Some(records) = pages.next().await? {
            pending.extend(
                records
                    .into_iter()
                    .map(|(_block_id, record)| record.block)
                    .filter(|block| matches!(block.bedrock_status, BedrockStatus::Pending)),
            );
        }
        Ok(pending)
    }

    /// Whether a block carrying nothing but `tx` and the appended system
    /// transactions (fee and clock) would be within the size limit.
    ///
    /// Distinguishes "does not fit in this block" from "does not fit in any
    /// block". The first is an ordinary deferral; the second, for a transaction
    /// the store re-feeds every turn, is a permanent stall unless it is given up
    /// on.
    fn fits_in_an_empty_block(
        tx: &LeeTransaction,
        system_txs: &[LeeTransaction],
        max_block_size: usize,
        block_id: u64,
        prev_block_hash: HashType,
        timestamp: u64,
    ) -> bool {
        let alone = HashableBlockData {
            receipts: reserved_receipts(system_txs).collect(),
            block_id,
            transactions: [std::slice::from_ref(tx), system_txs].concat(),
            prev_block_hash,
            timestamp,
        };
        let size = borsh::to_vec(&alone)
            .expect("Autoderived borsh serialization failure")
            .len();
        size <= max_block_size
    }

    /// Shared handle to the two-tier follow state, for tests to drive the
    /// follow path directly.
    #[cfg(test)]
    fn chain(&self) -> Arc<Mutex<ChainState>> {
        Arc::clone(&self.chain)
    }

    /// Records what the follow path saw, before the checkpoint moves past it.
    async fn report_offences(&self, offences: Vec<ReportedOffence>) {
        if offences.is_empty() {
            return;
        }

        self.slasher_ref
            .ask(Report { offences })
            .await
            .unwrap_or_else(|err| panic!("Failed to persist the slash record: {:#}", anyhow!(err)));
    }

    /// Hands the slasher and the gossip mesh the committee the head now holds. The
    /// produce path also refreshes it, but only a producing node takes turns.
    async fn refresh_committee(&mut self) -> Result<()> {
        let config = committee_discovery::read_config(self.chain.lock().await.head_state());
        let Some(config) = config else {
            return Ok(());
        };
        let update = StakeConfigUpdate {
            // The mesh screens against the same committee the slasher gates on.
            accredited: config
                .accredited_committee_members()
                .copied()
                .map(sequencer_stake_core::SequencerKey::to_bytes)
                .collect(),
            // A slash drops the key's entry, so it is muted from the head that
            // holds the slash; an unstake keeps the entry until the key has left
            // the channel.
            staked: config
                .entries
                .keys()
                .copied()
                .map(sequencer_stake_core::SequencerKey::to_bytes)
                .collect(),
            max_block_size: config
                .channel_params
                .as_ref()
                .map(|params| params.max_block_size),
            salt: config.salt,
        };
        // Every head move lands here, but the config changes on almost none.
        if self.stake_config != update {
            self.stake_config_pubsub_ref
                .tell(kameo_actors::pubsub::Publish(update.clone()))
                .await
                .context("Failed to publish stake config update")?;

            self.stake_config = update;
        }
        self.slasher_ref
            .tell(SetCommittee(config))
            .await
            .context("Failed to refresh the slasher committee")?;

        Ok(())
    }
}

struct BlockWithMeta {
    block: Block,
    withdrawals: Vec<WithdrawArg>,
    /// The pin this block was built on, read under the same lock as its height.
    parent: MsgId,
    /// The transactions this block took from the mempool, in the order it took
    /// them.
    mempool_transactions: Vec<(TransactionOrigin, LeeTransaction)>,
    /// Notes of the not-yet-final deposits this block mints, to pin on publish.
    pinned_deposit_notes: Vec<NoteId>,
}

/// Why a publish, pinned or not, did not go out.
type PublishError = kameo::error::SendError<(), sequencer_bedrock_actor::error::Error>;

/// The sequencer's mempool: ordered by tip per declared gas, one lane per
/// signer, slotted by nonce.
pub type SequencerMemPool = MemPool<(TransactionOrigin, LeeTransaction), u128, Lane, u128>;

/// A mempool lane: an account's nonce sequence, or a nullifier, which a single slot lets only one
/// pending transaction spend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Lane {
    Account(AccountId),
    Nullifier(lee_core::Nullifier),
}

/// A turn given up because the channel moved under the block while it was
/// being built.
#[derive(Debug, thiserror::Error)]
#[error("Channel moved by an update not applied yet while a block was being built")]
pub struct ChannelMovedWhileBuilding;

/// Keeps the observed deposits minted on `state` or with every note on the channel's L1 branch.
fn retain_on_branch(
    observed: &mut Vec<DepositInfo>,
    state: &lee::V03State,
    channel_notes: &HashSet<NoteId>,
) {
    observed.retain(|deposit| {
        deposit_already_minted(state, HashType(deposit.op_id))
            || deposit
                .notes
                .iter()
                .all(|note| channel_notes.contains(&note.note_id))
    });
}

#[must_use]
pub fn new_mempool(max_size: usize, eviction_bump_percent: u64) -> SequencerMemPool {
    MemPool::new(
        max_size,
        |(_, tx)| priority(tx),
        |(_, tx)| lane_slots(tx),
        |new, old, bump_percent| outbids(*new, *old, bump_percent),
        eviction_bump_percent,
    )
}

/// Whether a priority clears the one it would evict by `bump_percent`.
fn outbids(new: u128, old: u128, bump_percent: u64) -> bool {
    let bump = old
        .checked_div(100)
        .expect("nonzero divisor")
        .saturating_mul(u128::from(bump_percent));
    new > old && new >= old.saturating_add(bump)
}

/// Tip per declared gas, storage weighted by [`STOR_GAS_WEIGHT`], as a 64.64 fixed-point number.
fn tip_per_gas(tip: u64, gas_limit: u64, gas_stor: u64) -> u128 {
    let gas = u128::from(gas_stor)
        .saturating_mul(u128::from(STOR_GAS_WEIGHT))
        .saturating_add(u128::from(gas_limit));
    u128::from(tip)
        .checked_shl(64)
        .and_then(|tip| tip.checked_div(gas.max(1)))
        .expect("a u64 shifted by 64 fits u128 and the divisor is nonzero")
}

/// The order the mempool pops a transaction in, highest first: its tip per
/// declared gas; zero for exempt or unclassifiable ones.
fn priority(tx: &LeeTransaction) -> u128 {
    match chain_state::classify::classify(tx, false) {
        Ok(chain_state::classify::FeeClass::Charged(view)) => {
            tip_per_gas(view.tip(), view.gas_limit(), view.gas_stor())
        }
        Ok(chain_state::classify::FeeClass::Exempt) | Err(_) => 0,
    }
}

/// The nonce each signer, a co-signing payer included, signs a transaction at. A private tx
/// signs for its public accounts the same way; a purely private one has none.
fn nonce_slots(tx: &LeeTransaction) -> Vec<(AccountId, u128)> {
    let nonces = match tx {
        LeeTransaction::Public(tx) => &tx.message().nonces,
        LeeTransaction::PrivacyPreserving(tx) => &tx.message().nonces,
    };
    nonces.iter().map(|(id, nonce)| (*id, nonce.0)).collect()
}

/// The lane slots of a transaction: each signer's at its nonce, and each nullifier it spends at 0.
pub(crate) fn lane_slots(tx: &LeeTransaction) -> Vec<(Lane, u128)> {
    let mut slots: Vec<(Lane, u128)> = nonce_slots(tx)
        .into_iter()
        .map(|(account, nonce)| (Lane::Account(account), nonce))
        .collect();
    if let LeeTransaction::PrivacyPreserving(tx) = tx {
        for (nullifier, _) in tx.message().execution.nullifiers() {
            let slot = (Lane::Nullifier(nullifier), 0);
            if !slots.contains(&slot) {
                slots.push(slot);
            }
        }
    }
    slots
}

/// Whether a transaction signs at a nonce one of its accounts has not reached yet, and at none
/// one has passed: it waits for the gap to fill rather than fails.
fn awaits_nonces(state: &lee::V03State, tx: &LeeTransaction) -> bool {
    let mut ahead = false;
    for (account_id, nonce) in nonce_slots(tx) {
        let current = state
            .get_account_by_id_ref(account_id)
            .map_or(0, |account| account.nonce.0);
        match nonce.cmp(&current) {
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Greater => ahead = true,
            std::cmp::Ordering::Equal => {}
        }
    }
    ahead
}

/// Whether a pending deposit can never mint: minted on the final state, or to a restricted account,
/// which is logged. One this binary cannot build is kept for a release that can.
#[must_use]
pub fn deposit_never_mints(
    final_state: &lee::V03State,
    record: &PendingDepositEventRecord,
) -> bool {
    if deposit_already_minted(final_state, record.deposit_op_id) {
        return true;
    }
    let restricted = build_bridge_deposit_tx_from_event(record)
        .is_ok_and(|tx| extract_bridge_deposit_recipient(&tx).is_some_and(is_restricted_recipient));
    if restricted {
        warn!(
            deposit = %hex::encode(record.deposit_op_id),
            amount = record.amount,
            "Dropping a deposit to a restricted account"
        );
    }
    restricted
}

/// Whether `deposit_op_id`'s mint is already reflected in `state` — the bridge
/// owns its receipt PDA. The receipt is the exactly-once ledger the bridge
/// program keeps.
fn deposit_already_minted(state: &lee::V03State, deposit_op_id: HashType) -> bool {
    let bridge_program_id = programs::bridge_account_id();
    let receipt_id = bridge_core::deposit_receipt_account_id(bridge_program_id, deposit_op_id.0);
    state
        .get_account_by_id_ref(receipt_id)
        .is_some_and(|receipt| !receipt.data.actor_state(bridge_program_id).is_empty())
}

/// How the fee transaction pays this sequencer's stake ownership account, refusing production while
/// neither public state nor a recovery binding lets it be paid.
fn reward_payee(
    state: &lee::V03State,
    own_sequencer_key: sequencer_stake_core::SequencerKey,
) -> Result<FeePayee> {
    let producer_account = committee_discovery::read_config(state)
        .and_then(|config| {
            config
                .entries
                .get(&own_sequencer_key)
                .map(|entry| entry.account_id)
        })
        .context("no stake entry for our own sequencer key; aborting block production")?;
    FeePayee::for_producer(state, producer_account).with_context(|| {
        format!(
            "our reward account {producer_account} is neither in public state nor bound to a \
             recovery note, so its fees cannot be paid; bind it before producing"
        )
    })
}

/// The config the channel should move to, or `None` if it already matches or
/// a config is still in flight.
///
/// Committee membership follows finalized state only. A config is in flight
/// while the live tip is not the finalized one, and zone-sdk would shed a
/// draft chained on a tip it has not finalized yet.
fn config_target(
    final_state: &lee::V03State,
    live: &LiveChannelConfig,
    finalized_config: MsgId,
) -> Option<channel_signing::ConfigTarget> {
    if finalized_config != live.config_tip {
        debug!("A channel config is still in flight, not targeting another");
        return None;
    }
    let live_keys: Vec<_> = live
        .keys
        .iter()
        .filter_map(|key| sequencer_stake_core::SequencerKey::new(key.to_bytes()))
        .collect();
    let new_keys = committee_discovery::committee_update(
        final_state,
        &committee_discovery::LiveChannel {
            accredited_keys: &live_keys,
            configuration_threshold: live.required_signatures,
            transfer_threshold: live.transfer_threshold,
            posting_timeframe: live.posting_timeframe,
            posting_timeout: live.posting_timeout,
        },
    )?;
    let Some(channel_params) = committee_discovery::channel_params(final_state) else {
        warn!("sequencer_stake config carries no channel posting params, no committee update");
        return None;
    };
    let keys: Vec<Ed25519PublicKey> = new_keys
        .into_iter()
        .map(|key| {
            Ed25519PublicKey::from_bytes(&key.to_bytes())
                .expect("committee_update keeps only keys the channel accepts")
        })
        .collect();

    Some(channel_signing::ConfigTarget {
        // The op carries the threshold the *next* config must clear, so it is
        // measured against the committee this op installs.
        configuration_threshold: committee_discovery::channel_config_threshold(keys.len()),
        transfer_threshold: committee_discovery::channel_config_threshold(keys.len()),
        keys,
        parent: live.config_tip,
        posting_timeframe: channel_params.posting_timeframe,
        posting_timeout: channel_params.posting_timeout,
    })
}

/// Records a block we published in the view of `chain` and persists it.
pub async fn record_published_block<S: CoreStorage>(
    chain: &mut ChainState,
    storage_ref: &ActorRef<S>,
    outcome: sequencer_bedrock_actor::protocol::PublishOutcome,
    block: Block,
    finally_absent_keys: BTreeSet<sequencer_stake_core::SequencerKey>,
) -> Result<()> {
    let sequencer_bedrock_actor::protocol::PublishOutcome {
        this_msg,
        parent,
        released_notes,
        pinned_notes,
    } = outcome;
    let block_id = block.header.block_id;

    let stored = StoredChain::of(chain);
    let record = chain.record_publish(ChannelEntry {
        msg: this_msg,
        parent,
        block: Some(block.clone()),
        finally_absent_keys,
        final_slot: None,
        final_index: None,
        pinned_notes: pinned_notes.iter().map(note_key).collect(),
    });
    match record {
        PublishRecord::Extended | PublishRecord::Skipped => {
            if record == PublishRecord::Skipped {
                warn!(
                    block_id,
                    "Produced block does not apply on the head it was built on"
                );
            }
            let published = released_notes
                .iter()
                .map(withdrawal_reconciliation_key)
                .collect();
            let (withdrawals, _unmatched) =
                withdrawal_writes(storage_ref, &published, &HashSet::new()).await?;
            storage_ref
                .ask(WriteBatch(PublishWrites {
                    chain: chain_writes(&stored, chain, &[], Vec::new()),
                    withdrawals,
                }))
                .await?;

            if record == PublishRecord::Extended {
                sequencer_core_metrics::record_chain_height(block_id);
            }
        }
        // A conflict already put it in the view, and the follow path stored it.
        PublishRecord::AlreadyInView => {}
        // Nothing is persisted: the inscription chains on an entry the view moved past.
        PublishRecord::Stale => {
            warn!(
                block_id,
                %parent,
                "Produced block's parent is no longer the channel tip, dropping it"
            );
        }
    }

    Ok(())
}

/// Placeholder receipts for a transaction being sized and the `system_upgrader` slot `trailing`
/// reserves, if any; the trailing fee and clock txs carry none.
fn reserved_receipts(trailing: &[LeeTransaction]) -> impl Iterator<Item = TransactionReceipt> {
    std::iter::repeat_n(TransactionReceipt::EXEMPT, trailing.len().saturating_sub(1))
}

/// The largest transaction a block under `state`'s `max_block_size` can carry, [`None`] if
/// `state` holds no channel params.
#[must_use]
pub fn max_transaction_size(state: &lee::V03State) -> Option<u64> {
    committee_discovery::channel_params(state)
        .map(|params| params.max_block_size.saturating_sub(config::BLOCK_OVERHEAD))
}

/// Logs the `recorded` deposits a store update records.
pub fn log_recorded_deposits(recorded: usize) {
    if recorded > 0 {
        info!(
            deposits = recorded,
            "Recorded Bedrock Deposit events, their mints are drained from the store on our next turn"
        );
    }
}

/// Logs the `unmatched` withdrawals a store update holds no intent for.
pub fn log_unmatched_withdrawals(unmatched: &[WithdrawalReconciliationKey]) {
    for withdrawal in unmatched {
        warn!(
            note_id = %hex::encode(withdrawal.released_note_id),
            "Unexpected Bedrock Withdraw event releasing a channel note this node published no withdrawal for"
        );
    }
}

/// The reconciliation keys of the channel notes `withdrawal` releases.
pub fn released_note_keys(
    withdrawal: &WithdrawInfo,
) -> impl Iterator<Item = WithdrawalReconciliationKey> + '_ {
    withdrawal
        .op
        .inputs
        .iter()
        .map(withdrawal_reconciliation_key)
}

/// Records `finalized` and `observed` L1 deposits, each with the mint it backs, before the
/// finalized entries that may mint them apply.
pub fn record_l1_deposits(
    chain: &mut ChainState,
    finalized: &[(L1Order, DepositInfo)],
    observed: &[DepositInfo],
) {
    chain.record_l1_deposits(
        finalized
            .iter()
            .map(|(at, deposit)| (deposit, Some(*at)))
            .chain(observed.iter().map(|deposit| (deposit, None)))
            .filter_map(|(deposit, final_at)| {
                let mint =
                    build_bridge_deposit_tx_from_event(&pending_deposit_event_record(deposit))
                        .ok()?
                        .hash();
                Some(L1DepositRecord {
                    op_id: deposit.op_id,
                    mint,
                    notes: deposit
                        .notes
                        .iter()
                        .map(|note| note_key(&note.note_id))
                        .collect(),
                    is_final: final_at.is_some(),
                    final_at,
                })
            }),
    );
}

/// Records the stored final deposits not yet minted, which a restored view may lack.
pub fn record_stored_l1_deposits(chain: &mut ChainState, records: &[PendingDepositEventRecord]) {
    chain.record_l1_deposits(records.iter().filter_map(|record| {
        let mint = build_bridge_deposit_tx_from_event(record).ok()?.hash();
        Some(L1DepositRecord {
            op_id: record.deposit_op_id.0,
            mint,
            notes: Vec::new(),
            is_final: true,
            final_at: None,
        })
    }));
}

/// The pending record `deposit` leaves until its mint finalizes.
#[must_use]
pub fn pending_deposit_event_record(deposit: &DepositInfo) -> PendingDepositEventRecord {
    PendingDepositEventRecord {
        deposit_op_id: HashType(deposit.op_id),
        source_tx_hash: HashType(deposit.tx_hash.0),
        amount: deposit.amount,
        metadata: deposit.metadata.clone().into(),
    }
}

fn build_bridge_deposit_tx_from_event(event: &PendingDepositEventRecord) -> Result<LeeTransaction> {
    // The receipt PDA carries the exactly-once check: the deposit is addressed to it,
    // and its own actor state detects a replay.
    Ok(LeeTransaction::Public(
        sequencer_bridge::deposit_mint(event.deposit_op_id.0, event.amount, &event.metadata)
            .context("Failed to build the bridge deposit mint")?,
    ))
}

/// The `Apply` of the upgrade that activates in block `block_id`, if any.
fn build_due_apply_tx(
    state: &lee::V03State,
    block_id: lee_core::BlockId,
) -> Result<Option<LeeTransaction>, common::system_upgrades::UndecodableRegistry> {
    let Some(name) = common::system_upgrades::due_at(state, block_id)? else {
        return Ok(None);
    };
    Ok(system_upgrader_tx(system_upgrader_core::Message::Apply {
        name,
        activation_height: block_id,
    })
    .map_err(|err| {
        error!(
            program = String::from_utf8_lossy(name.as_bytes()).trim_end_matches('\0'),
            error = format_args!("{err:#}"),
            "Failed to build the due Apply of system program"
        );
    })
    .ok())
}

/// The `Schedule`, `Cancel` or `Install` carrying out each approved proposal, with the proposal.
fn build_approved_txs(
    approved: Vec<ProposalApprovals>,
) -> Vec<(
    TransactionOrigin,
    LeeTransaction,
    Option<system_upgrader_core::Proposal>,
)> {
    approved
        .into_iter()
        .filter_map(|approved| {
            let proposal = approved.proposal;
            system_upgrader_tx(system_upgrader_core::Message::approved(
                proposal,
                approved.approvals,
            ))
            .map_err(|err| {
                warn!(
                    error = format_args!("{err:#}"),
                    "Skipping an approved system_upgrader change"
                );
            })
            .ok()
            .map(|tx| (TransactionOrigin::Sequencer, tx, Some(proposal)))
        })
        .collect()
}

/// An unsigned, fee-exempt `system_upgrader` transaction to its registry, declaring the actors
/// its message reaches.
fn system_upgrader_tx(message: system_upgrader_core::Message) -> Result<LeeTransaction> {
    let message = Message::try_new(
        system_upgrader_core::registry_actor(),
        message
            .actors()
            .into_iter()
            .map(|actor| (actor, lee::Authority::None)),
        BTreeMap::new(),
        message,
    )
    .context("Failed to build system_upgrader message")?;
    let witness_set = lee::public_transaction::WitnessSet::from_raw_parts(vec![]);
    Ok(LeeTransaction::Public(PublicTransaction::new(
        message,
        witness_set,
    )))
}

/// A `FinalizeUnstake` for every partial release in `state` and every full one in `releasable`.
fn build_finalize_unstake_txs(
    state: &lee::V03State,
    releasable: &BTreeSet<sequencer_stake_core::SequencerKey>,
) -> VecDeque<LeeTransaction> {
    let fully_pending =
        full_stake_releases::fully_pending_keys(&full_stake_releases::stake_entries(state));
    committee_discovery::finalize_unstake_candidates(state)
        .into_iter()
        .filter(|(_, sequencer_key, _)| {
            !fully_pending.contains(sequencer_key) || releasable.contains(sequencer_key)
        })
        // A restricted, or absent and unbound, destination can never be paid.
        .filter(|(_, _, destination)| {
            !is_restricted_recipient(*destination)
                && (state.get_account_by_id_ref(*destination).is_some()
                    || state.recovery_binding(*destination).is_some())
        })
        .filter_map(|(ownership_id, sequencer_key, destination)| {
            build_finalize_unstake_tx(state, ownership_id, sequencer_key, destination)
                .map_err(|err| {
                    warn!(
                        error = format_args!("{:#}", anyhow!(err)),
                        "Failed to build FinalizeUnstake tx"
                    );
                })
                .ok()
        })
        .collect()
}

// Unsigned: FinalizeUnstake needs no authorization, per the program. The payout destination is
// declared only when settlement admits it as public.
fn build_finalize_unstake_tx(
    state: &lee::V03State,
    ownership_id: AccountId,
    sequencer_key: sequencer_stake_core::SequencerKey,
    destination: AccountId,
) -> Result<LeeTransaction> {
    let config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    let admitted = state.get_account_by_id_ref(destination).is_some();
    let message = Message::try_new(
        config,
        [
            config,
            Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
        ]
        .into_iter()
        .chain(admitted.then_some(Actor::native_balance(destination)))
        .map(|actor| (actor, lee::Authority::None)),
        BTreeMap::new(),
        sequencer_stake_core::Message::FinalizeUnstake { sequencer_key },
    )
    .context("Failed to build FinalizeUnstake message")?;

    let witness_set = lee::public_transaction::WitnessSet::from_raw_parts(vec![]);
    Ok(LeeTransaction::Public(PublicTransaction::new(
        message,
        witness_set,
    )))
}

/// User transactions of an orphaned block to return to the mempool: everything
/// except the trailing clock tx, sequencer-generated bridge deposits (replayed
/// from their own bedrock events), sequencer-built slashes and stake releases
/// (rebuilt from the store) and sequencer-only txs — the fee tx
/// (regenerated every block; the ingress guard rejects them as `User`) and
/// `system_upgrader`'s `Apply` (rebuilt from the registry). An approved `system_upgrader` change
/// can't be rebuilt, so it is returned.
fn resubmittable_txs(block: &Block) -> Vec<LeeTransaction> {
    let Some((_clock, rest)) = block.body.transactions.split_last() else {
        return Vec::new();
    };
    rest.iter()
        .filter(|tx| {
            extract_bridge_deposit_id(tx).is_none()
                && !is_stake_injection(tx)
                && (!is_sequencer_only_tx(tx) || is_approved_system_change(tx))
        })
        .cloned()
        .collect()
}

/// Whether `tx` is a `system_upgrader` change other than `Apply`.
fn is_approved_system_change(tx: &LeeTransaction) -> bool {
    common::system_upgrades::is_system_upgrader_tx(tx)
        && tx.public_call().is_some_and(|(_, message)| {
            !matches!(
                borsh::from_slice(message),
                Ok(system_upgrader_core::Message::Apply { .. }) | Err(_)
            )
        })
}

/// Whether a program may only be invoked by sequencer-origin transactions.
///
/// The fee program is invoked solely by the forced per-block fee transaction; a
/// user-submitted call must be rejected at ingress, since `TransactionOrigin` is
/// not carried in the block. Every `system_upgrader` transaction is built or
/// admitted by the producer.
#[must_use]
pub fn is_sequencer_only_program(account_id: AccountId) -> bool {
    account_id == programs::fee_account_id() || account_id == programs::system_upgrader_account_id()
}

#[must_use]
fn is_sequencer_only_tx(tx: &LeeTransaction) -> bool {
    let Some((to, _)) = tx.public_call() else {
        return false;
    };
    is_sequencer_only_program(to.program_account_id)
}

/// Whether `tx` is a slash or stake release in the fee-exempt shape the sequencer builds.
#[must_use]
fn is_stake_injection(tx: &LeeTransaction) -> bool {
    common::transaction::is_system_injection(tx)
        && tx
            .public_call()
            .is_some_and(|(to, _)| to.program_account_id == programs::sequencer_stake_account_id())
}

/// The key whose whole stake a public `FinalizeUnstake` would release before `releasable` allows.
#[must_use]
fn unfinalized_release_key(
    tx: &LeeTransaction,
    state: &lee::V03State,
    releasable: &BTreeSet<sequencer_stake_core::SequencerKey>,
) -> Option<sequencer_stake_core::SequencerKey> {
    full_stake_releases::finalize_unstake_key(tx).filter(|key| {
        !releasable.contains(key)
            && full_stake_releases::fully_pending_keys(&full_stake_releases::stake_entries(state))
                .contains(key)
    })
}

/// The deposits a block inscription mints, or `None` when it is not a block.
pub fn inscribed_block_deposits(inscription: &[u8]) -> Option<Vec<[u8; 32]>> {
    let block = borsh::from_slice::<Block>(inscription).ok()?;

    Some(
        block
            .body
            .transactions
            .iter()
            .filter_map(extract_bridge_deposit_id)
            .map(|op_id| op_id.0)
            .collect(),
    )
}

#[must_use]
pub fn extract_bridge_deposit_id(tx: &LeeTransaction) -> Option<HashType> {
    let (to, message) = tx.public_call()?;
    if to.program_account_id != programs::bridge_account_id() {
        return None;
    }

    match borsh::from_slice::<bridge_core::Message>(message).ok()? {
        bridge_core::Message::Deposit {
            l1_deposit_op_id, ..
        } => Some(HashType(l1_deposit_op_id)),
        bridge_core::Message::Withdraw { .. } => None,
    }
}

fn extract_bridge_deposit_recipient(tx: &LeeTransaction) -> Option<AccountId> {
    let (to, message) = tx.public_call()?;
    if to.program_account_id != programs::bridge_account_id() {
        return None;
    }
    match borsh::from_slice::<bridge_core::Message>(message).ok()? {
        bridge_core::Message::Deposit { recipient_id, .. } => Some(recipient_id),
        bridge_core::Message::Withdraw { .. } => None,
    }
}

fn is_restricted_recipient(account_id: AccountId) -> bool {
    system_accounts::restricted_account_ids().contains(&account_id)
}

#[must_use]
fn extract_bridge_withdraw_data(tx: &LeeTransaction) -> Option<WithdrawArg> {
    let (to, message) = tx.public_call()?;
    if to.program_account_id != programs::bridge_account_id() {
        return None;
    }

    let bridge_core::Message::Withdraw {
        amount,
        bedrock_account_pk,
    } = borsh::from_slice::<bridge_core::Message>(message).ok()?
    else {
        return None;
    };

    let recipient_pk = ZkPublicKey::from(BigUint::from_bytes_le(&bedrock_account_pk));

    Some(WithdrawArg {
        outputs: logos_blockchain_zone_sdk::core::mantle::ledger::Outputs::new(
            logos_blockchain_zone_sdk::core::mantle::Note::new(amount, recipient_pk),
        ),
    })
}

/// The reconciliation identity of one released channel note.
///
/// A `ChannelWithdrawOp` releases notes the channel already owns and carries
/// only their ids — the recipient key and value live in the note itself, which
/// neither the op nor the Bedrock Withdraw event reports. The note id is
/// therefore the one handle both sides share, and it is unique: a note is spent
/// once.
fn withdrawal_reconciliation_key(note_id: &NoteId) -> WithdrawalReconciliationKey {
    let released_note_id: [u8; 32] = note_id
        .as_bytes()
        .as_ref()
        .try_into()
        .expect("`NoteId` is a 32-byte field element");

    WithdrawalReconciliationKey { released_note_id }
}

/// Parses a Bedrock wallet public key from hex.
pub fn parse_funding_public_key(hex_key: &str) -> Result<ZkPublicKey> {
    serde_json::from_value(serde_json::Value::String(hex_key.trim().to_owned()))
        .context("not a Bedrock public key in hex")
}

/// Loads the home's [`BEDROCK_FUNDING_PUBLIC_KEY_FILE`].
pub fn load_funding_public_key(home: &Path) -> Result<ZkPublicKey> {
    let path = home.join(BEDROCK_FUNDING_PUBLIC_KEY_FILE);
    let hex_key = std::fs::read_to_string(&path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    parse_funding_public_key(&hex_key).with_context(|| format!("Invalid key in {}", path.display()))
}

/// Load existing key bytes; fails rather than creating them.
pub fn load_key_bytes(path: &Path) -> Result<[u8; ED25519_SECRET_KEY_SIZE]> {
    std::fs::read(path)
        .with_context(|| format!("Failed to read the key at {}", path.display()))?
        .try_into()
        .map_err(|_bytes| anyhow!("Found key with incorrect length"))
}

/// Load key bytes from file or generate a new set if it doesn't exist.
fn load_or_create_key_bytes(path: &Path) -> Result<[u8; ED25519_SECRET_KEY_SIZE]> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};

    if path.exists() {
        load_key_bytes(path)
    } else {
        let mut key_bytes = [0_u8; ED25519_SECRET_KEY_SIZE];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key_bytes);
        // Create parent directory if it doesn't exist
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Readable by the owner only.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(&key_bytes)?;
        Ok(key_bytes)
    }
}

/// Load an existing signing key; fails rather than creating one.
pub fn load_signing_key(path: &Path) -> Result<Ed25519Key> {
    Ok(Ed25519Key::from_bytes(&load_key_bytes(path)?))
}

/// Load signing key from file or generate a new one if it doesn't exist.
pub fn load_or_create_signing_key(path: &Path) -> Result<Ed25519Key> {
    Ok(Ed25519Key::from_bytes(&load_or_create_key_bytes(path)?))
}

/// Load the salt of the genesis this home creates, or draw one.
pub fn load_or_create_genesis_salt(path: &Path) -> Result<[u8; 32]> {
    load_or_create_key_bytes(path)
}

/// Load the secret owning this home's founding stake, or generate one.
pub fn load_or_create_stake_secret(path: &Path) -> Result<lee::signature::PublicAccountSecret> {
    Ok(lee::signature::PublicAccountSecret::new(
        load_or_create_key_bytes(path)?,
    ))
}

#[cfg(test)]
mod tests;
