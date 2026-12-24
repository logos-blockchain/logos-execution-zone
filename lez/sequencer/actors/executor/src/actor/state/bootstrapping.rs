use std::collections::{BTreeSet, HashSet};

use anyhow::anyhow;
use chain_state::{
    AcceptOutcome, AnchorConsistencyCheck, ChainConsistency, ChainState, EraBlock, EraState,
};
use common::{HashType, block::Block, transaction::TxEvents};
use lee_core::BlockId;
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{
        ChannelEntry, ChannelEventKind, ChannelUpdate, DepositInfo, Ed25519Key, Ed25519PublicKey,
        FollowStart, L1Position, MsgId, Slot, ViewChange,
    },
};
use sequencer_core::{
    config::SequencerConfig,
    faults, release_finality,
    storage::{
        CoreStorage, ReplayWrites, ZoneAnchorRecord,
        blocks::{BlockRecord, StoredChain, chain_writes},
        bridge::{deposit_writes, withdrawal_writes},
    },
};
use sequencer_slasher_actor::{
    SlasherActorTrait,
    protocol::{Report, ReportedOffence},
};
use sequencer_storage_actor::{
    encoding::BigEndian,
    protocol::{Get, Store, WriteBatch},
};
use tracing::{debug, info, warn};

use crate::{
    Result,
    actor::state::{ActorsBundle, State, online},
    error::Error,
};

#[cfg(test)]
mod tests;

pub struct BootstrappingState<S: CoreStorage, B: BedrockActorTrait, Sl: SlasherActorTrait> {
    pub(super) config: SequencerConfig,
    pub(super) chain: ChainState,
    pub(super) channel_signing_key: Ed25519Key,
    pub(super) consistency_check: Option<AnchorConsistencyCheck>,
    /// The last config entry that reached finality, as of the last update applied.
    pub(super) finalized_config: MsgId,
    /// The last slot the node had finalized when following started.
    pub(super) bootstrap_to: Option<Slot>,
    /// LIB slot of the last update applied, [`None`] before the first one.
    pub(super) replayed_up_to: Option<Slot>,
    /// Whether the finalized history is read up to the node's LIB.
    pub(super) ready: bool,
    /// Deposits seen before finality, handed to the online node.
    pub(super) observed_deposits: Vec<DepositInfo>,
    pub(super) actors: ActorsBundle<S, B, Sl>,
}

impl<S: CoreStorage, B: BedrockActorTrait, Sl: SlasherActorTrait> BootstrappingState<S, B, Sl> {
    pub(super) const fn new(
        config: SequencerConfig,
        chain: ChainState,
        channel_signing_key: Ed25519Key,
        consistency_check: Option<AnchorConsistencyCheck>,
        follow_start: FollowStart,
        actors: ActorsBundle<S, B, Sl>,
    ) -> Self {
        Self {
            config,
            chain,
            channel_signing_key,
            consistency_check,
            finalized_config: follow_start.finalized_config,
            bootstrap_to: follow_start.lib_slot,
            replayed_up_to: None,
            ready: false,
            observed_deposits: Vec::new(),
            actors,
        }
    }

    /// The slot bootstrapping completes at: the last one the node had finalized when following
    /// started.
    pub const fn bootstrap_to(&self) -> Option<Slot> {
        self.bootstrap_to
    }

    /// The slot the finalized history is replayed up to, [`None`] before the first update.
    pub const fn replayed_up_to(&self) -> Option<Slot> {
        self.replayed_up_to
    }

    pub const fn chain(&self) -> &ChainState {
        &self.chain
    }

    /// Applies `event` to the chain, going online once caught up.
    pub async fn on_channel_event(mut self, event: &ChannelEventKind) -> Result<State<S, B, Sl>> {
        match event {
            ChannelEventKind::Update(update) => self.on_channel_update(update).await?,
            ChannelEventKind::Ready => self.ready = true,
            ChannelEventKind::Turn { .. } | ChannelEventKind::Config(_) => {
                debug!("Ignoring a channel event about the live chain while bootstrapping");
            }
        }
        self.go_online_if_caught_up().await
    }

    /// Goes online once the finalized history is read up to the node's LIB and the chain holds a
    /// block, finalized or not. The final state must be in this node's era, as nothing is stored
    /// before that.
    ///
    /// TODO: once era switches are scheduled, go online before the era's first block is final: a
    /// node must write that block, and the others must not wait for its finality.
    async fn go_online_if_caught_up(self) -> Result<State<S, B, Sl>> {
        if !self.ready {
            return Ok(State::Bootstrapping(self));
        }
        let Some(head_tip) = self.chain.head_tip() else {
            return Ok(State::Bootstrapping(self));
        };
        if self.chain.final_state().is_none() {
            info!(
                head_tip = head_tip.block_id,
                final_tip = self.chain.final_tip().map(|tip| tip.block_id),
                "Past eras are replayed, going online once a block of this era is final"
            );
            return Ok(State::Bootstrapping(self));
        }
        info!(
            head_tip = head_tip.block_id,
            final_tip = self.chain.final_tip().map(|tip| tip.block_id),
            "Bootstrapping done, going online"
        );
        Ok(State::Online(
            online::OnlineState::from_bootstrapping(self).await?,
        ))
    }

    /// Applies and persists `update`: finalized entries, view change, deposits and withdrawals.
    async fn on_channel_update(&mut self, update: &ChannelUpdate) -> Result<()> {
        let ChannelUpdate {
            lib_slot,
            finalized_config,
            view,
            finalized,
            deposits,
            pending_deposits,
            withdrawals,
            undecodable,
            finalized_signers,
        } = update;

        self.start_in_first_era(finalized, view)?;
        let stored = StoredChain::of(&self.chain);

        sequencer_core::record_l1_deposits(&mut self.chain, deposits, pending_deposits);
        for deposit in pending_deposits {
            if self
                .observed_deposits
                .iter()
                .all(|observed| observed.op_id != deposit.op_id)
            {
                self.observed_deposits.push(deposit.clone());
            }
        }
        self.observed_deposits.retain(|observed| {
            deposits
                .iter()
                .all(|(_, deposit)| deposit.op_id != observed.op_id)
        });
        // Finalized entries first, the view sits on top of them.
        let mut replayed = Replayed::default();
        for entry in finalized {
            let signer = |signed: &[(MsgId, Ed25519PublicKey)]| {
                signed
                    .iter()
                    .find(|(msg, _)| *msg == entry.msg)
                    .map(|(_, signer)| *signer)
            };
            let signed = if entry.block.is_some() {
                signer(finalized_signers).map(Signed::Block)
            } else {
                signer(undecodable).map(Signed::NotABlock)
            };
            self.apply_finalized_entry(entry, signed, &mut replayed)
                .await?;
        }

        let mut view = view.clone();
        release_finality::judge_view(
            &self.actors.bedrock_pool_ref,
            self.config.bedrock_config.channel_id,
            &mut view,
            self.chain.finality_depth(),
        )
        .await;
        match view {
            ViewChange::Extension(adopted) => self.chain.apply_extension(adopted),
            ViewChange::Conflict { canonical, .. } => self.chain.apply_conflict(canonical),
        }
        if !self.chain.view().is_empty() && self.chain.head_tip().is_none() {
            warn!("No genesis among the unfinalized blocks, not going online yet");
        }

        let Replayed {
            finalized: finalized_blocks,
            events,
            anchor,
            settled_deposits,
        } = replayed;
        let storage_ref = &self.actors.storage_ref;
        let (deposit_records_writes, recorded_deposits) = deposit_writes(
            storage_ref,
            deposits
                .iter()
                .map(|(_, deposit)| sequencer_core::pending_deposit_event_record(deposit))
                .collect(),
            &settled_deposits,
        )
        .await?;
        let (withdrawal_records_writes, unmatched_withdrawals) = withdrawal_writes(
            storage_ref,
            &HashSet::new(),
            &withdrawals
                .iter()
                .flat_map(sequencer_core::released_note_keys)
                .collect(),
        )
        .await?;
        storage_ref
            .ask(WriteBatch(ReplayWrites {
                chain: chain_writes(&stored, &self.chain, &finalized_blocks, events),
                anchor: anchor.map(Store::from_value),
                deposits: deposit_records_writes,
                withdrawals: withdrawal_records_writes,
            }))
            .await?;
        sequencer_core::log_recorded_deposits(recorded_deposits);
        sequencer_core::log_unmatched_withdrawals(&unmatched_withdrawals);

        self.finalized_config = *finalized_config;
        self.replayed_up_to = Some(*lib_slot);
        Ok(())
    }

    /// Puts a chain that holds no final block in the era of the channel's first one, which is among
    /// `finalized`, the held view or `view`.
    fn start_in_first_era(&mut self, finalized: &[ChannelEntry], view: &ViewChange) -> Result<()> {
        if self.chain.final_tip().is_some() {
            return Ok(());
        }
        let (held, reported) = match view {
            ViewChange::Extension(adopted) => (self.chain.view(), adopted),
            ViewChange::Conflict { canonical, .. } => (&[][..], canonical),
        };
        let Some(first) = finalized
            .iter()
            .chain(held)
            .chain(reported)
            .find_map(|entry| entry.block.as_ref())
        else {
            return Ok(());
        };
        if self.chain.final_state_is_in_era_of(first) {
            return Ok(());
        }

        let channel_id = *self.config.bedrock_config.channel_id.as_ref();
        let state = match first {
            EraBlock::Current(_) => {
                EraState::from(sequencer_genesis::build_initial_state(channel_id))
            }
            EraBlock::Past(block) => {
                let era = block.era();
                let failed = |source| Error::PastEraUnavailable { era: era.0, source };
                self.chain
                    .eras()
                    .past()
                    .get(era)
                    .ok_or_else(|| failed(anyhow!("it is not loaded")))?
                    .open_pre_genesis(&channel_id)
                    .map_err(|err| failed(err.into()))?
                    .into()
            }
        };
        info!(era = %first.era(), "Replaying the channel from the era of its first block");
        self.chain.set_pre_genesis_state(state);
        Ok(())
    }

    /// Hands the slasher an offence the replay proves.
    async fn report_offence(&self, offence: ReportedOffence) -> Result<()> {
        self.actors
            .slasher_ref
            .ask(Report {
                offences: vec![offence],
            })
            .await?;
        Ok(())
    }

    /// Applies one finalized channel entry, signed as `signed` says, adding what it changes to
    /// `replayed`. A block the store already holds only settles its deposits, a block that
    /// does not apply is skipped, like the online state does. Advances the persisted anchor to a
    /// block the store holds after this, and reports the offence the entry proves before that,
    /// unless it was committed in a past era.
    async fn apply_finalized_entry(
        &mut self,
        entry: &ChannelEntry,
        signed: Option<Signed>,
        replayed: &mut Replayed,
    ) -> Result<()> {
        let msg = entry.msg;
        let slot = Slot::from(
            entry
                .final_slot
                .expect("A finalized entry carries its slot"),
        );
        let entry_block = entry.block.as_ref();
        if entry_block.is_none() && matches!(signed, Some(Signed::NotABlock(_))) {
            // An offence the channel already carries, so replaying it must not be fatal: the
            // entry carries no block, and the lineage moves past it.
            warn!(
                msg_id = %msg,
                slot = slot.into_inner(),
                "Skipping an undecodable inscription"
            );
        }
        if let Some(check) = &mut self.consistency_check
            && let Some(ChainConsistency::Inconsistent(mismatch)) =
                check.observe(entry_block.map(EraBlock::tip), slot)
        {
            return Err(Error::StoreAndChannelDivergence(mismatch.clone()));
        }

        let finally_absent_keys = match entry_block {
            Some(block) => {
                release_finality::finally_absent_keys(
                    &self.actors.bedrock_pool_ref,
                    self.config.bedrock_config.channel_id,
                    L1Position::FinalSlot(slot.into_inner()),
                    block,
                    self.chain.finality_depth(),
                )
                .await
            }
            None => BTreeSet::new(),
        };
        let storage_ref = &self.actors.storage_ref;
        let was_in_past_era = self.chain.final_state().is_none();
        let was_empty = self.chain.final_tip().is_none();
        // A root lineage over a held tier is a store restored without its view.
        let judgeable = !was_empty && self.chain.final_msg() != MsgId::root();
        let outcome = self.chain.apply_finalized_at(
            msg,
            entry.parent,
            entry_block,
            &finally_absent_keys,
            entry.final_order(),
        );

        // The channel's first finalized block is its genesis: one that is not
        // ours means a different chain, not an offence to step over.
        if was_empty
            && let Some(block) = entry_block
            && let Some(AcceptOutcome::Parked(err) | AcceptOutcome::RetryableFailure(err)) =
                &outcome
        {
            return Err(Error::BlockReconstructionFailed {
                block_id: block.block_id(),
                source: err.clone(),
            });
        }

        let next = judgeable && self.chain.final_msg() == msg;
        let offence = match (signed, &outcome) {
            (Some(Signed::NotABlock(signer)), _) => Some(faults::not_a_block(msg, signer)),
            (Some(Signed::Block(signer)), Some(outcome)) => {
                faults::block_offence(msg, outcome, next, signer)
            }
            (Some(Signed::Block(_)) | None, _) => None,
        };
        if let Some(offence) = offence
            && !was_in_past_era
        {
            self.report_offence(offence).await?;
        }

        // A reconstructed block is finalized, so any deposit it mints is
        // permanently reflected in state (its receipt PDA); drop the
        // pending record backfill may have re-delivered, so the drain
        // stops re-minting.
        let newly_final = self.chain.take_newly_final();
        replayed.settled_deposits.extend(
            newly_final
                .iter()
                .flat_map(sequencer_core::minted_deposit_ids),
        );
        replayed
            .finalized
            .extend(newly_final.iter().filter_map(EraBlock::as_current).cloned());

        if let Some(block) = entry_block {
            let block_id = block.block_id();
            let record = ZoneAnchorRecord {
                slot: slot.into_inner(),
                block_id,
                hash: block.hash(),
            };
            let held_final = if self
                .chain
                .final_tip()
                .is_some_and(|tip| tip.block_id >= block_id)
            {
                storage_ref
                    .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
                    .await?
                    .map(|stored| stored.block)
                    .filter(|stored| stored.header.hash == block.hash())
            } else {
                None
            };
            match outcome {
                Some(AcceptOutcome::Applied(events)) => {
                    // The store holds no past-era block to anchor on.
                    if block.as_current().is_some() {
                        replayed.anchor = Some(record);
                    }
                    replayed.events.extend(events);
                }
                // A block we already hold verbatim needs no replay, but the
                // channel serving it is what makes it irreversible, so its
                // deposits are settled and their records are owed nothing.
                Some(AcceptOutcome::AlreadyApplied | AcceptOutcome::Parked(_))
                    if let Some(stored) = held_final =>
                {
                    replayed.settled_deposits.extend(
                        stored
                            .body
                            .transactions
                            .iter()
                            .filter_map(sequencer_core::extract_bridge_deposit_id),
                    );
                    replayed.anchor = Some(record);
                    replayed.finalized.push(stored);
                }
                Some(AcceptOutcome::AlreadyApplied) | None => {}
                Some(AcceptOutcome::Parked(err) | AcceptOutcome::RetryableFailure(err)) => {
                    let err = anyhow::anyhow!(err);
                    warn!(
                        block_id,
                        error = format_args!("{err:#}"),
                        "Finalized channel block does not apply, skipping it"
                    );
                }
            }
        }

        Ok(())
    }
}

/// What the finalized entries of one channel update change, gathered for one store write.
#[derive(Default)]
struct Replayed {
    /// Blocks finalized, or found finalized again.
    finalized: Vec<Block>,
    events: Vec<(BlockId, Vec<TxEvents>)>,
    /// The last block read back from the channel that the store holds.
    anchor: Option<ZoneAnchorRecord>,
    /// Deposits whose mint is final.
    settled_deposits: HashSet<HashType>,
}

/// The key that signed a finalized entry, by what the entry carries.
#[derive(Clone, Copy)]
enum Signed {
    Block(Ed25519PublicKey),
    /// A payload that is not a block, which is an offence, unlike an empty one.
    NotABlock(Ed25519PublicKey),
}
