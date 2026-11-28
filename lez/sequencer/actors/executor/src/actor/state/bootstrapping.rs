use std::collections::{BTreeSet, HashSet};

use chain_state::{AcceptOutcome, AnchorConsistencyCheck, ChainConsistency, ChainState};
use common::{HashType, block::BlockMeta};
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{
        ChannelEntry, ChannelEventKind, ChannelUpdate, Ed25519Key, Ed25519PublicKey, FollowStart,
        L1Position, MsgId, SequencerKey, Slot, ViewChange,
    },
};
use sequencer_core::{config::SequencerConfig, faults, release_finality};
use sequencer_slasher_actor::protocol::{Report, ReportedOffence};
use sequencer_storage_actor::{
    StorageActorTrait,
    protocol::{AtomicUpdate, ZoneAnchorRecord},
};
use tracing::{debug, info, warn};

use crate::{
    Result,
    actor::state::{ActorsBundle, State, online},
    error::Error,
};

#[cfg(test)]
mod tests;

pub struct BootstrappingState<S: StorageActorTrait, B: BedrockActorTrait> {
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
    pub(super) actors: ActorsBundle<S, B>,
}

impl<S: StorageActorTrait, B: BedrockActorTrait> BootstrappingState<S, B> {
    pub(super) const fn new(
        config: SequencerConfig,
        chain: ChainState,
        channel_signing_key: Ed25519Key,
        consistency_check: Option<AnchorConsistencyCheck>,
        follow_start: FollowStart,
        actors: ActorsBundle<S, B>,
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
    pub async fn on_channel_event(mut self, event: &ChannelEventKind) -> Result<State<S, B>> {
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
    /// block, finalized or not.
    async fn go_online_if_caught_up(self) -> Result<State<S, B>> {
        if !self.ready {
            return Ok(State::Bootstrapping(self));
        }
        let Some(head_tip) = self.chain.head_tip() else {
            return Ok(State::Bootstrapping(self));
        };
        if !self.chain.view().is_empty() {
            info!(
                head_tip = head_tip.block_id,
                final_tip = self.chain.final_tip().map(|tip| tip.block_id),
                "Going online with unfinalized blocks"
            );
        }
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
            pending_deposits: _,
            withdrawals,
            undecodable,
            finalized_signers,
        } = update;

        let head_before: HashSet<HashType> = self
            .chain
            .head_blocks()
            .map(|block| block.header.hash)
            .collect();
        let pin_before = self.chain.pin();

        // Finalized entries first, the view sits on top of them.
        let mut store_update = sequencer_core::chain_update(&self.chain);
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
            self.apply_finalized_entry(entry, signed, &mut store_update)
                .await?;
        }

        match self.with_release_keys(view).await {
            ViewChange::Extension(adopted) => self.chain.apply_extension(adopted),
            ViewChange::Conflict { canonical, .. } => self.chain.apply_conflict(canonical),
        }
        // Head blocks sit above the final tier, so they never overlap the finalized ones.
        store_update
            .blocks
            .extend(sequencer_core::new_head_blocks(&self.chain, &head_before));
        if self.ready
            && self.chain.pin() != pin_before
            && !self.chain.view().is_empty()
            && self.chain.head_tip().is_none()
        {
            warn!("No unfinalized block applies, waiting for one to finalize");
        }

        let AtomicUpdate {
            channel_view,
            head_tip,
            head_state,
            ..
        } = sequencer_core::chain_update(&self.chain);
        let outcome = self
            .actors
            .storage_ref
            .ask(AtomicUpdate {
                channel_view,
                head_tip,
                head_state,
                new_deposit_events: deposits
                    .iter()
                    .map(sequencer_core::pending_deposit_event_record)
                    .collect(),
                consumed_withdrawals: withdrawals
                    .iter()
                    .flat_map(sequencer_core::released_note_keys)
                    .collect(),
                ..store_update
            })
            .await?;
        sequencer_core::log_recorded_deposits(&outcome);
        sequencer_core::log_unmatched_withdrawals(&outcome);

        self.finalized_config = *finalized_config;
        self.replayed_up_to = Some(*lib_slot);
        Ok(())
    }

    /// `view` with `finally_absent_keys` set on each block, as the online state does.
    async fn with_release_keys(&self, view: &ViewChange) -> ViewChange {
        let mut view = view.clone();
        let (ViewChange::Extension(entries)
        | ViewChange::Conflict {
            canonical: entries, ..
        }) = &mut view;
        let depth = release_finality::finality_depth(self.chain.final_state());
        for entry in entries {
            if let Some(block) = &entry.block {
                entry.finally_absent_keys = release_finality::finally_absent_keys(
                    &self.actors.bedrock_pool_ref,
                    self.config.bedrock_config.channel_id,
                    L1Position::Msg(entry.msg),
                    block,
                    depth,
                )
                .await;
            }
        }
        view
    }

    /// Sets the final `finally_absent_keys` on `entry` and the held entries below it, so
    /// `apply_finalized` can reuse their folds.
    async fn set_final_release_keys(
        &mut self,
        entry: &ChannelEntry,
        slot: Slot,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) {
        let depth = release_finality::finality_depth(self.chain.final_state());
        let mut keys = vec![(entry.msg, finally_absent_keys.clone())];
        for held in self.chain.held_lineage(entry.parent) {
            if let Some(block) = &held.block {
                let held_keys = release_finality::finally_absent_keys(
                    &self.actors.bedrock_pool_ref,
                    self.config.bedrock_config.channel_id,
                    L1Position::FinalAncestor {
                        msg: held.msg,
                        descendant_slot: slot.into_inner(),
                    },
                    block,
                    depth,
                )
                .await;
                keys.push((held.msg, held_keys));
            }
        }
        self.chain.set_finally_absent_keys(keys);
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
    /// `store_update`. A block the store already holds only settles its deposits, a block that
    /// does not apply is skipped, like the online state does. Advances the persisted anchor to a
    /// block the store holds after this, and reports the offence the entry proves before that.
    async fn apply_finalized_entry(
        &mut self,
        entry: &ChannelEntry,
        signed: Option<Signed>,
        store_update: &mut AtomicUpdate,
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
            && let Some(ChainConsistency::Inconsistent(mismatch)) = check.observe(entry_block, slot)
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
                    release_finality::finality_depth(self.chain.final_state()),
                )
                .await
            }
            None => BTreeSet::new(),
        };
        self.set_final_release_keys(entry, slot, &finally_absent_keys)
            .await;
        let storage_ref = &self.actors.storage_ref;
        let was_empty = self.chain.final_tip().is_none();
        // A root lineage over a held tier is a store restored without its view.
        let judgeable = !was_empty && self.chain.final_msg() != MsgId::root();
        let outcome =
            self.chain
                .apply_finalized(msg, entry.parent, entry_block, &finally_absent_keys);

        // The channel's first finalized block is its genesis: one that is not
        // ours means a different chain, not an offence to step over. Checked
        // after the apply, which may finalize a held genesis along with its child.
        if self.chain.final_tip().is_none()
            && let Some(block) = entry_block
            && let Some(AcceptOutcome::Parked(err) | AcceptOutcome::RetryableFailure(err)) =
                &outcome
        {
            return Err(Error::BlockReconstructionFailed {
                block_id: block.header.block_id,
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
        if let Some(offence) = offence {
            self.report_offence(offence).await?;
        }

        let newly_final = self.chain.take_newly_final();
        if !newly_final.is_empty() {
            // A reconstructed block is finalized, so any deposit it mints is
            // permanently reflected in state (its receipt PDA); drop the
            // pending record backfill may have re-delivered, so the drain
            // stops re-minting.
            store_update.finalized_deposit_records.extend(
                newly_final
                    .iter()
                    .flat_map(|block| block.body.transactions.iter())
                    .filter_map(sequencer_core::extract_bridge_deposit_id),
            );
            store_update.blocks.extend(newly_final.iter().cloned());
            store_update.final_snapshot = self
                .chain
                .final_tip()
                .map(|tip| (self.chain.share_final_state(), BlockMeta::from(&tip)));
            store_update.finalized_up_to = self.chain.final_tip().map(|tip| tip.block_id);
        }

        if let Some(block) = entry_block {
            let block_id = block.header.block_id;
            let record = ZoneAnchorRecord {
                slot: slot.into_inner(),
                block_id,
                hash: block.header.hash,
            };
            let held_final = if self
                .chain
                .final_tip()
                .is_some_and(|tip| tip.block_id >= block_id)
            {
                storage_ref
                    .ask(sequencer_storage_actor::protocol::GetBlock { block_id })
                    .await?
                    .filter(|stored| stored.header.hash == block.header.hash)
            } else {
                None
            };
            match outcome {
                Some(AcceptOutcome::Applied(events)) => {
                    store_update.zone_anchor = Some(record);
                    store_update.events.extend(events);
                }
                // A block we already hold verbatim needs no replay, but the
                // channel serving it is what makes it irreversible, so its
                // deposits are settled and their records are owed nothing.
                Some(AcceptOutcome::AlreadyApplied | AcceptOutcome::Parked(_))
                    if let Some(stored) = held_final =>
                {
                    store_update.finalized_deposit_records.extend(
                        stored
                            .body
                            .transactions
                            .iter()
                            .filter_map(sequencer_core::extract_bridge_deposit_id),
                    );
                    store_update.zone_anchor = Some(record);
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

/// The key that signed a finalized entry, by what the entry carries.
#[derive(Clone, Copy)]
enum Signed {
    Block(Ed25519PublicKey),
    /// A payload that is not a block, which is an offence, unlike an empty one.
    NotABlock(Ed25519PublicKey),
}
