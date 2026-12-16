use std::{
    collections::{BTreeSet, HashMap, HashSet},
    num::NonZero,
    time::Duration,
};

use anyhow::{Context as _, anyhow};
use chain_state::{L1Order, note_key, timeout_node::TimeoutNode, timestamp::SlotClock};
use common::block::Block;
use logos_blockchain_zone_sdk::{
    adapter::{Node as _, NodeHttpClient},
    core::{
        mantle::{
            Note, Op, OpProof, OpRef, SignedOps,
            channel::{SlotTimeframe, SlotTimeout},
            gas::GasCost,
            ledger::{Inputs, Outputs, verification_mode::StandardMode},
            ops::channel::{
                VerifiedChannelKeys, channel_transfer::ChannelTransferOp, config::ChannelConfigOp,
                inscribe::InscriptionOp,
            },
            traits::Hashable as _,
            transactions::{MantleTxBuilder, OpProofs},
        },
        proofs::channel_multi_sig_proof::ChannelMultiSigProof,
    },
    node_types::{Inscription, Unverified, WalletFundRequestBody, WalletFundResponseBody},
    sequencer::{
        ChannelUpdate as SdkChannelUpdate, ChannelUpdateTx, Event, FinalizedOp, FinalizedTx,
        FundingConfig, InscriptionInfo, SequencerConfig, WithdrawInputs, ZoneSequencer,
        channel_inscriptions,
    },
};
use tracing::{info, warn};

use crate::{
    Result,
    actor::{
        block_from_inscription,
        delivery::Deliveries,
        finality::{self, ConfigIndex},
        released_notes, verified_keys,
    },
    error::Error,
    protocol::{
        ChannelEntry, ChannelEventKind, ChannelId, ChannelParams, ChannelUpdate, DepositInfo,
        Ed25519Key, Ed25519PublicKey, IndexedSignature, IndexedSignatures, LiveChannelConfig,
        MsgId, NoteId, Ops, PendingBlock, PreparedConfig, PreparedPin, PublishOutcome,
        SequencerCheckpoint, Slot, ViewChange, WithdrawArg, ZkPublicKey,
    },
};

/// How long to wait before asking the node for the L1 slot clock again.
const SLOT_CLOCK_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// A publish, with the checkpoint that now holds it as pending.
pub struct Published {
    pub outcome: PublishOutcome,
    pub checkpoint: SequencerCheckpoint,
}

/// What the channel signs and funds its publishes with.
pub struct PublishConfig {
    pub channel_signing_key: Ed25519Key,
    pub funding_pk: ZkPublicKey,
    pub priority_fee_percent: u64,
    pub resubmit_interval: Duration,
    pub stale_refund_slots: u64,
}

/// The channel followed through zone-sdk under a throwaway key, which never holds a turn.
pub struct FollowedChannel {
    node: TimeoutNode<NodeHttpClient>,
    sequencer: ZoneSequencer<TimeoutNode<NodeHttpClient>>,
    channel_id: ChannelId,
    backfill_batch_slots: NonZero<u64>,
    /// Checkpoint of the last event zone-sdk reported, which [`Self::into_publishing`] restarts
    /// zone-sdk from.
    last_checkpoint: Option<SequencerCheckpoint>,
    /// When each L1 slot starts, read from the node before the first finalized entry is handled.
    slot_clock: Option<SlotClock>,
}

/// A [`FollowedChannel`] restarted under this node's key, which publishes to the channel.
pub struct PublishingChannel {
    followed: FollowedChannel,
    channel_signing_key: Ed25519Key,
    funding_pk: ZkPublicKey,
    priority_fee_percent: u64,
}

/// The channel the actor follows, publishing to it once it has the key.
#[expect(
    clippy::large_enum_variant,
    reason = "An actor holds one, so boxing would save nothing"
)]
pub enum Channel {
    Followed(FollowedChannel),
    Publishing(PublishingChannel),
}

impl Channel {
    pub const fn followed_mut(&mut self) -> &mut FollowedChannel {
        match self {
            Self::Followed(followed) => followed,
            Self::Publishing(publishing) => &mut publishing.followed,
        }
    }
}

impl FollowedChannel {
    /// Starts following the channel from `initial_checkpoint`.
    pub async fn follow(
        channel_id: ChannelId,
        node: TimeoutNode<NodeHttpClient>,
        backfill_batch_slots: NonZero<u64>,
        initial_checkpoint: Option<SequencerCheckpoint>,
    ) -> Result<Self> {
        if let Some(checkpoint) = &initial_checkpoint
            && has_channel_activity(checkpoint)
            && node
                .channel_state(channel_id)
                .await
                .map_err(|err| Error::NodeRequestFailed(err.into()))?
                .is_none()
        {
            return Err(Error::CheckpointChannelMissing);
        }

        let zone_sdk_config = SequencerConfig {
            // Re-funding a stale tx re-signs it, which only the key that signed it may do.
            stale_refund_slots: 0,
            backfill_batch_slots: backfill_batch_slots.get(),
            ..SequencerConfig::new(funding_config(ZkPublicKey::zero(), 0))
        };
        let sequencer = ZoneSequencer::init_with_config(
            channel_id,
            Ed25519Key::from_bytes(&rand::random()),
            node.clone(),
            zone_sdk_config,
            initial_checkpoint.clone(),
        );

        Ok(Self {
            node,
            sequencer,
            channel_id,
            backfill_batch_slots,
            last_checkpoint: initial_checkpoint,
            slot_clock: None,
        })
    }

    /// Reads the L1's slot clock from the node before the first `event` that finalizes anything,
    /// retrying until the node answers: a finalized block's timestamp is judged against the start
    /// of its slot, and judging one without it would let nodes disagree.
    pub async fn ensure_slot_clock(&mut self, event: &Event) -> Result<()> {
        let finalizes =
            matches!(event, Event::BlocksProcessed { finalized, .. } if !finalized.is_empty());
        while finalizes && self.slot_clock.is_none() {
            match self.node.time_info().await {
                Ok(info) => {
                    let clock = SlotClock::try_from(&info).map_err(Error::InvalidL1TimeSchedule)?;
                    info!("Read the L1 slot clock");
                    self.slot_clock = Some(clock);
                }
                Err(err) => {
                    warn!(error = %err, "Failed to read the L1 slot clock, retrying");
                    tokio::time::sleep(SLOT_CLOCK_RETRY_INTERVAL).await;
                }
            }
        }
        Ok(())
    }

    /// Restarts zone-sdk under `config`'s key from the checkpoint of the last event it reported.
    pub fn into_publishing(self, config: PublishConfig) -> PublishingChannel {
        let PublishConfig {
            channel_signing_key,
            funding_pk,
            priority_fee_percent,
            resubmit_interval,
            stale_refund_slots,
        } = config;

        let zone_sdk_config = SequencerConfig {
            resubmit_interval,
            stale_refund_slots,
            backfill_batch_slots: self.backfill_batch_slots.get(),
            ..SequencerConfig::new(funding_config(funding_pk, priority_fee_percent))
        };
        let sequencer = ZoneSequencer::init_with_config(
            self.channel_id,
            channel_signing_key.clone(),
            self.node.clone(),
            zone_sdk_config,
            self.last_checkpoint.clone(),
        );

        PublishingChannel {
            followed: Self { sequencer, ..self },
            channel_signing_key,
            funding_pk,
            priority_fee_percent,
        }
    }

    /// The next zone-sdk event. Cancel safe, unlike [`Self::on_event`].
    pub async fn next_event(&mut self) -> Event {
        self.sequencer.next_event().await
    }

    /// Queues what `event` reports to `deliveries`, after adding the configs it reports final to
    /// `config_index`.
    pub fn on_event(
        &mut self,
        event: Event,
        config_index: &mut ConfigIndex,
        deliveries: &mut Deliveries,
    ) -> Result<()> {
        match event {
            Event::BlocksProcessed {
                checkpoint,
                channel_update,
                finalized,
                deposits: pending_deposits,
            } => {
                let config_keys = finalized.iter().flat_map(|item| {
                    item.ops.iter().filter_map(|op| {
                        if let FinalizedOp::Config(info) = op {
                            Some((
                                item.l1_slot.into_inner(),
                                finality::config_key_bytes(&info.config),
                            ))
                        } else {
                            None
                        }
                    })
                });
                config_index.extend_final(config_keys, checkpoint.lib_slot.into_inner());
                self.last_checkpoint = Some(checkpoint.clone());
                self.on_blocks_processed(
                    checkpoint,
                    &channel_update,
                    finalized,
                    pending_deposits,
                    deliveries,
                );
                self.send_live_config(deliveries)
            }
            Event::TurnNotification { notification } => {
                info!(
                    our_turn = notification.our_turn_to_write,
                    starting_slot = notification.starting_slot,
                    ends_at_slot = notification.ends_at_slot,
                    "Turn update"
                );

                deliveries.push(ChannelEventKind::Turn {
                    our_turn_to_write: notification.our_turn_to_write,
                    starting_slot: notification.starting_slot.map(Slot::from),
                });
                Ok(())
            }
            Event::Ready => {
                deliveries.push(ChannelEventKind::Ready);
                self.send_live_config(deliveries)
            }
        }
    }

    /// Queues the channel update one processed L1 block carries.
    fn on_blocks_processed(
        &self,
        checkpoint: SequencerCheckpoint,
        channel_update: &SdkChannelUpdate,
        finalized: Vec<FinalizedTx>,
        pending_deposits: Vec<DepositInfo>,
        deliveries: &mut Deliveries,
    ) {
        // An L1 block that carries nothing about this channel: it only advances the checkpoint.
        if matches!(&channel_update, SdkChannelUpdate::Extension { adopted } if adopted.is_empty())
            && finalized.is_empty()
            && pending_deposits.is_empty()
        {
            return;
        }
        let channel_id = self.channel_id;
        let entries = |txs: &mut dyn Iterator<Item = &ChannelUpdateTx>| {
            txs.flat_map(|tx| channel_entries(tx, channel_id)).collect()
        };
        let view = match &channel_update {
            SdkChannelUpdate::Extension { adopted } => {
                ViewChange::Extension(entries(&mut adopted.iter()))
            }
            SdkChannelUpdate::Conflict { orphaned, .. } => ViewChange::Conflict {
                canonical: entries(&mut channel_update.canonical_chain().into_iter().flatten()),
                orphaned: entries(&mut orphaned.iter()),
            },
        };

        let mut finalized_entries = Vec::new();
        let mut deposits = Vec::new();
        let mut withdrawals = Vec::new();
        let mut undecodable = Vec::new();
        let mut finalized_signers = Vec::new();
        let mut last: Option<L1Order> = None;
        for (slot, op) in finalized
            .into_iter()
            .flat_map(|item| item.ops.into_iter().map(move |op| (item.l1_slot, op)))
        {
            let slot = slot.into_inner();
            let at = L1Order {
                slot,
                index: last
                    .filter(|last| last.slot == slot)
                    .map_or(0, |last| last.index.saturating_add(1)),
            };
            last = Some(at);
            match op {
                FinalizedOp::Inscription(inscription) => {
                    let slot_start = self
                        .slot_clock
                        .as_ref()
                        .expect("the slot clock is read before an event finalizes anything")
                        .slot_start_ms(slot);
                    let mut entry = channel_entry(&inscription, Some(at), BTreeSet::new());
                    entry.final_slot_start = slot_start;
                    let signed = inscription
                        .signer
                        .and_then(|signer| Ed25519PublicKey::try_from(signer).ok())
                        .map(|signer| (inscription.this_msg, signer));
                    let empty =
                        <Inscription as AsRef<[u8]>>::as_ref(&inscription.payload).is_empty();
                    match (&entry.block, empty) {
                        (Some(_), _) => finalized_signers.extend(signed),
                        // Empty payload: a missed turn for the liveness
                        // fault. Signer-less entries are configs, via
                        // `FinalizedOp::Config`.
                        (None, true) => {}
                        (None, false) => undecodable.extend(signed),
                    }
                    finalized_entries.push(entry);
                }
                FinalizedOp::Deposit(deposit) => deposits.push((at, deposit)),
                FinalizedOp::Withdraw(withdraw) => {
                    withdrawals.push(withdraw);
                }
                // Neither carries a block or an
                // author the LEZ chain models.
                FinalizedOp::Config(_) | FinalizedOp::ChannelTransfer(_) => {}
            }
        }

        deliveries.push_update(
            ChannelUpdate {
                lib_slot: checkpoint.lib_slot,
                finalized_config: checkpoint.finalized_config,
                view,
                finalized: finalized_entries,
                deposits,
                pending_deposits,
                withdrawals,
                undecodable,
                finalized_signers,
            },
            checkpoint,
        );
    }

    /// Queues the channel config zone-sdk last read from the node.
    ///
    /// Sent on every live block, changed or not: what the config should become
    /// follows the chain, so consumers re-evaluate it as the chain moves. Skipped
    /// during cold-start backfill, which reads the config only once.
    fn send_live_config(&self, deliveries: &mut Deliveries) -> Result<()> {
        if !self.sequencer.is_ready() {
            return Ok(());
        }
        let Some(channel) = self
            .sequencer
            .subscribe_channel_view()
            .borrow()
            .channel
            .clone()
        else {
            return Ok(());
        };

        let config = LiveChannelConfig::try_from(&channel)?;
        deliveries.push(ChannelEventKind::Config(config));
        Ok(())
    }
}

impl PublishingChannel {
    /// Follows the channel until zone-sdk is ready, so callers can publish right away, feeding the
    /// configs it reports final to `config_index`. The events on the way are queued to
    /// `deliveries`, as the recipient may be waiting for this.
    pub async fn wait_until_ready(
        &mut self,
        config_index: &mut ConfigIndex,
        deliveries: &mut Deliveries,
    ) -> Result<()> {
        while !self.followed.sequencer.is_ready() {
            let event = self.followed.sequencer.next_event().await;
            self.followed.ensure_slot_clock(&event).await?;
            self.followed.on_event(event, config_index, deliveries)?;
        }
        Ok(())
    }

    pub async fn create_channel(
        &mut self,
        genesis: Block,
        keys: Vec<Ed25519PublicKey>,
        channel_params: ChannelParams,
        configuration_threshold: NonZero<u16>,
        transfer_threshold: NonZero<u16>,
    ) -> Result<Published> {
        let own_key = self.channel_signing_key.public_key();
        if keys.first() != Some(&own_key) {
            return Err(Error::ChannelCreationRequiresOurKey);
        }

        let key_count = keys.len();
        let keys = VerifiedChannelKeys::try_from(keys)
            .map_err(|err| Error::InvalidChannelKeyList(err.into()))?;

        let config_op = genesis_config_op(
            self.followed.channel_id,
            keys,
            &channel_params,
            configuration_threshold,
            transfer_threshold,
        )?;

        let inscription = block_inscription(&self.followed.node, &genesis).await?;
        // A config moves the config tip only, so the first block chains on the root.
        let inscribe_op = InscriptionOp {
            channel_id: self.followed.channel_id,
            inscription,
            parent: MsgId::root(),
            signer: own_key.into_unverified(),
        };
        let msg_id = inscribe_op.id();

        let funded = self
            .fund_ops([
                Op::ChannelConfig(config_op),
                Op::ChannelInscribe(inscribe_op),
            ])
            .await?;
        let mantle_tx = funded.funded_tx;

        let signature = self
            .channel_signing_key
            .sign_payload(mantle_tx.hash().as_signing_bytes().as_ref());

        let mut op_proofs = OpProofs::from([OpProof::ChannelMultiSigProof(genesis_config_proof())]);
        op_proofs
            .try_push(OpProof::Ed25519Sig(signature))
            .map_err(|err| Error::TooManyOperationProofs(err.into()))?;
        if let Some(transfer_proof) = funded.transfer_proof {
            op_proofs
                .try_push(transfer_proof)
                .map_err(|err| Error::TooManyOperationProofs(err.into()))?;
        }

        info!(
            accredited_keys = key_count,
            "Creating the channel, genesis block bundled"
        );

        let tx = SignedOps::from_parts(mantle_tx, op_proofs)?;
        self.submit_tx(tx, msg_id, MsgId::root())
    }

    pub async fn publish_block(
        &mut self,
        block: Block,
        withdrawals: Vec<WithdrawArg>,
        parent: Option<MsgId>,
    ) -> Result<Published> {
        let inscription = block_inscription(&self.followed.node, &block).await?;
        let data_byte_size = inscription.len();

        let published = if let Some(parent) = parent {
            if !withdrawals.is_empty() {
                return Err(Error::CannotPublishBlockOnParentWithWithdrawals);
            }

            let inscribe_op = self.inscription_op(inscription, parent);
            let msg_id = inscribe_op.id();
            let funded = self.fund_ops([Op::ChannelInscribe(inscribe_op)]).await?;

            self.sign_and_submit(funded.funded_tx, msg_id, parent, funded.transfer_proof)
        } else {
            let (result, checkpoint) = if withdrawals.is_empty() {
                self.followed
                    .sequencer
                    .handle()
                    .publish(inscription)
                    .await
                    .map_err(|err| Error::SubmitSignedTransactionFailed(err.into()))?
            } else {
                self.followed
                    .sequencer
                    .handle()
                    .publish_atomic_withdraw(inscription, withdrawals, WithdrawInputs::Auto)
                    .await
                    .map_err(|err| Error::PublishAtomicWithdrawFailed(err.into()))?
            };

            Ok(Published {
                outcome: PublishOutcome {
                    this_msg: result.tx.inscription().this_msg,
                    parent: result.tx.inscription().parent_msg,
                    released_notes: released_notes(&result.tx),
                    pinned_notes: Vec::new(),
                },
                checkpoint,
            })
        };
        if published.is_ok() {
            info!(
                block_id = block.header.block_id,
                size_bytes = data_byte_size,
                "Published block"
            );
        }
        published
    }

    pub async fn prepare_pin(
        &mut self,
        block: Block,
        parent: MsgId,
        notes: &[NoteId],
    ) -> Result<PreparedPin> {
        let inscription = block_inscription(&self.followed.node, &block).await?;
        let block_size = inscription.len();
        let inscribe_op = self.inscription_op(inscription, parent);
        let msg_id = inscribe_op.id();
        let transfer = self.deposit_pin_transfer(notes)?;
        let funded = self
            .fund_ops([
                Op::ChannelInscribe(inscribe_op),
                Op::ChannelTransfer(transfer),
            ])
            .await?;

        Ok(PreparedPin {
            tx: funded.funded_tx,
            msg_id,
            parent,
            fee_proof: funded.transfer_proof,
            block_id: block.header.block_id,
            block_size,
        })
    }

    pub fn publish_pin(
        &mut self,
        prepared: PreparedPin,
        signatures: Vec<IndexedSignature>,
    ) -> Result<Published> {
        let PreparedPin {
            tx,
            msg_id,
            parent,
            fee_proof,
            block_id,
            block_size,
        } = prepared;
        let signatures = IndexedSignatures::try_from_iter(signatures.into_iter().map(Into::into))
            .map_err(|err| Error::ChannelMultiSigProofAssemblyFailed(err.into()))?;
        let transfer_proof = OpProof::ChannelMultiSigProof(ChannelMultiSigProof::new(signatures));

        let published = self.sign_and_submit(
            tx,
            msg_id,
            parent,
            std::iter::once(transfer_proof).chain(fee_proof),
        );
        if published.is_ok() {
            info!(block_id, size_bytes = block_size, "Published block");
        }
        published
    }

    /// The channel's notes on the current L1 branch, finalized or not.
    pub fn channel_notes(&self) -> HashSet<NoteId> {
        let wallet = self.followed.sequencer.channel_wallet();
        wallet
            .finalized
            .into_iter()
            .chain(wallet.unfinalized)
            .map(|note| note.note_id)
            .collect()
    }

    pub async fn prepare_config(
        &mut self,
        keys: Vec<Ed25519PublicKey>,
        posting_timeframe: u32,
        posting_timeout: u32,
        configuration_threshold: NonZero<u16>,
        transfer_threshold: NonZero<u16>,
    ) -> Result<PreparedConfig> {
        let keys = VerifiedChannelKeys::try_from(keys)
            .map_err(|err| Error::InvalidChannelKeyList(err.into()))?;

        let prepared = self
            .followed
            .sequencer
            .handle()
            .prepare_channel_config(
                keys,
                SlotTimeframe::from(posting_timeframe),
                SlotTimeout::from(posting_timeout),
                configuration_threshold.get(),
                transfer_threshold.get(),
            )
            .await?;
        let accredited_keys = verified_keys(&prepared.accredited_keys)?;

        Ok(PreparedConfig::new(prepared, accredited_keys))
    }

    pub fn change_channel_config(
        &mut self,
        prepared: PreparedConfig,
        signatures: IndexedSignatures,
    ) -> Result<()> {
        self.followed
            .sequencer
            .handle()
            .submit_channel_config(prepared.into_inner(), signatures)?;

        Ok(())
    }

    /// Our blocks zone-sdk holds as published but not finalized yet, parents first.
    pub fn pending_blocks(&self) -> Vec<PendingBlock> {
        let Some(checkpoint) = self.followed.sequencer.checkpoint() else {
            return Vec::new();
        };
        checkpoint
            .pending_txs
            .iter()
            .flat_map(|(_, tx)| {
                let released_notes = withdrawn_notes(tx);
                let pinned_notes = pinned_notes(tx, self.followed.channel_id);
                channel_inscriptions(tx, self.followed.channel_id)
                    .into_iter()
                    .filter_map(move |inscription| {
                        Some(PendingBlock {
                            block: block_from_inscription(&inscription)?,
                            outcome: PublishOutcome {
                                this_msg: inscription.this_msg,
                                parent: inscription.parent_msg,
                                released_notes: released_notes.clone(),
                                pinned_notes: pinned_notes.clone(),
                            },
                        })
                    })
            })
            .collect()
    }

    pub fn check_is_our_turn(&self) -> bool {
        self.followed
            .sequencer
            .subscribe_turn_to_write()
            .borrow()
            .our_turn_to_write
    }

    #[cfg(feature = "test-utils")]
    pub async fn publish_raw_inscription(&mut self, data: Vec<u8>) -> Result<Published> {
        let inscription = checked_inscription(&self.followed.node, data).await?;

        let (result, checkpoint) = self
            .followed
            .sequencer
            .handle()
            .publish(inscription)
            .await
            .map_err(|err| Error::SubmitSignedTransactionFailed(err.into()))?;

        Ok(Published {
            outcome: PublishOutcome {
                this_msg: result.tx.inscription().this_msg,
                parent: result.tx.inscription().parent_msg,
                released_notes: released_notes(&result.tx),
                pinned_notes: Vec::new(),
            },
            checkpoint,
        })
    }

    fn submit_tx(
        &mut self,
        tx: SignedOps<
            logos_blockchain_zone_sdk::node_types::Unverified,
            logos_blockchain_zone_sdk::core::mantle::ledger::verification_mode::StandardMode,
        >,
        msg_id: MsgId,
        parent: MsgId,
    ) -> Result<Published> {
        let pinned_notes = pinned_notes(&tx, self.followed.channel_id);
        let (result, checkpoint) = self
            .followed
            .sequencer
            .handle()
            .submit_signed_tx(tx, msg_id)
            .map_err(|err| Error::SubmitSignedTransactionFailed(err.into()))?;

        Ok(Published {
            outcome: PublishOutcome {
                this_msg: result.tx.inscription().this_msg,
                parent,
                released_notes: released_notes(&result.tx),
                pinned_notes,
            },
            checkpoint,
        })
    }

    /// This node's inscription of `inscription` chained on `parent`.
    fn inscription_op(&self, inscription: Inscription, parent: MsgId) -> InscriptionOp {
        InscriptionOp {
            channel_id: self.followed.channel_id,
            inscription,
            parent,
            signer: self.channel_signing_key.public_key().into_unverified(),
        }
    }

    /// Signs the inscription leading `tx` and submits it with the proofs of
    /// the ops after it, in op order.
    fn sign_and_submit(
        &mut self,
        tx: Ops,
        msg_id: MsgId,
        parent: MsgId,
        proofs: impl IntoIterator<Item = OpProof>,
    ) -> Result<Published> {
        let signature = self
            .channel_signing_key
            .sign_payload(tx.hash().as_signing_bytes().as_ref());
        let mut op_proofs = OpProofs::from([OpProof::Ed25519Sig(signature)]);
        for proof in proofs {
            op_proofs
                .try_push(proof)
                .map_err(|err| Error::TooManyOperationProofs(err.into()))?;
        }

        let tx = SignedOps::from_parts(tx, op_proofs)?;
        self.submit_tx(tx, msg_id, parent)
    }

    /// A transfer spending each of `notes` and re-creating it unchanged, so the
    /// tx carrying it is valid only on a branch holding all of them.
    fn deposit_pin_transfer(&self, notes: &[NoteId]) -> Result<ChannelTransferOp> {
        let wallet = self.followed.sequencer.channel_wallet();
        let channel_notes: HashMap<NoteId, Note> = wallet
            .finalized
            .iter()
            .chain(&wallet.unfinalized)
            .map(|note| (note.note_id, Note::new(note.value, note.pk)))
            .collect();
        let outputs = notes
            .iter()
            .map(|id| {
                channel_notes
                    .get(id)
                    .copied()
                    .ok_or(Error::DepositNoteNotOnBranch(*id))
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(ChannelTransferOp {
            channel_id: self.followed.channel_id,
            inputs: Inputs::try_new(notes.to_vec())
                .map_err(|err| Error::DepositPinAssemblyFailed(anyhow!("{err:?}")))?,
            outputs: Outputs::try_new(outputs)
                .map_err(|err| Error::DepositPinAssemblyFailed(anyhow!("{err:?}")))?,
        })
    }

    /// Funds `ops` from the node's wallet, which appends a fee transfer (paid from
    /// `funding_pk`, change back to it) and returns its proof.
    ///
    /// A timed-out call can leave the node's wallet holding its funding-note
    /// reservation until `pending_note_expiry_blocks` releases it.
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "Helps to make returned future Send"
    )]
    async fn fund_ops(
        &mut self,
        ops: impl IntoIterator<Item = Op>,
    ) -> Result<WalletFundResponseBody> {
        let tx_builder = MantleTxBuilder::new()
            .extend_ops(ops)
            .map_err(|err| Error::TooManyOperationProofs(err.into()))?;

        self.followed
            .node
            .fund_tx(WalletFundRequestBody {
                tip: None,
                tx_builder,
                change_public_key: self.funding_pk,
                funding_public_keys: vec![self.funding_pk],
                max_tx_fee: GasCost::new(logos_blockchain_zone_sdk::core::mantle::Value::MAX),
                priority_fee_percent: self.priority_fee_percent,
            })
            .await
            .context("Failed to fund channel transaction")
            .map_err(Error::NodeRequestFailed)
    }
}

/// The config op that creates `channel_id` with `keys` as its founding committee.
pub(super) fn genesis_config_op(
    channel_id: ChannelId,
    keys: VerifiedChannelKeys,
    channel_params: &ChannelParams,
    configuration_threshold: NonZero<u16>,
    transfer_threshold: NonZero<u16>,
) -> Result<ChannelConfigOp> {
    ChannelConfigOp::new(
        channel_id,
        // The channel does not exist yet, so the config lineage starts here.
        MsgId::root(),
        keys,
        SlotTimeframe::from(channel_params.posting_timeframe),
        SlotTimeout::from(channel_params.posting_timeout),
        configuration_threshold,
        transfer_threshold,
    )
    .map_err(|err| Error::InvalidChannelConfig(err.into()))
}

/// The proof a channel-creating config op carries. No key is accredited before
/// creation, so Bedrock verifies against a threshold of zero and rejects the
/// whole creation tx over a proof holding any signature.
pub(super) const fn genesis_config_proof() -> ChannelMultiSigProof {
    ChannelMultiSigProof::empty()
}

/// Funding from `funding_pk`, with withdraw change going back to it.
const fn funding_config(funding_pk: ZkPublicKey, priority_fee_percent: u64) -> FundingConfig {
    FundingConfig {
        funding_pk,
        change_pk: None,
        max_tx_fee: GasCost::new(logos_blockchain_zone_sdk::core::mantle::Value::MAX),
        priority_fee_percent,
    }
}

/// `data` as an inscription, if it fits what an operation may carry in the era
/// of the node's current slot.
async fn checked_inscription(
    node: &TimeoutNode<NodeHttpClient>,
    data: Vec<u8>,
) -> Result<Inscription> {
    let max_op_data_size = node
        .limits()
        .await
        .context("Failed to fetch the node's limits")
        .map_err(Error::NodeRequestFailed)?
        .max_op_data_size;
    if u32::try_from(data.len()).map_or(true, |len| len > max_op_data_size) {
        return Err(Error::InscriptionTooLarge);
    }
    Ok(Inscription::new_unchecked(data))
}

/// Channel notes the withdraws in `tx` release.
fn withdrawn_notes(tx: &SignedOps<Unverified, StandardMode>) -> Vec<NoteId> {
    tx.op_refs_iter()
        .filter_map(|op| {
            if let OpRef::ChannelWithdraw(withdraw) = op {
                Some(withdraw.inputs.iter().copied())
            } else {
                None
            }
        })
        .flatten()
        .collect()
}

/// The channel notes `tx` spends to pin deposits, empty unless zone-sdk classifies it as a pin
/// bundle: one inscribe and one channel transfer on our channel, at most one transfer, nothing
/// else.
pub(super) fn pinned_notes(
    tx: &SignedOps<Unverified, StandardMode>,
    channel_id: ChannelId,
) -> Vec<NoteId> {
    let (mut inscribes, mut transfers, mut channel_transfers) = (0_usize, 0_usize, Vec::new());
    for op in tx.op_refs_iter() {
        if let OpRef::ChannelInscribe(inscribe) = op
            && inscribe.channel_id == channel_id
        {
            inscribes = inscribes.saturating_add(1);
        } else if let OpRef::ChannelTransfer(transfer) = op
            && transfer.channel_id == channel_id
        {
            channel_transfers.push(transfer);
        } else if matches!(op, OpRef::Transfer(_)) {
            transfers = transfers.saturating_add(1);
        } else {
            return Vec::new();
        }
    }
    match channel_transfers.as_slice() {
        [transfer] if inscribes == 1 && transfers <= 1 => transfer.inputs.iter().copied().collect(),
        _ => Vec::new(),
    }
}

/// `block` as the bytes of an inscription.
async fn block_inscription(
    node: &TimeoutNode<NodeHttpClient>,
    block: &Block,
) -> Result<Inscription> {
    let data = borsh::to_vec(block).map_err(Error::BlockEncodingFailed)?;
    checked_inscription(node, data).await
}

/// The name of the span `event` is handled in, which roots the trace of what it
/// sets off.
pub const fn span_name(event: &Event) -> &'static str {
    match event {
        Event::BlocksProcessed { .. } => "bedrock.blocks_processed",
        Event::TurnNotification { .. } => "bedrock.turn_notification",
        Event::Ready => "bedrock.ready",
    }
}

/// Whether `checkpoint` records messages published to or observed on the channel.
fn has_channel_activity(checkpoint: &SequencerCheckpoint) -> bool {
    checkpoint.last_msg_id != MsgId::root() || !checkpoint.pending_txs.is_empty()
}

/// A message-lineage entry, with its block when the payload decodes to one, final at `final_at` or
/// in the view when `None`.
fn channel_entry(
    inscription: &InscriptionInfo,
    final_at: Option<L1Order>,
    pinned_notes: BTreeSet<[u8; 32]>,
) -> ChannelEntry {
    let block = if <Inscription as AsRef<[u8]>>::as_ref(&inscription.payload).is_empty() {
        None
    } else {
        block_from_inscription(inscription)
    };
    ChannelEntry {
        msg: inscription.this_msg,
        parent: inscription.parent_msg,
        block,
        finally_absent_keys: BTreeSet::new(),
        final_slot: final_at.map(|at| at.slot),
        final_index: final_at.map(|at| at.index),
        final_slot_start: None,
        pinned_notes,
    }
}

/// The entry of a pin bundle, which spends `consumed_notes` in the same L1 tx.
pub(super) fn pin_entry(inscription: &InscriptionInfo, consumed_notes: &Inputs) -> ChannelEntry {
    channel_entry(
        inscription,
        None,
        consumed_notes.iter().map(note_key).collect(),
    )
}

/// Every message-lineage entry a channel tx carries, in op order.
///
/// A config op is on the config lineage, not this one, so it is skipped.
pub(super) fn channel_entries(tx: &ChannelUpdateTx, channel_id: ChannelId) -> Vec<ChannelEntry> {
    match tx {
        ChannelUpdateTx::Inscription(info) => vec![channel_entry(info, None, BTreeSet::new())],
        ChannelUpdateTx::AtomicWithdraw(bundle) => {
            vec![channel_entry(&bundle.inscription, None, BTreeSet::new())]
        }
        ChannelUpdateTx::PinDeposit(bundle) => {
            vec![pin_entry(&bundle.inscription, &bundle.consumed_notes)]
        }
        ChannelUpdateTx::Config(_) => Vec::new(),
        ChannelUpdateTx::Custom(signed_tx) => {
            logos_blockchain_zone_sdk::sequencer::channel_inscriptions(signed_tx, channel_id)
                .iter()
                .map(|info| channel_entry(info, None, BTreeSet::new()))
                .collect()
        }
    }
}
