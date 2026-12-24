use std::{collections::HashMap, num::NonZero, time::Duration};

use common::{
    HashType,
    block::{Block, HashableBlockData},
};
use era_core::{CURRENT_ERA, EraId};
use era_host::{PastEras, test_utils::current_era_as_past};
use kameo::{
    Actor,
    actor::{ActorRef, Spawn as _},
    error::SendError,
    message::{Context, Message},
    request::PendingReply,
};
use logos_blockchain_zone_sdk::{
    Slot,
    core::{
        era::ForkDigest,
        mantle::{
            SignedOps,
            channel::Channels,
            ledger::{VerifiableOperation as _, verification_mode::StandardMode},
            ops::{
                Op, OpProof, SignedOperation,
                channel::{
                    ChannelId, MsgId, VerifiedChannelKeys,
                    config::ChannelConfigValidationContext,
                    inscribe::{Inscription, InscriptionOp},
                },
            },
            transactions::{
                MantleTxBuilder, OpProofs,
                hash::{TxHash, TxHashView},
                states::Unverified,
            },
        },
    },
    key_management_system_service::keys::{Ed25519Key, ZkPublicKey},
    node_types::HeaderId,
    sequencer::{ChannelUpdateTx, SequencerCheckpoint},
};
use sequencer_storage_actor::mock::MockStorageActor;
use tokio::sync::mpsc;

use super::{
    Args, BedrockActor, BlockSummary, NodeReader,
    channel::{
        self, channel_entries, genesis_config_op, genesis_config_proof, pin_entry, pinned_notes,
    },
    delivery::Deliveries,
    keep_newest_block_summaries,
};
use crate::{
    Result,
    error::Error,
    protocol::{
        ChannelEvent, ChannelEventFailed, ChannelEventHandled, ChannelEventKind, ChannelParams,
        ChannelUpdate, FollowChannel, PublishBlock, PublishOutcome, ViewChange,
    },
};

type TestBedrockActor = BedrockActor<MockStorageActor>;

/// Turns the followed channel into a publishing one, without waiting for zone-sdk to be ready.
struct StartPublishing;

impl Message<StartPublishing> for TestBedrockActor {
    type Reply = ();

    async fn handle(&mut self, _msg: StartPublishing, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(channel::Channel::Followed(followed)) = self.channel.take() else {
            panic!("the channel is followed");
        };
        self.channel = Some(channel::Channel::Publishing(followed.into_publishing(
            channel::PublishConfig {
                channel_signing_key: Ed25519Key::from_bytes(&[7; 32]),
                funding_pk: ZkPublicKey::zero(),
                priority_fee_percent: 0,
                resubmit_interval: Duration::from_secs(5),
                stale_refund_slots: 0,
            },
        )));
    }
}

/// Queues an empty update for the follower, as if zone-sdk reported one.
struct QueueUpdate;

impl Message<QueueUpdate> for TestBedrockActor {
    type Reply = ();

    async fn handle(&mut self, _msg: QueueUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        push_empty_update(&mut self.deliveries);
    }
}

/// A follower that replies the same to every event.
#[derive(Actor)]
struct ReplyingFollower(ChannelEventHandled);

impl Message<ChannelEvent> for ReplyingFollower {
    type Reply = std::result::Result<ChannelEventHandled, ChannelEventFailed>;

    async fn handle(
        &mut self,
        _msg: ChannelEvent,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.0)
    }
}

/// A follower that, asked an update, puts a publish in the Bedrock actor's mailbox before it
/// replies, and hands the publish's pending reply to the test.
#[derive(Actor)]
struct PublishingFollower {
    bedrock: ActorRef<TestBedrockActor>,
    channel_id: ChannelId,
    publishes: mpsc::UnboundedSender<PendingReply<PublishBlock, Result<PublishOutcome>>>,
}

impl Message<ChannelEvent> for PublishingFollower {
    type Reply = std::result::Result<ChannelEventHandled, ChannelEventFailed>;

    async fn handle(
        &mut self,
        msg: ChannelEvent,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !matches!(msg.event, ChannelEventKind::Update(_)) {
            return Ok(ChannelEventHandled::Stored);
        }
        let publish = self
            .bedrock
            .ask(PublishBlock {
                channel_id: self.channel_id,
                block: common::test_utils::produce_dummy_block(1, None, vec![]),
                withdrawals: Vec::new(),
                parent: None,
            })
            .enqueue()
            .await
            .expect("the Bedrock actor is running");
        self.publishes.send(publish).expect("the test is listening");
        Ok(ChannelEventHandled::Stored)
    }
}

/// Queues an update carrying nothing, with a checkpoint.
fn push_empty_update(deliveries: &mut Deliveries) {
    let update = ChannelUpdate {
        lib_slot: Slot::from(0),
        finalized_config: MsgId::root(),
        view: ViewChange::Extension(Vec::new()),
        finalized: Vec::new(),
        deposits: Vec::new(),
        pending_deposits: Vec::new(),
        withdrawals: Vec::new(),
        undecodable: Vec::new(),
        finalized_signers: Vec::new(),
    };
    let checkpoint = SequencerCheckpoint {
        last_msg_id: MsgId::root(),
        pending_txs: Vec::new(),
        lib: HeaderId::from([0; 32]),
        lib_slot: Slot::from(0),
        channel_notes: Vec::new(),
        finalized_config: MsgId::root(),
        funding: Vec::new(),
    };
    deliveries.push_update(update, checkpoint);
}

/// A tx wrapping `block` in one inscribe op on `channel`.
fn inscribing_tx(channel: ChannelId, block: &Block) -> SignedOps<Unverified, StandardMode> {
    inscribing_payload_tx(channel, borsh::to_vec(block).expect("serialize"))
}

/// A tx wrapping `payload` in one inscribe op on `channel`.
fn inscribing_payload_tx(
    channel: ChannelId,
    payload: Vec<u8>,
) -> SignedOps<Unverified, StandardMode> {
    let inscription = Inscription::new_unchecked(payload);
    let signer = Ed25519Key::generate(&mut rand::rngs::OsRng);
    let op = Op::ChannelInscribe(InscriptionOp {
        channel_id: channel,
        inscription,
        parent: MsgId::root(),
        signer: signer.public_key().into_unverified(),
    });
    let raw = MantleTxBuilder::new()
        .extend_ops([op])
        .expect("ops fit")
        .build(ForkDigest::new([0; 32]))
        .expect("tx builds");
    // Extraction never checks the proof, only that there is one per op.
    let proof = OpProof::Ed25519Sig(signer.sign_payload(&[0; 32]));
    SignedOps::from_parts(raw, OpProofs::from([proof])).expect("one proof per op")
}

#[test]
fn a_custom_tx_yields_its_block() {
    let channel = ChannelId::from([1; 32]);
    let block = HashableBlockData {
        receipts: Vec::new(),
        block_id: 7,
        prev_block_hash: HashType([0; 32]),
        timestamp: 700,
        transactions: Vec::new(),
    }
    .into_pending_block();

    let custom = ChannelUpdateTx::Custom(inscribing_tx(channel, &block));
    let entries = channel_entries(&custom, channel, &PastEras::default());

    assert_eq!(entries.len(), 1, "the Custom tx carries one entry");
    let carried = entries[0]
        .block
        .as_ref()
        .expect("the entry carries a block");
    assert_eq!(carried.block_id(), 7);
    assert_eq!(carried.hash(), block.header.hash);
}

/// `block` encoded as if it were of `era`.
fn encoded_as_era(block: &Block, era: EraId) -> Vec<u8> {
    let mut bytes = borsh::to_vec(block).expect("serialize");
    bytes[..EraId::ENCODED_LEN].copy_from_slice(&era.to_le_bytes());
    bytes
}

#[test]
fn a_newer_era_inscription_carries_no_block() {
    let channel = ChannelId::from([1; 32]);
    let block = common::test_utils::produce_dummy_block(1, None, vec![]);
    let payload = encoded_as_era(&block, EraId(CURRENT_ERA.0 + 1));

    let custom = ChannelUpdateTx::Custom(inscribing_payload_tx(channel, payload));
    let entries = channel_entries(&custom, channel, &PastEras::default());

    assert_eq!(entries.len(), 1);
    assert!(entries[0].block.is_none());
}

#[test]
fn a_past_era_inscription_carries_the_block_its_library_reads() {
    let channel = ChannelId::from([1; 32]);
    let block = common::test_utils::produce_dummy_block(7, None, vec![]);

    let custom = ChannelUpdateTx::Custom(inscribing_tx(channel, &block));
    let entries = channel_entries(&custom, channel, current_era_as_past());

    assert_eq!(entries.len(), 1);
    let carried = entries[0].block.as_ref().expect("the block is read");
    assert!(carried.as_current().is_none(), "the block is of a past era");
    assert_eq!(carried.block_id(), 7);
    assert_eq!(carried.hash(), block.header.hash);
}

#[test]
fn junk_named_after_a_past_era_carries_no_block() {
    let channel = ChannelId::from([1; 32]);
    let mut payload = CURRENT_ERA.to_le_bytes().to_vec();
    payload.extend(b"not a block");

    let custom = ChannelUpdateTx::Custom(inscribing_payload_tx(channel, payload));
    let entries = channel_entries(&custom, channel, current_era_as_past());

    assert_eq!(entries.len(), 1);
    assert!(entries[0].block.is_none());
}

/// A restart from the checkpoint of an update the follower did not store would skip that update.
#[tokio::test]
async fn an_update_the_follower_did_not_store_leaves_no_checkpoint() {
    let channel_id = ChannelId::from([1; 32]);
    for (handled, is_checkpoint_stored) in [
        (ChannelEventHandled::NotStored, false),
        (ChannelEventHandled::Stored, true),
    ] {
        let follower = ReplyingFollower::spawn(ReplyingFollower(handled));
        let mut deliveries = Deliveries::new(channel_id, Some(follower.reply_recipient()));
        push_empty_update(&mut deliveries);
        assert!(deliveries.start_next());

        let checkpoint = deliveries.delivered().await.expect("the follower replies");

        assert_eq!(checkpoint.is_some(), is_checkpoint_stored, "{handled:?}");
        deliveries
            .check_not_moved()
            .expect("the follower applied the update either way");
    }
}

/// A distinct channel note id per `seed`.
fn channel_note(seed: u8) -> logos_blockchain_zone_sdk::core::mantle::ledger::NoteId {
    logos_blockchain_zone_sdk::core::mantle::ledger::Utxo::new(
        [seed; 32],
        0,
        logos_blockchain_zone_sdk::core::mantle::Note::new(1, ZkPublicKey::zero()),
    )
    .id()
}

/// A tx carrying `ops`, with a stand-in proof of the right kind per op.
fn tx_of(ops: Vec<Op>) -> SignedOps<Unverified, StandardMode> {
    let signer = Ed25519Key::generate(&mut rand::rngs::OsRng);
    let proofs: Vec<OpProof> = ops
        .iter()
        .map(|op| {
            if matches!(op, Op::ChannelTransfer(_) | Op::ChannelWithdraw(_)) {
                OpProof::ChannelMultiSigProof(
                    logos_blockchain_zone_sdk::core::proofs::channel_multi_sig_proof::ChannelMultiSigProof::empty(),
                )
            } else if matches!(op, Op::Transfer(_)) {
                OpProof::ZkSig(
                    logos_blockchain_zone_sdk::key_management_system_service::keys::ZkSignature::from(
                        [0; 128],
                    ),
                )
            } else {
                OpProof::Ed25519Sig(signer.sign_payload(&[0; 32]))
            }
        })
        .collect();
    let raw = MantleTxBuilder::new()
        .extend_ops(ops)
        .expect("ops fit")
        .build(ForkDigest::new([0; 32]))
        .expect("tx builds");
    SignedOps::from_parts(raw, OpProofs::try_from_iter(proofs).expect("proofs fit"))
        .expect("one proof per op")
}

fn inscribe_op(channel: ChannelId) -> Op {
    Op::ChannelInscribe(InscriptionOp {
        channel_id: channel,
        inscription: Inscription::new_unchecked(vec![1]),
        parent: MsgId::root(),
        signer: Ed25519Key::generate(&mut rand::rngs::OsRng)
            .public_key()
            .into_unverified(),
    })
}

/// A fee transfer, as funding adds to a pin.
fn fee_op() -> Op {
    use logos_blockchain_zone_sdk::core::mantle::ledger::{Inputs, Outputs};
    Op::Transfer(
        logos_blockchain_zone_sdk::core::mantle::ops::transfer::TransferOp::new(
            Inputs::try_new(vec![channel_note(9)]).expect("notes fit"),
            Outputs::empty(),
        ),
    )
}

fn transfer_op(
    channel: ChannelId,
    notes: &[logos_blockchain_zone_sdk::core::mantle::ledger::NoteId],
) -> Op {
    use logos_blockchain_zone_sdk::core::mantle::ledger::{Inputs, Outputs};
    Op::ChannelTransfer(
        logos_blockchain_zone_sdk::core::mantle::ops::channel::channel_transfer::ChannelTransferOp {
            channel_id: channel,
            inputs: Inputs::try_new(notes.to_vec()).expect("notes fit"),
            outputs: Outputs::empty(),
        },
    )
}

#[test]
fn a_pin_bundle_entry_carries_the_notes_it_spends() {
    let notes = [channel_note(1), channel_note(2)];
    let inscription = logos_blockchain_zone_sdk::sequencer::InscriptionInfo {
        tx_hash: TxHash::from([3; 32]),
        parent_msg: MsgId::root(),
        this_msg: MsgId::from([4; 32]),
        payload: Inscription::new_unchecked(vec![1]),
        signer: None,
    };
    let consumed = logos_blockchain_zone_sdk::core::mantle::ledger::Inputs::try_new(notes.to_vec())
        .expect("notes fit");

    let entry = pin_entry(&inscription, &consumed, &PastEras::default());

    assert_eq!(
        entry.pinned_notes,
        notes.iter().map(chain_state::note_key).collect()
    );
}

#[test]
fn only_a_pin_bundle_entry_carries_pinned_notes() {
    let channel = ChannelId::from([1; 32]);
    let block = HashableBlockData {
        receipts: Vec::new(),
        block_id: 7,
        prev_block_hash: HashType([0; 32]),
        timestamp: 700,
        transactions: Vec::new(),
    }
    .into_pending_block();
    let custom = ChannelUpdateTx::Custom(tx_of(vec![
        inscribe_op(channel),
        transfer_op(channel, &[channel_note(1)]),
    ]));
    let inscription = ChannelUpdateTx::Custom(inscribing_tx(channel, &block));

    for tx in [custom, inscription] {
        assert!(
            channel_entries(&tx, channel, &PastEras::default())
                .iter()
                .all(|entry| entry.pinned_notes.is_empty())
        );
    }
}

#[test]
fn our_pin_tx_reports_the_notes_its_channel_transfer_spends() {
    let channel = ChannelId::from([1; 32]);
    let notes = [channel_note(1), channel_note(2)];

    let pin = tx_of(vec![inscribe_op(channel), transfer_op(channel, &notes)]);
    let other_channel = tx_of(vec![
        inscribe_op(channel),
        transfer_op(ChannelId::from([2; 32]), &notes),
    ]);
    let withdraws = tx_of(vec![
        inscribe_op(channel),
        transfer_op(channel, &notes),
        Op::ChannelWithdraw(
            logos_blockchain_zone_sdk::core::mantle::ops::channel::withdraw::ChannelWithdrawOp {
                channel_id: channel,
                inputs: logos_blockchain_zone_sdk::core::mantle::ledger::Inputs::try_new(vec![
                    channel_note(3),
                ])
                .expect("notes fit"),
            },
        ),
    ]);

    assert_eq!(pinned_notes(&pin, channel), notes.to_vec());
    let funded = tx_of(vec![
        inscribe_op(channel),
        transfer_op(channel, &notes),
        fee_op(),
    ]);
    assert_eq!(pinned_notes(&funded, channel), notes.to_vec());
    assert!(pinned_notes(&other_channel, channel).is_empty());
    assert!(
        pinned_notes(&withdraws, channel).is_empty(),
        "zone-sdk reports a bundle that withdraws as an atomic withdraw, not a pin"
    );
    assert!(pinned_notes(&tx_of(vec![inscribe_op(channel)]), channel).is_empty());
    for not_a_pin in [
        vec![
            inscribe_op(channel),
            inscribe_op(channel),
            transfer_op(channel, &notes),
        ],
        vec![
            inscribe_op(channel),
            transfer_op(channel, &notes[..1]),
            transfer_op(channel, &notes[1..]),
        ],
        vec![
            inscribe_op(channel),
            transfer_op(channel, &notes),
            inscribe_op(ChannelId::from([2; 32])),
        ],
        vec![
            inscribe_op(channel),
            transfer_op(channel, &notes),
            fee_op(),
            fee_op(),
        ],
    ] {
        assert!(
            pinned_notes(&tx_of(not_a_pin), channel).is_empty(),
            "zone-sdk does not classify this shape as a pin"
        );
    }
}

#[test]
fn a_config_tx_yields_nothing() {
    let channel = ChannelId::from([1; 32]);
    let raw = MantleTxBuilder::new()
        .build(ForkDigest::new([0; 32]))
        .expect("tx builds");
    let config = ChannelUpdateTx::Config(
        SignedOps::from_parts(raw, OpProofs::empty()).expect("no ops, no proofs"),
    );
    assert!(channel_entries(&config, channel, &PastEras::default()).is_empty());
}

/// Bedrock verifies a channel-creating config op against a threshold of zero,
/// so the op we build must pass with the proof we pair it with. A proof holding
/// even our own signature sinks the whole creation tx, and with it the channel.
#[test]
fn the_genesis_config_op_and_its_proof_pass_bedrock_verification() {
    let keys = VerifiedChannelKeys::from(Ed25519Key::generate(&mut rand::rngs::OsRng).public_key());
    let op = genesis_config_op(
        ChannelId::from([1; 32]),
        keys,
        &ChannelParams {
            minimum_sequencer_stake: 0,
            posting_timeframe: 10,
            posting_timeout: 20,
            max_block_size: 1 << 20,
            finality_depth: 5,
        },
        NonZero::<u16>::MIN,
        NonZero::<u16>::MIN,
    )
    .expect("a one-key channel with thresholds of one is valid");
    let tx_hash_view = TxHashView::new(TxHash::from([7; 32]));

    let signed = SignedOperation::<_, Unverified, StandardMode>::new(op, genesis_config_proof())
        .into_preverified(&())
        .expect("the config is well formed");

    signed
        .verify(&ChannelConfigValidationContext {
            // An empty ledger: the channel this op creates does not exist yet.
            channels: &Channels::new(),
            tx_hash_view: &tx_hash_view,
        })
        .expect("Bedrock accepts the channel-creating config op");
}

#[test]
fn a_full_cache_keeps_the_newest_block_summaries_by_slot() {
    let summary = |n: u64, slot: u64| {
        let mut id = [0_u8; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        BlockSummary {
            id: HeaderId::from(id),
            parent: HeaderId::from([0; 32]),
            slot,
            inscription_msgs: Vec::new(),
            config_keys: Vec::new(),
        }
    };
    let capacity = u64::try_from(NodeReader::CACHE_CAPACITY).unwrap();
    let cutoff = capacity.saturating_sub(u64::try_from(NodeReader::CACHE_KEPT).unwrap());
    // One block per slot, plus a fork block at the cutoff slot.
    let mut cache: HashMap<_, _> = (0..capacity)
        .map(|slot| summary(slot, slot))
        .chain([summary(capacity, cutoff)])
        .map(|block_summary| (block_summary.id, block_summary))
        .collect();

    keep_newest_block_summaries(&mut cache);

    assert_eq!(
        cache.len(),
        NodeReader::CACHE_KEPT.saturating_add(1),
        "the newest summaries and the fork block at the cutoff slot should be kept"
    );
    assert!(
        cache
            .values()
            .all(|block_summary| block_summary.slot >= cutoff)
    );
}

/// The follower publishes only after it replied to the update, so the publish must not be refused
/// for that update, even when the reply and the publish reach the Bedrock actor together.
#[tokio::test]
async fn a_publish_sent_after_applying_an_update_is_not_refused_for_it() {
    let channel_id = ChannelId::from([1; 32]);
    // Nothing listens there, so a publish that is not refused fails reaching the node.
    let bedrock = TestBedrockActor::spawn(Args {
        node_url: "http://127.0.0.1:1".parse().expect("a valid URL"),
        basic_auth: None,
        channel_id,
        backfill_batch_slots: NonZero::new(100).expect("not zero"),
        past_eras: PastEras::default(),
        storage_ref: MockStorageActor::spawn(MockStorageActor::new()),
    });
    let (publishes_tx, mut publishes) = mpsc::unbounded_channel();
    let follower = PublishingFollower::spawn(PublishingFollower {
        bedrock: bedrock.clone(),
        channel_id,
        publishes: publishes_tx,
    });
    bedrock
        .ask(FollowChannel {
            channel_id,
            recipient: follower.reply_recipient(),
        })
        .await
        .expect("the channel is followed");
    bedrock
        .ask(StartPublishing)
        .await
        .expect("the channel publishes");

    // Which of two ready inputs an unbiased select takes is random, so a single round could pass
    // by luck.
    for _ in 0..16 {
        bedrock
            .ask(QueueUpdate)
            .await
            .expect("the update is queued");
        let publish = publishes
            .recv()
            .await
            .expect("the follower publishes on every update");
        let err = publish.await.expect_err("the node is unreachable");
        assert!(
            matches!(err, SendError::HandlerError(Error::NodeRequestFailed(_))),
            "the publish must pass the moved check and only fail reaching the node, got {err:?}"
        );
    }
}
