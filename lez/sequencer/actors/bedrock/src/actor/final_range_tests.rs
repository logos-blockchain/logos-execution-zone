//! Final slot ranges read from a Bedrock node on localhost that lacks some of its block bodies.
//!
//! The node leaves such blocks out of a range without an error, so a key accredited again in one
//! can look removed. No gap may turn into a verdict that releases the key's stake.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    num::NonZero,
    path::Path,
    sync::{Arc, Mutex},
};

use kameo::actor::{ActorRef, Spawn as _};
use logos_blockchain_zone_sdk::{
    common_http_client::{ApiBlock, ApiHeader},
    core::{
        block::{UncleHeaders, body_root},
        header::{Header, HeaderId},
        mantle::{
            SignedOps,
            channel::{SlotTimeframe, SlotTimeout},
            ledger::verification_mode::StandardMode,
            ops::{
                Op, OpProof,
                channel::{
                    MsgId,
                    config::ChannelConfigOp,
                    inscribe::{Inscription, InscriptionOp},
                },
            },
            transactions::{states::Unverified, tx_list::ops::Ops},
        },
        proofs::{channel_multi_sig_proof::ChannelMultiSigProof, leader_proof::Groth16LeaderProof},
    },
    key_management_system_service::keys::Ed25519Key,
};
use sequencer_storage_actor::{
    MigrationStep, Schema, StorageActor, StoredType,
    protocol::{Get, Store},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

use super::{
    Args, BedrockActor, BlockSummary, ConfigIndex, NodeReader, TimeoutNode, finality,
    finality::{Below, BlockPoint, L1Reader as _},
    node::NodeBackend,
};
use crate::{
    Result, Url,
    error::Error,
    protocol::{ChannelId, FilterFinallyAbsent, InscribedBlock, L1Position, SequencerKey},
    storage::{
        FinalConfigs, SCHEMA,
        final_configs::{DropV1, DropV2, v1},
    },
};

const CHANNEL: [u8; 32] = [0x5a; 32];
const DEPTH: u64 = 3;
const LEAVING: [u8; 32] = [0x46; 32];
const STAYING: [u8; 32] = [0x47; 32];

type Bedrock = BedrockActor<StorageActor>;

/// A node's final chain and what it has lost of it. The first block is genesis, which no node
/// serves.
#[derive(Default)]
struct L1 {
    blocks: Vec<ApiBlock>,
    /// The channel's last config.
    config: Option<MsgId>,
    /// Blocks left out of slot ranges.
    left_out: HashSet<HeaderId>,
    /// Blocks not served by id either.
    lost: HashSet<HeaderId>,
    /// Blocks served in ranges besides those of the chain, e.g. of an abandoned branch.
    stale: Vec<ApiBlock>,
    /// Answers by id that are not the block with that id.
    forged: HashMap<HeaderId, ApiBlock>,
    /// The LIB's place in `blocks`, the last one when `None`.
    lib: Option<usize>,
    /// Range reads answered.
    ranges: usize,
}

type SharedL1 = Arc<Mutex<L1>>;

/// What the actor keeps between verdicts.
struct Judge {
    node: TimeoutNode<NodeBackend>,
    block_summary_cache: HashMap<HeaderId, BlockSummary>,
    config_index: ConfigIndex,
}

impl L1 {
    /// A block `gap` slots after the last, configuring the channel for `keys` when given.
    fn block(&mut self, gap: u64, keys: Option<&[[u8; 32]]>) -> HeaderId {
        let config = keys.map(|keys| self.config(keys));
        let (parent, slot) = self.blocks.last().map_or_else(
            || (HeaderId::from([0; 32]), 0),
            |last| {
                (
                    last.header.id,
                    last.header.slot.into_inner().saturating_add(gap),
                )
            },
        );
        let transactions = config.into_iter().chain([inscription(slot)]).collect();
        let block = sealed(parent, slot, transactions);
        let id = block.header.id;
        self.blocks.push(block);
        id
    }

    fn config(&mut self, keys: &[[u8; 32]]) -> SignedOps<Unverified, StandardMode> {
        let keys: Vec<_> = keys
            .iter()
            .map(|key| Ed25519Key::from_bytes(key).public_key())
            .collect();
        let op = ChannelConfigOp::new(
            ChannelId::from(CHANNEL),
            self.config.unwrap_or_else(MsgId::root),
            keys.try_into().expect("a channel has keys"),
            SlotTimeframe::from(300_u32),
            SlotTimeout::from(25_u32),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .expect("a valid config");
        self.config = Some(op.id());
        let proof = OpProof::ChannelMultiSigProof(ChannelMultiSigProof::empty());
        SignedOps::from_parts(Ops::new(None, [Op::ChannelConfig(op)]), [proof].into()).unwrap()
    }

    fn slot_of(&self, id: HeaderId) -> u64 {
        let block = self.blocks.iter().find(|block| block.header.id == id);
        block.unwrap().header.slot.into_inner()
    }

    fn last_slot(&self) -> u64 {
        self.blocks.last().unwrap().header.slot.into_inner()
    }

    /// The node's answer to a GET, `None` for a 404.
    fn answer(&mut self, path: &str) -> Option<serde_json::Value> {
        if path == "/cryptarchia/info" {
            let tip = &self.blocks.last()?.header;
            let lib = self.lib.map_or(tip, |lib| &self.blocks[lib].header);
            return Some(serde_json::json!({
                "cryptarchia_info": {
                    "lib": lib.id, "lib_slot": lib.slot, "tip": tip.id, "slot": tip.slot,
                    "height": self.blocks.len(), "state": "Online",
                },
                "phase": "Following",
            }));
        }
        if let Some(query) = path.strip_prefix("/cryptarchia/blocks?") {
            let bound = |name: &str| {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix(name)?.parse::<u64>().ok())
            };
            let range = bound("slot_from=")?..=bound("slot_to=")?;
            self.ranges = self.ranges.saturating_add(1);
            let mut blocks: Vec<_> = self
                .blocks
                .iter()
                .skip(1)
                .filter(|block| !self.left_out.contains(&block.header.id))
                .chain(&self.stale)
                .filter(|block| range.contains(&block.header.slot.into_inner()))
                .collect();
            blocks.sort_by_key(|block| block.header.slot);
            return Some(blocks.into_iter().map(json).collect());
        }
        let id = path.strip_prefix("/cryptarchia/blocks/")?;
        let forged = self.forged.iter().find(|(of, _)| of.to_string() == id);
        if let Some((_, block)) = forged {
            return Some(json(block));
        }
        self.blocks
            .iter()
            .skip(1)
            .filter(|block| !self.lost.contains(&block.header.id))
            .find(|block| block.header.id.to_string() == id)
            .map(json)
    }
}

impl Judge {
    async fn new(l1: &SharedL1) -> Self {
        Self {
            node: serve(l1).await,
            block_summary_cache: HashMap::new(),
            config_index: ConfigIndex::empty(),
        }
    }

    fn reader(&mut self) -> NodeReader<'_> {
        NodeReader {
            node: &self.node,
            block_summary_cache: &mut self.block_summary_cache,
            channel_id: ChannelId::from(CHANNEL),
        }
    }

    /// Whether the leaving key's stake may be released by a block at `slot`.
    async fn releases(&mut self, slot: u64) -> Result<bool> {
        self.releases_in(inscribed(slot), slot).await
    }

    /// Whether the leaving key's stake may be released by `inscribed`, reported at `slot`.
    async fn releases_in(&mut self, inscribed: InscribedBlock, slot: u64) -> Result<bool> {
        let key = Ed25519Key::from_bytes(&LEAVING).public_key().to_bytes();
        let keys = BTreeSet::from([SequencerKey::new(key).unwrap()]);
        let mut reader = NodeReader {
            node: &self.node,
            block_summary_cache: &mut self.block_summary_cache,
            channel_id: ChannelId::from(CHANNEL),
        };
        let at = L1Position::Final { inscribed, slot };
        finality::filter_finally_absent(&mut reader, &mut self.config_index, at, &keys, DEPTH)
            .await
            .map(|absent| !absent.is_empty())
    }
}

/// The inscription of the block at `slot`. It is the same on every chain, as one can land on two.
fn inscription_op(slot: u64) -> InscriptionOp {
    InscriptionOp {
        channel_id: ChannelId::from(CHANNEL),
        inscription: Inscription::new_unchecked(slot.to_le_bytes().to_vec()),
        parent: MsgId::root(),
        signer: Ed25519Key::from_bytes(&STAYING)
            .public_key()
            .into_unverified(),
    }
}

fn inscription(slot: u64) -> SignedOps<Unverified, StandardMode> {
    let proof = OpProof::Ed25519Sig(Ed25519Key::from_bytes(&STAYING).sign_payload(&[]));
    let op = Op::ChannelInscribe(inscription_op(slot));
    SignedOps::from_parts(Ops::new(None, [op]), [proof].into()).unwrap()
}

fn inscribed(slot: u64) -> InscribedBlock {
    InscribedBlock::new(inscription_op(slot).id(), None)
}

fn sealed(
    parent: HeaderId,
    slot: u64,
    transactions: Vec<SignedOps<Unverified, StandardMode>>,
) -> ApiBlock {
    let body = body_root(&UncleHeaders::empty(), &transactions);
    let proof = Groth16LeaderProof::genesis();
    let header = Header::new(parent, body, slot.into(), proof.clone());
    ApiBlock {
        header: ApiHeader {
            id: header.id(),
            parent_block: parent,
            slot: slot.into(),
            body_root: body,
            proof_of_leadership: proof,
        },
        uncle_headers: Vec::new(),
        transactions,
    }
}

fn json(block: &ApiBlock) -> serde_json::Value {
    let header = &block.header;
    serde_json::json!({
        "header": {
            "id": header.id,
            "parent_block": header.parent_block,
            "slot": header.slot,
            "body_root": header.body_root,
            "proof_of_leadership": header.proof_of_leadership,
        },
        "uncle_headers": [],
        "transactions": block.transactions,
    })
}

async fn serve(l1: &SharedL1) -> TimeoutNode<NodeBackend> {
    TimeoutNode::new(NodeBackend::new(serve_url(l1).await, None).unwrap())
}

/// Serves `l1` on localhost.
async fn serve_url(l1: &SharedL1) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let l1 = Arc::clone(l1);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer_requests(stream, Arc::clone(&l1)));
        }
    });
    url.parse().unwrap()
}

async fn answer_requests(mut stream: TcpStream, l1: SharedL1) {
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => request.extend_from_slice(&buffer[..read]),
            }
        }
        let text = String::from_utf8(std::mem::take(&mut request)).expect("HTTP is text");
        let path = text.split(' ').nth(1).expect("a request line");
        let answer = l1.lock().unwrap().answer(path);
        let (status, body) = answer.map_or_else(
            || ("404 Not Found", "{}".to_owned()),
            |value| ("200 OK", value.to_string()),
        );
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        if stream
            .write_all(&[head.as_bytes(), body.as_bytes()].concat())
            .await
            .is_err()
        {
            return;
        }
    }
}

/// The key accredited, removed and accredited again `under` blocks beneath the block judged, whose
/// slot is returned with the id of the block accrediting it again.
fn accredited_again(under: u64, gap: u64) -> (L1, HeaderId, u64) {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(gap, Some(&[LEAVING, STAYING]));
    l1.block(gap, Some(&[STAYING]));
    l1.block(gap, None);
    let again = l1.block(gap, Some(&[LEAVING, STAYING]));
    for _ in 0..under {
        l1.block(gap, None);
    }
    let slot = l1.blocks.last().unwrap().header.slot.into_inner();
    l1.block(gap, None);
    (l1, again, slot)
}

fn shared(l1: L1) -> SharedL1 {
    Arc::new(Mutex::new(l1))
}

/// The block accrediting the key again is the one the walk ends at, already read by id, and the top
/// of the range read next. Left out there, it must not be forgotten.
#[tokio::test]
async fn the_top_block_of_a_range_read_by_id_before_still_counts() {
    let (mut l1, again, slot) = accredited_again(DEPTH, 2);
    l1.left_out.insert(again);
    let l1 = shared(l1);
    let mut judge = Judge::new(&l1).await;
    assert!(!judge.releases(slot).await.unwrap());
}

#[tokio::test]
async fn a_block_lost_anywhere_under_the_window_is_an_error_until_it_is_back() {
    // Two slots apart the block is inside a range, 150 apart it leaves a range empty.
    for (under, gap) in [
        (DEPTH + 1, 2),
        (DEPTH + 4, 2),
        (DEPTH + 1, 150),
        (DEPTH + 3, 150),
    ] {
        let (mut l1, again, slot) = accredited_again(under, gap);
        l1.left_out.insert(again);
        l1.lost.insert(again);
        let l1 = shared(l1);
        let mut judge = Judge::new(&l1).await;
        let verdict = judge.releases(slot).await;
        assert!(
            matches!(verdict, Err(Error::BlockMissing(id)) if id == again),
            "{under} blocks {gap} slots apart: {verdict:?}"
        );
        // Nothing past the gap was taken as read.
        *l1.lock().unwrap() = accredited_again(under, gap).0;
        assert!(!judge.releases(slot).await.unwrap());
    }
}

#[tokio::test]
async fn a_removal_no_config_undid_is_final_across_sparse_ranges() {
    for gap in [2, 150, 1000] {
        let mut l1 = L1::default();
        l1.block(0, None);
        l1.block(gap, Some(&[LEAVING, STAYING]));
        l1.block(gap, Some(&[STAYING]));
        for _ in 0..DEPTH.saturating_add(4) {
            l1.block(gap, None);
        }
        let slot = l1.blocks.last().unwrap().header.slot.into_inner();
        let mut judge = Judge::new(&shared(l1)).await;
        assert!(judge.releases(slot).await.unwrap(), "{gap} slots apart");
    }
}

#[tokio::test]
async fn an_empty_range_is_empty_only_if_the_links_pass_over_it() {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(10, None);
    let middle = l1.block(300, None);
    l1.block(300, None);
    let at = l1.slot_of(middle);
    let l1 = shared(l1);
    let mut judge = Judge::new(&l1).await;

    let (top, lowest) = {
        let l1 = l1.lock().unwrap();
        let point = |block: &ApiBlock| BlockPoint {
            slot: block.header.slot.into_inner(),
            id: block.header.id,
        };
        (point(&l1.blocks[3]), point(&l1.blocks[1]))
    };
    // Nothing between them but the middle one.
    let served = judge
        .reader()
        .chain_down_to(top, at.saturating_add(1), None)
        .await
        .unwrap();
    assert_eq!(served.block_summaries.len(), 1);
    assert!(matches!(served.below, Below::Block(block) if block.id == middle));

    l1.lock().unwrap().left_out.insert(middle);
    let by_id = judge.reader().chain_down_to(top, 50, None).await.unwrap();
    assert_eq!(by_id.block_summaries.len(), 2, "it is read by id");
    assert!(matches!(by_id.below, Below::Block(block) if block == lowest));

    judge.block_summary_cache.clear();
    l1.lock().unwrap().lost.insert(middle);
    let without = judge.reader().chain_down_to(top, 50, None).await.unwrap();
    assert_eq!(without.block_summaries.len(), 1);
    assert!(matches!(without.below, Below::Unread(Error::BlockMissing(id)) if id == middle));
}

#[tokio::test]
async fn a_served_block_of_another_branch_is_refused() {
    // On the abandoned branch the key was removed; on the final one it is still accredited.
    let mut l1 = L1::default();
    l1.block(0, None);
    let base = l1.block(2, Some(&[LEAVING, STAYING]));
    for _ in 0..DEPTH.saturating_add(4) {
        l1.block(2, None);
    }
    let slot = l1.blocks.last().unwrap().header.slot.into_inner();
    let removal = l1.config(&[STAYING]);
    l1.stale.push(sealed(base, 3, vec![removal]));
    let mut judge = Judge::new(&shared(l1)).await;
    let verdict = judge.releases(slot).await;
    assert!(
        matches!(verdict, Err(Error::FinalRangeInconsistent { .. })),
        "{verdict:?}"
    );
}

/// A chain on which the leaving key was removed, or removed and accredited again, `blocks` blocks
/// after, all two slots apart. The two part above the first removal.
fn removed(again: bool, blocks: u64) -> L1 {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(2, Some(&[LEAVING, STAYING]));
    l1.block(2, Some(&[STAYING]));
    l1.block(2, again.then_some(&[LEAVING, STAYING]));
    for _ in 0..blocks {
        l1.block(2, None);
    }
    l1
}

#[tokio::test]
async fn an_inscription_the_final_block_does_not_hold_gets_no_verdict() {
    let l1 = shared(removed(false, 8));
    let slot = l1.lock().unwrap().last_slot().saturating_sub(2);
    let mut judge = Judge::new(&l1).await;
    assert!(judge.releases(slot).await.unwrap());

    // A report left from another chain or mixed with one of the next slot.
    let verdict = judge.releases_in(inscribed(slot + 2), slot).await;
    assert!(
        matches!(verdict, Err(Error::InscriptionNotInSlot { slot: at, .. }) if at == slot),
        "{verdict:?}"
    );
    let block = common::test_utils::produce_dummy_block(2, None, vec![]);
    let mixed = InscribedBlock::new(inscribed(slot).msg, Some(&block));
    let of_mixed = judge.releases_in(mixed, slot).await;
    assert!(
        matches!(of_mixed, Err(Error::InscriptionMismatch(msg)) if msg == mixed.msg),
        "{of_mixed:?}"
    );
    assert!(judge.releases(slot).await.unwrap());
}

/// The node behind the address is swapped for one on another chain that holds the same inscription
/// at the same slot, where the key is accredited.
#[tokio::test]
async fn what_was_read_of_another_node_gives_no_verdict() {
    // The new node's LIB is above the old one's or at its slot.
    for blocks in [12, 8] {
        let l1 = shared(removed(false, 8));
        let slot = l1.lock().unwrap().last_slot().saturating_sub(4);
        let mut judge = Judge::new(&l1).await;
        assert!(judge.releases(slot).await.unwrap());

        *l1.lock().unwrap() = removed(true, blocks);
        let verdict = judge.releases(slot).await;
        assert!(matches!(verdict, Ok(false)), "{blocks}: {verdict:?}");
    }
}

#[tokio::test]
async fn a_lib_under_the_slots_read_gives_no_verdict_until_it_is_past_them() {
    let l1 = shared(removed(false, 8));
    let top = l1.lock().unwrap().last_slot();
    let slot = top.saturating_sub(6);
    let mut judge = Judge::new(&l1).await;
    assert!(judge.releases(slot).await.unwrap());

    // The same node after a restart, its LIB still over the slot judged.
    l1.lock().unwrap().lib = Some(10);
    let verdict = judge.releases(slot).await;
    assert!(
        matches!(verdict, Err(Error::SlotNotFinal(at)) if at == top),
        "{verdict:?}"
    );
    l1.lock().unwrap().lib = None;
    assert!(judge.releases(slot).await.unwrap());

    // Another node, behind.
    *l1.lock().unwrap() = removed(true, 6);
    assert!(judge.releases(slot).await.is_err());
    *l1.lock().unwrap() = removed(true, 9);
    assert!(!judge.releases(slot).await.unwrap());
}

/// The slots between two LIBs cannot be read on the old node, and are not of the new one's chain.
#[tokio::test]
async fn a_node_swapped_while_its_lib_was_being_linked_is_followed() {
    let l1 = shared(removed(false, 8));
    let slot = l1.lock().unwrap().last_slot().saturating_sub(4);
    let mut judge = Judge::new(&l1).await;
    assert!(judge.releases(slot).await.unwrap());

    let mut later = removed(false, 12);
    let lost = later.blocks[13].header.id;
    later.left_out.insert(lost);
    later.lost.insert(lost);
    *l1.lock().unwrap() = later;
    let verdict = judge.releases(slot).await;
    assert!(
        matches!(verdict, Err(Error::BlockMissing(id)) if id == lost),
        "{verdict:?}"
    );

    *l1.lock().unwrap() = removed(true, 14);
    assert!(!judge.releases(slot).await.unwrap());
}

#[tokio::test]
async fn slots_past_the_lib_are_refused() {
    let (l1, _, slot) = accredited_again(DEPTH, 2);
    let mut judge = Judge::new(&shared(l1)).await;
    let past = slot.saturating_add(3);
    let verdict = judge.releases(past).await;
    assert!(matches!(verdict, Err(Error::SlotNotFinal(at)) if at == past));
}

/// Genesis cannot be read, which must not matter on a chain whose channel was made right after it.
#[tokio::test]
async fn a_config_right_above_genesis_is_found() {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(1, Some(&[STAYING]));
    for _ in 0..DEPTH.saturating_add(1) {
        l1.block(1, None);
    }
    let slot = l1.last_slot();
    let mut judge = Judge::new(&shared(l1)).await;
    assert!(judge.releases(slot).await.unwrap());
}

/// An actor on the database at `path`, migrated as the sequencer does when it starts.
async fn restarted(l1: &SharedL1, path: &Path) -> (ActorRef<StorageActor>, ActorRef<Bedrock>) {
    let steps = &[
        MigrationStep::each::<DropV1>("final_configs"),
        MigrationStep::each::<DropV2>("final_configs_linked"),
    ];
    let storage_ref = StorageActor::spawn(StorageActor::new(path, SCHEMA, steps).expect("opens"));
    let bedrock_ref = Bedrock::spawn(Args {
        node_url: serve_url(l1).await,
        basic_auth: None,
        channel_id: ChannelId::from(CHANNEL),
        storage_ref: storage_ref.clone(),
        backfill_batch_slots: NonZero::new(100).unwrap(),
    });
    (storage_ref, bedrock_ref)
}

/// Whether the actor lets a block at `slot` release the leaving key's stake.
async fn releases(bedrock_ref: &ActorRef<Bedrock>, slot: u64) -> std::result::Result<bool, String> {
    let key = Ed25519Key::from_bytes(&LEAVING).public_key().to_bytes();
    bedrock_ref
        .ask(FilterFinallyAbsent {
            channel_id: ChannelId::from(CHANNEL),
            at: L1Position::Final {
                inscribed: inscribed(slot),
                slot,
            },
            keys: BTreeSet::from([SequencerKey::new(key).unwrap()]),
            depth: DEPTH,
        })
        .await
        .map(|absent| !absent.is_empty())
        .map_err(|err| err.to_string())
}

async fn stop((storage_ref, bedrock_ref): (ActorRef<StorageActor>, ActorRef<Bedrock>)) {
    bedrock_ref.stop_gracefully().await.unwrap();
    bedrock_ref.wait_for_shutdown().await;
    storage_ref.stop_gracefully().await.unwrap();
    storage_ref.wait_for_shutdown().await;
}

/// The config index a build before version 2 stored after it was not told of the block accrediting
/// the key again: it covers that block's slot and has nothing of it.
async fn store_v1_with_a_gap(path: &Path, l1: &L1, again: HeaderId) {
    const V1: Schema = Schema::new(&[StoredType::of::<v1::FinalConfigs>()]);
    let config_keys = l1
        .blocks
        .iter()
        .filter(|block| block.header.id != again)
        .filter_map(|block| {
            let summary = BlockSummary::new(
                block.header.id,
                block.header.parent_block,
                block.header.slot.into_inner(),
                &block.transactions,
                ChannelId::from(CHANNEL),
            );
            Some((summary.slot, summary.config_keys.last()?.clone()))
        })
        .collect();
    let storage_ref = StorageActor::spawn(StorageActor::new(path, V1, &[]).expect("opens"));
    storage_ref
        .ask(Store::from_value(v1::FinalConfigs {
            covered: 0..l1.last_slot().saturating_add(1),
            config_keys,
        }))
        .await
        .unwrap();
    storage_ref.stop_gracefully().await.unwrap();
    storage_ref.wait_for_shutdown().await;
}

async fn is_index_stored(storage_ref: &ActorRef<StorageActor>) -> bool {
    let configs = storage_ref.ask(Get::<FinalConfigs>::default()).await;
    configs.unwrap().is_some()
}

#[tokio::test]
async fn an_index_stored_before_ranges_were_checked_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let (l1, again, slot) = accredited_again(DEPTH + 2, 2);
    store_v1_with_a_gap(dir.path(), &l1, again).await;
    let l1 = shared(l1);

    let actors = restarted(&l1, dir.path()).await;
    assert!(!is_index_stored(&actors.0).await, "the old one is dropped");
    assert_eq!(releases(&actors.1, slot).await, Ok(false));
    stop(actors).await;

    // The new one is kept, and spares reads after another restart.
    let restarted_actors = restarted(&l1, dir.path()).await;
    assert!(is_index_stored(&restarted_actors.0).await);
    let mut ranges = Vec::new();
    for _ in 0..2 {
        let before = l1.lock().unwrap().ranges;
        assert_eq!(releases(&restarted_actors.1, slot).await, Ok(false));
        ranges.push(l1.lock().unwrap().ranges.saturating_sub(before));
    }
    // Each verdict finds the block judged and shows the one under the window to be on the chain.
    assert_eq!(ranges, [2, 2]);
    stop(restarted_actors).await;
}

#[tokio::test]
async fn a_restart_while_a_body_is_lost_gives_no_verdict_and_stores_no_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (mut l1, again, slot) = accredited_again(DEPTH + 60, 2);
    store_v1_with_a_gap(dir.path(), &l1, again).await;
    l1.left_out.insert(again);
    l1.lost.insert(again);
    let l1 = shared(l1);
    for _ in 0..2 {
        let actors = restarted(&l1, dir.path()).await;
        let verdict = releases(&actors.1, slot).await;
        assert!(verdict.is_err(), "{verdict:?}");
        stop(actors).await;
    }
    *l1.lock().unwrap() = accredited_again(DEPTH + 60, 2).0;
    let actors = restarted(&l1, dir.path()).await;
    assert_eq!(releases(&actors.1, slot).await, Ok(false));
    stop(actors).await;
}

#[tokio::test]
async fn an_index_of_another_chain_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    // The key is removed for good on this chain, and accredited again on the other.
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(2, Some(&[LEAVING, STAYING]));
    l1.block(2, Some(&[STAYING]));
    for _ in 0..DEPTH.saturating_add(2) {
        l1.block(2, None);
    }
    let slot = l1.last_slot();
    l1.block(2, None);
    let actors = restarted(&shared(l1), dir.path()).await;
    assert_eq!(releases(&actors.1, slot).await, Ok(true));
    stop(actors).await;

    let (other, _, other_slot) = accredited_again(DEPTH + 1, 2);
    let restarted_actors = restarted(&shared(other), dir.path()).await;
    assert_eq!(releases(&restarted_actors.1, other_slot).await, Ok(false));
    stop(restarted_actors).await;
}

#[tokio::test]
async fn a_node_behind_the_index_gives_no_verdict_until_it_has_caught_up() {
    let dir = tempfile::tempdir().unwrap();
    let (l1, _, slot) = accredited_again(DEPTH + 6, 2);
    let l1 = shared(l1);
    let actors = restarted(&l1, dir.path()).await;
    assert_eq!(releases(&actors.1, slot).await, Ok(false));
    stop(actors).await;

    let last = l1.lock().unwrap().blocks.split_off(9);
    let behind = l1.lock().unwrap().last_slot();
    let restarted_actors = restarted(&l1, dir.path()).await;
    let verdict = releases(&restarted_actors.1, behind).await;
    assert!(verdict.is_err(), "{verdict:?}");
    l1.lock().unwrap().blocks.extend(last);
    assert_eq!(releases(&restarted_actors.1, slot).await, Ok(false));
    stop(restarted_actors).await;
}

#[tokio::test]
async fn a_damaged_index_is_read_again() {
    let (l1, again, slot) = accredited_again(DEPTH + 2, 2);
    let top = (l1.last_slot(), l1.blocks.last().unwrap().header.id.into());
    let genesis = Some((0, l1.blocks[0].header.id.into()));
    let past = l1.last_slot().saturating_add(1);
    let at = l1.slot_of(again).saturating_sub(1);
    let removal = || {
        let staying = Ed25519Key::from_bytes(&STAYING).public_key().to_bytes();
        [(at, vec![staying])]
    };
    let l1 = shared(l1);
    for index in [
        // Its top block, then its config, outside the covered slots, no block to go on from, and a
        // top block of no chain.
        ConfigIndex::sample(1..top.0, removal(), top, genesis),
        ConfigIndex::sample(at.saturating_add(1)..past, removal(), top, genesis),
        ConfigIndex::sample(1..past, removal(), top, None),
        ConfigIndex::sample(1..past, removal(), (top.0, [7; 32]), genesis),
    ] {
        let mut judge = Judge::new(&l1).await;
        judge.config_index = borsh::from_slice(&borsh::to_vec(&index).unwrap()).unwrap();
        assert!(!judge.releases(slot).await.unwrap(), "{index:?}");
    }
}

/// What the LIB moving on adds to the index is read from L1 as well.
#[tokio::test]
async fn an_index_is_not_kept_up_past_a_lost_body() {
    let (l1, _, slot) = accredited_again(DEPTH, 2);
    let l1 = shared(l1);
    let mut judge = Judge::new(&l1).await;
    assert!(!judge.releases(slot).await.unwrap());

    let lost = {
        let mut l1 = l1.lock().unwrap();
        l1.block(2, Some(&[STAYING]));
        l1.block(2, None);
        let lost = l1.block(2, Some(&[LEAVING, STAYING]));
        for _ in 0..DEPTH.saturating_add(2) {
            l1.block(2, None);
        }
        l1.left_out.insert(lost);
        l1.lost.insert(lost);
        lost
    };
    let lib_slot = l1.lock().unwrap().last_slot();
    let mut reader = NodeReader {
        node: &judge.node,
        block_summary_cache: &mut judge.block_summary_cache,
        channel_id: ChannelId::from(CHANNEL),
    };
    let kept_up = judge.config_index.follow_lib(&mut reader, lib_slot).await;
    assert!(matches!(kept_up, Err(Error::BlockMissing(id)) if id == lost));
    assert!(judge.releases(lib_slot).await.is_err());

    l1.lock().unwrap().left_out.clear();
    l1.lock().unwrap().lost.clear();
    assert!(!judge.releases(lib_slot).await.unwrap());
}

/// The key accredited, removed and accredited again, with a block of an abandoned branch the node
/// serves right above the block accrediting it again, which hangs off the removal. Returned with
/// the slot judged. Ranges leave out the block accrediting the key again and the one above it.
fn stale_block_above_a_range() -> (L1, HeaderId, u64) {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(800, Some(&[LEAVING, STAYING]));
    let removal = l1.block(50, Some(&[STAYING]));
    let again = l1.block(50, Some(&[LEAVING, STAYING]));
    // The block under the window, read by id, so not missed in the range.
    let under = l1.block(70, None);
    l1.block(10, None);
    l1.block(10, None);
    l1.block(10, None);
    let slot = l1.last_slot();
    l1.stale.push(sealed(removal, 971, Vec::new()));
    l1.left_out.extend([again, under]);
    (l1, again, slot)
}

/// A block served above a range must not say where the range's chain goes on: here it leads past
/// the block accrediting the key again, and no block served in the range contradicts it.
#[tokio::test]
async fn a_stale_block_above_a_range_does_not_anchor_it() {
    let (l1, _, slot) = stale_block_above_a_range();
    let mut judge = Judge::new(&shared(l1)).await;
    let verdict = judge.releases(slot).await;
    assert!(!matches!(verdict, Ok(true)), "{verdict:?}");
}

/// What such a block hid once must not outlast it, in memory or in the store.
#[tokio::test]
async fn a_stale_anchor_leaves_nothing_in_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let (l1, _, slot) = stale_block_above_a_range();
    let l1 = shared(l1);
    let actors = restarted(&l1, dir.path()).await;
    let first = releases(&actors.1, slot).await;
    l1.lock().unwrap().stale.clear();
    l1.lock().unwrap().left_out.clear();
    let healed = releases(&actors.1, slot).await;
    stop(actors).await;
    let restarted_actors = restarted(&l1, dir.path()).await;
    let after_restart = releases(&restarted_actors.1, slot).await;
    stop(restarted_actors).await;
    assert_eq!((healed, after_restart), (Ok(false), Ok(false)), "{first:?}");
}

/// A stale block at the very slot judged, or two blocks at one slot.
#[tokio::test]
async fn a_stale_block_at_the_judged_slot_is_refused() {
    let (mut l1, _, slot) = accredited_again(DEPTH, 2);
    // Its ancestors are those of a chain on which the key was never accredited again.
    let removal = l1.blocks[2].header.id;
    let mut parent = removal;
    for at in 1..=DEPTH {
        let block = sealed(parent, l1.slot_of(removal).saturating_add(at), Vec::new());
        parent = block.header.id;
        l1.forged.insert(parent, block);
    }
    let judged = sealed(parent, slot, Vec::new());
    let own = l1
        .blocks
        .iter()
        .find(|block| block.header.slot == slot.into());
    let own = own.unwrap().header.id;
    l1.stale.push(judged);
    l1.left_out.insert(own);
    let mut judge = Judge::new(&shared(l1)).await;
    let verdict = judge.releases(slot).await;
    assert!(!matches!(verdict, Ok(true)), "{verdict:?}");
}

/// The block accrediting the key again with its config taken out, under the id of the original.
fn without_config(l1: &L1, id: HeaderId) -> ApiBlock {
    let block = l1.blocks.iter().find(|block| block.header.id == id);
    let mut block = block.unwrap().clone();
    block.transactions.clear();
    block
}

#[tokio::test]
async fn a_body_its_header_does_not_commit_to_is_refused() {
    // Read by id in the window, then served in a range.
    for under in [1, DEPTH + 4] {
        let (mut l1, again, slot) = accredited_again(under, 2);
        let forged = without_config(&l1, again);
        l1.left_out.insert(again);
        l1.stale.push(forged.clone());
        l1.forged.insert(again, forged);
        let mut judge = Judge::new(&shared(l1)).await;
        let verdict = judge.releases(slot).await;
        assert!(verdict.is_err(), "{under} blocks down: {verdict:?}");
    }
}

#[tokio::test]
async fn another_block_than_the_one_asked_for_is_refused() {
    let (mut l1, again, slot) = accredited_again(1, 2);
    // A real block, only not the one with that id.
    let other = l1.blocks[3].clone();
    l1.forged.insert(again, other);
    let mut judge = Judge::new(&shared(l1)).await;
    let verdict = judge.releases(slot).await;
    assert!(verdict.is_err(), "{verdict:?}");
}

#[tokio::test]
async fn a_block_served_twice_in_a_range_is_refused() {
    for altered in [true, false] {
        let (mut l1, again, slot) = accredited_again(DEPTH + 4, 2);
        let second = if altered {
            without_config(&l1, again)
        } else {
            let block = l1.blocks.iter().find(|block| block.header.id == again);
            block.unwrap().clone()
        };
        l1.stale.push(second);
        let mut judge = Judge::new(&shared(l1)).await;
        let verdict = judge.releases(slot).await;
        assert!(verdict.is_err(), "altered: {altered}, {verdict:?}");
    }
}

/// The LIB moves while the index is behind it, onto a chain that does not hold the older LIB.
#[tokio::test]
async fn a_lib_on_another_chain_empties_the_index() {
    let mut l1 = L1::default();
    l1.block(0, None);
    l1.block(2, Some(&[LEAVING, STAYING]));
    l1.block(2, Some(&[STAYING]));
    for _ in 0..DEPTH.saturating_add(4) {
        l1.block(2, None);
    }
    let slot = l1.last_slot();
    let l1 = shared(l1);
    let mut judge = Judge::new(&l1).await;
    assert!(judge.releases(slot).await.unwrap());
    *l1.lock().unwrap() = accredited_again(DEPTH + 8, 2).0;
    let other_slot = l1.lock().unwrap().last_slot();
    assert!(!judge.releases(other_slot).await.unwrap());
}
