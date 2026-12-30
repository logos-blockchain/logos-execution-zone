//! Whether a key's removal config is final under a given L1 block.
//!
//! A removal is final under block `B` when no config in `B` or its `depth - 1` ancestors names
//! the key, and the newest config at or below the `depth`-th ancestor does not name it.

use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
};

use logos_blockchain_zone_sdk::{
    core::mantle::{
        SignedOps,
        ledger::verification_mode::StandardMode,
        ops::{
            OpRef,
            channel::{ChannelId, MsgId, config::ChannelConfigOp},
        },
        transactions::states::Unverified,
    },
    node_types::HeaderId,
};
use sequencer_stake_core::SequencerKey;

pub use self::config_index::ConfigIndex;
use crate::{
    Result,
    error::Error,
    protocol::{Ed25519PublicKey, InscribedBlock, L1Position},
};

mod config_index;

/// A block's place on L1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockPoint {
    pub slot: u64,
    pub id: HeaderId,
}

/// The parts of an L1 block the walk reads.
#[derive(Clone, Debug)]
pub struct BlockSummary {
    pub id: HeaderId,
    pub parent: HeaderId,
    pub slot: u64,
    /// The channel's inscriptions, in chain order.
    pub inscriptions: Vec<InscribedBlock>,
    /// Key lists of the channel's config ops, in chain order.
    pub config_keys: Vec<Vec<[u8; 32]>>,
}

impl BlockSummary {
    pub fn new(
        id: HeaderId,
        parent: HeaderId,
        slot: u64,
        transactions: &[SignedOps<Unverified, StandardMode>],
        channel_id: ChannelId,
    ) -> Self {
        let inscriptions = transactions
            .iter()
            .flat_map(SignedOps::op_refs)
            .filter_map(|op| {
                if let OpRef::ChannelInscribe(inscription) = op
                    && inscription.channel_id == channel_id
                {
                    let block = borsh::from_slice(inscription.inscription.as_ref()).ok();
                    Some(InscribedBlock::new(inscription.id(), block.as_ref()))
                } else {
                    None
                }
            })
            .collect();
        let config_keys = transactions
            .iter()
            .flat_map(SignedOps::op_refs)
            .filter_map(|op| {
                if let OpRef::ChannelConfig(config) = op
                    && config.channel() == channel_id
                {
                    Some(config_key_bytes(config))
                } else {
                    None
                }
            })
            .collect();
        Self {
            id,
            parent,
            slot,
            inscriptions,
            config_keys,
        }
    }

    pub const fn point(&self) -> BlockPoint {
        BlockPoint {
            slot: self.slot,
            id: self.id,
        }
    }

    /// Whether the block holds the inscription `inscribed.msg`, an error when it carries another
    /// block than `inscribed`.
    fn holds(&self, inscribed: InscribedBlock) -> Result<bool> {
        let msg = inscribed.msg;
        match self.inscriptions.iter().find(|held| held.msg == msg) {
            Some(held) if *held == inscribed => Ok(true),
            Some(_) => Err(Error::InscriptionMismatch(msg)),
            None => Ok(false),
        }
    }

    fn names(&self, key: SequencerKey) -> bool {
        self.config_keys
            .iter()
            .any(|keys| keys.contains(&key.to_bytes()))
    }
}

/// The L1 reads the walk makes.
pub trait L1Reader: Send {
    /// The summary of the node's tip.
    fn tip_block_summary(&mut self) -> impl Future<Output = Result<BlockSummary>> + Send;

    /// The summary of the block `id`, an error when the node has none.
    fn block_summary(&mut self, id: HeaderId) -> impl Future<Output = Result<BlockSummary>> + Send;

    /// The node's LIB.
    fn lib(&mut self) -> impl Future<Output = Result<BlockPoint>> + Send;

    /// The blocks from `top` down to slot `from`. `below` is a block known to be on the chain of
    /// `top` if one of them, or the first block under them, has its id.
    fn chain_down_to(
        &mut self,
        top: BlockPoint,
        from: u64,
        below: Option<BlockPoint>,
    ) -> impl Future<Output = Result<ChainPart>> + Send;
}

/// Part of a chain, read from its top down.
#[derive(Debug)]
pub struct ChainPart {
    /// Every block from the top down to the lowest one read, in chain order.
    pub block_summaries: Vec<BlockSummary>,
    /// What is under them.
    pub below: Below,
}

/// What is under the blocks of a [`ChainPart`].
#[derive(Debug)]
pub enum Below {
    /// The first block under the slots asked for.
    Block(BlockPoint),
    /// Nothing, as slot 0 was read.
    Nothing,
    /// A block in the slots asked for, or the first under them, could not be read.
    ///
    /// Also the case when only genesis is left: the node keeps no body of it, and nothing tells it
    /// apart from a block that was lost.
    Unread(Error),
}

/// The node's answers [`linked_blocks`] checks against each other.
pub trait FinalRangeReader: L1Reader {
    /// The final blocks the node serves in the slot range, inclusive. The node may leave out a
    /// block without an error, or serve one that is not final.
    fn served_final_blocks(
        &mut self,
        from: u64,
        to: u64,
    ) -> impl Future<Output = Result<Vec<BlockSummary>>> + Send;
}

/// [`L1Reader::chain_down_to`] over slot ranges.
///
/// Only the parent links from `top` say which blocks there are. A block the range left out is read
/// by id, and one they do not lead to is on another chain, so nothing in the range is trusted.
pub async fn linked_blocks<R: FinalRangeReader>(
    reader: &mut R,
    top: BlockPoint,
    from: u64,
    below: Option<BlockPoint>,
) -> Result<ChainPart> {
    let to = top.slot;
    let inconsistent = || Error::FinalRangeInconsistent { from, to };
    let mut served = HashMap::new();
    for block_summary in reader.served_final_blocks(from, to).await? {
        let slot = block_summary.slot;
        if !(from..=to).contains(&slot) || served.insert(block_summary.id, block_summary).is_some()
        {
            return Err(inconsistent());
        }
    }
    let mut next = top.id;
    let mut above = None;
    let mut chain = Vec::new();
    let below = loop {
        if let Some(below) = below
            && below.id == next
            && below.slot < from
            && above.is_some()
        {
            break Below::Block(below);
        }
        let block_summary = match served.remove(&next) {
            Some(block_summary) => block_summary,
            None => match reader.block_summary(next).await {
                Ok(block_summary) => block_summary,
                Err(err @ Error::BlockMissing(_)) => {
                    // What the range serves further down cannot be told to be on this chain.
                    served.retain(|_, block_summary| {
                        above.is_some_and(|above| block_summary.slot >= above)
                    });
                    break Below::Unread(err);
                }
                Err(err) => return Err(err),
            },
        };
        let slot = block_summary.slot;
        if above.map_or(slot != to, |above| slot >= above) {
            return Err(inconsistent());
        }
        if slot < from {
            break Below::Block(block_summary.point());
        }
        next = block_summary.parent;
        above = Some(slot);
        chain.push(block_summary);
        if slot == 0 {
            break Below::Nothing;
        }
    };
    if !served.is_empty() {
        return Err(inconsistent());
    }
    chain.reverse();
    Ok(ChainPart {
        block_summaries: chain,
        below,
    })
}

/// The keys `config` accredits.
pub fn config_key_bytes(config: &ChannelConfigOp) -> Vec<[u8; 32]> {
    config
        .keys()
        .iter()
        .map(Ed25519PublicKey::to_bytes)
        .collect()
}

/// The keys of `keys` absent from the config in effect `depth` blocks under the block at `at` and
/// from every config since.
///
/// A block not yet on L1 is judged at the tip.
pub async fn filter_finally_absent<R: L1Reader>(
    reader: &mut R,
    index: &mut ConfigIndex,
    at: L1Position,
    keys: &BTreeSet<SequencerKey>,
    depth: u64,
) -> Result<BTreeSet<SequencerKey>> {
    if keys.is_empty() {
        return Ok(BTreeSet::new());
    }
    // A node behind the same address may be another one by now, so what was read before counts only
    // once the LIB it has now is linked to it.
    index.move_to_lib(reader).await?;
    let mut block_summary = match at {
        L1Position::Unknown => reader.tip_block_summary().await?,
        L1Position::Msg(msg) => {
            let start_block_summary = reader.tip_block_summary().await?;
            // A view entry is searched for in the tip and the `depth - 1` blocks under it.
            block_summary_holding(reader, &start_block_summary, msg, Some(depth))
                .await?
                .unwrap_or(start_block_summary)
        }
        L1Position::Final { inscribed, slot } => {
            let block_summary = index.final_block(reader, slot).await?;
            if !block_summary.holds(inscribed)? {
                return Err(Error::InscriptionNotInSlot {
                    msg: inscribed.msg,
                    slot,
                });
            }
            block_summary
        }
        L1Position::FinalAncestor {
            inscribed,
            descendant_slot,
        } => {
            let msg = inscribed.msg;
            let start_block_summary = index.final_block(reader, descendant_slot).await?;
            let block_summary = block_summary_holding(reader, &start_block_summary, msg, None)
                .await?
                .ok_or(Error::FinalInscriptionMissing {
                    msg,
                    descendant_slot,
                })?;
            block_summary.holds(inscribed)?;
            block_summary
        }
    };
    let mut result = keys.clone();
    for _ in 0..depth {
        result.retain(|key| !block_summary.names(*key));
        if result.is_empty() {
            return Ok(BTreeSet::new());
        }
        // The walk reached genesis before covering `depth` blocks, so no key is finally absent.
        if block_summary.slot == 0 {
            return Ok(BTreeSet::new());
        }
        block_summary = parent(reader, &block_summary).await?;
    }
    let Some(config_keys) = index
        .config_keys_in_effect(reader, block_summary.point())
        .await?
    else {
        return Ok(BTreeSet::new());
    };
    result.retain(|key| !config_keys.contains(&key.to_bytes()));
    Ok(result)
}

/// The parent of `block_summary`'s block.
async fn parent<R: L1Reader>(reader: &mut R, block_summary: &BlockSummary) -> Result<BlockSummary> {
    let parent = reader.block_summary(block_summary.parent).await?;
    // Else the walk might not end.
    if parent.slot >= block_summary.slot {
        return Err(Error::BlockInvalid(parent.id));
    }
    Ok(parent)
}

/// The summary of the block holding the inscription `msg`, among `start_block_summary`'s block and
/// the blocks under it, at most `max_blocks` of them when given.
async fn block_summary_holding<R: L1Reader>(
    reader: &mut R,
    start_block_summary: &BlockSummary,
    msg: MsgId,
    max_blocks: Option<u64>,
) -> Result<Option<BlockSummary>> {
    let mut block_summary = start_block_summary.clone();
    let mut searched: u64 = 1;
    loop {
        if block_summary
            .inscriptions
            .iter()
            .any(|held| held.msg == msg)
        {
            return Ok(Some(block_summary));
        }
        if block_summary.slot == 0 || max_blocks.is_some_and(|max| searched >= max) {
            return Ok(None);
        }
        block_summary = parent(reader, &block_summary).await?;
        searched = searched.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use common::HashType;

    use super::*;

    const DEPTH: u64 = 3;

    /// A chain of blocks at slots 0, 2, 4, …, the block at height `h` holding the inscription
    /// `msg(h)`.
    struct Chain {
        block_summaries: Vec<BlockSummary>,
        reads: usize,
        lib_slot: u64,
        /// The read that fails once, counted from 1.
        failing_read: Option<usize>,
    }

    impl Chain {
        fn new(height: u64) -> Self {
            let block_summaries = (0..=height)
                .map(|h| BlockSummary {
                    id: header(h.saturating_add(1)),
                    parent: header(h),
                    slot: h.saturating_mul(2),
                    inscriptions: vec![inscribed(h)],
                    config_keys: Vec::new(),
                })
                .collect();
            Self {
                block_summaries,
                lib_slot: height.saturating_mul(2),
                reads: 0,
                failing_read: None,
            }
        }

        fn config_at(mut self, height: u64, keys: &[SequencerKey]) -> Self {
            self.block_summaries[usize::try_from(height).unwrap()]
                .config_keys
                .push(keys.iter().map(|key| key.to_bytes()).collect());
            self
        }

        fn count_read(&mut self) -> Result<()> {
            self.reads = self.reads.saturating_add(1);
            if self.failing_read == Some(self.reads) {
                self.failing_read = None;
                return Err(Error::NodeRequestFailed(anyhow::anyhow!("read failed")));
            }
            Ok(())
        }
    }

    impl L1Reader for Chain {
        async fn tip_block_summary(&mut self) -> Result<BlockSummary> {
            let tip = self.block_summaries.last().unwrap().id;
            self.block_summary(tip).await
        }

        async fn block_summary(&mut self, id: HeaderId) -> Result<BlockSummary> {
            self.count_read()?;
            self.block_summaries
                .iter()
                .find(|block_summary| block_summary.id == id)
                .cloned()
                .ok_or(Error::BlockMissing(id))
        }

        async fn lib(&mut self) -> Result<BlockPoint> {
            let lib = self
                .block_summaries
                .iter()
                .rfind(|block_summary| block_summary.slot <= self.lib_slot);
            Ok(lib.unwrap().point())
        }

        async fn chain_down_to(
            &mut self,
            top: BlockPoint,
            from: u64,
            _below: Option<BlockPoint>,
        ) -> Result<ChainPart> {
            self.count_read()?;
            let (under, rest): (Vec<_>, Vec<_>) = self
                .block_summaries
                .iter()
                .filter(|block_summary| block_summary.slot <= top.slot)
                .cloned()
                .partition(|block_summary| block_summary.slot < from);
            Ok(ChainPart {
                block_summaries: rest,
                below: under.last().map_or(Below::Nothing, |block_summary| {
                    Below::Block(block_summary.point())
                }),
            })
        }
    }

    fn key(seed: u8) -> SequencerKey {
        let signing = sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        SequencerKey::new(signing.verifying_key().to_bytes())
            .expect("A derived key should be valid")
    }

    fn header(n: u64) -> HeaderId {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        HeaderId::from(bytes)
    }

    fn msg(n: u64) -> MsgId {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        MsgId::from(bytes)
    }

    fn inscribed(n: u64) -> InscribedBlock {
        InscribedBlock {
            msg: msg(n),
            block: Some(HashType([8; 32])),
        }
    }

    fn msg_at_height(height: u64) -> L1Position {
        L1Position::Msg(msg(height))
    }

    fn judge(
        chain: &mut Chain,
        index: &mut ConfigIndex,
        at: L1Position,
        keys: &[SequencerKey],
    ) -> Result<BTreeSet<SequencerKey>> {
        let keys = keys.iter().copied().collect();
        futures::executor::block_on(filter_finally_absent(chain, index, at, &keys, DEPTH))
    }

    /// The index of a chain read through `lib_slot`, with the reads that took uncounted.
    fn read_through(chain: &mut Chain, lib_slot: u64) -> ConfigIndex {
        let mut index = ConfigIndex::sample(0..1, [], (0, header(1).into()), None);
        chain.lib_slot = lib_slot;
        futures::executor::block_on(index.follow_lib(chain, lib_slot)).unwrap();
        chain.lib_slot = chain.block_summaries.last().unwrap().slot;
        chain.reads = 0;
        index
    }

    fn verdict(chain: &mut Chain, at: L1Position, keys: &[SequencerKey]) -> BTreeSet<SequencerKey> {
        let mut index = read_through(chain, chain.block_summaries.last().unwrap().slot);
        judge(chain, &mut index, at, keys).unwrap()
    }

    fn at_height(height: u64) -> L1Position {
        L1Position::Final {
            inscribed: inscribed(height),
            slot: height.saturating_mul(2),
        }
    }

    #[test]
    fn a_removal_depth_blocks_down_is_final() {
        // The removal at height 5 sits 3 blocks under height 8.
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2)])
            .config_at(5, &[key(2)]);
        assert_eq!(
            verdict(&mut chain, at_height(8), &[key(1)]),
            [key(1)].into()
        );
    }

    #[test]
    fn a_removal_less_than_depth_blocks_down_is_not_final() {
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2)])
            .config_at(6, &[key(2)]);
        assert!(verdict(&mut chain, at_height(8), &[key(1)]).is_empty());
    }

    #[test]
    fn a_readd_since_the_removal_is_not_final() {
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2)])
            .config_at(2, &[key(2)])
            .config_at(7, &[key(1), key(2)]);
        assert!(verdict(&mut chain, at_height(8), &[key(1)]).is_empty());
    }

    #[test]
    fn the_last_config_in_a_block_is_in_effect() {
        let mut chain = Chain::new(10)
            .config_at(5, &[key(1), key(2)])
            .config_at(5, &[key(2)]);
        assert_eq!(
            verdict(&mut chain, at_height(8), &[key(1)]),
            [key(1)].into()
        );
    }

    #[test]
    fn a_key_the_config_in_effect_names_is_not_final() {
        let mut chain = Chain::new(10).config_at(1, &[key(1), key(2)]);
        assert!(verdict(&mut chain, at_height(8), &[key(1)]).is_empty());
    }

    #[test]
    fn no_config_under_the_window_finalizes_nothing() {
        let mut chain = Chain::new(10).config_at(7, &[key(2)]);
        assert!(verdict(&mut chain, at_height(8), &[key(1)]).is_empty());
    }

    #[test]
    fn a_chain_shorter_than_depth_finalizes_nothing() {
        let mut chain = Chain::new(10).config_at(0, &[key(2)]);
        assert!(verdict(&mut chain, at_height(2), &[key(1)]).is_empty());
    }

    #[test]
    fn a_block_the_node_lacks_in_the_window_is_an_error() {
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2)])
            .config_at(5, &[key(2)]);
        chain.block_summaries.remove(6);
        let mut index = read_through(&mut chain, 20);
        assert!(matches!(
            judge(&mut chain, &mut index, at_height(8), &[key(1)]),
            Err(Error::BlockMissing(_))
        ));
    }

    #[test]
    fn each_key_is_judged_on_its_own() {
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2), key(3)])
            .config_at(4, &[key(2), key(3)])
            .config_at(7, &[key(3)]);
        assert_eq!(
            verdict(&mut chain, at_height(8), &[key(1), key(2)]),
            [key(1)].into()
        );
    }

    #[test]
    fn an_inscription_is_judged_at_the_block_holding_it() {
        // Height 8 holds `msg(8)`; the tip at 10 would put the removal at 6 deep enough.
        let mut chain = Chain::new(10)
            .config_at(1, &[key(1), key(2)])
            .config_at(6, &[key(2)]);
        assert!(verdict(&mut chain, msg_at_height(8), &[key(1)]).is_empty());
        assert_eq!(
            verdict(&mut chain, L1Position::Unknown, &[key(1)]),
            [key(1)].into()
        );
    }

    #[test]
    fn an_inscription_more_than_depth_blocks_under_the_tip_is_judged_at_the_tip() {
        // Height 8 is 12 blocks under the tip, where the removal at 6 is deep enough.
        let mut chain = Chain::new(20)
            .config_at(1, &[key(1), key(2)])
            .config_at(6, &[key(2)]);
        assert_eq!(
            verdict(&mut chain, msg_at_height(8), &[key(1)]),
            [key(1)].into()
        );
        assert_eq!(
            chain.reads, 7,
            "the tip, two blocks searched under it, three parents of the tip and the last one's slot \
             should be read"
        );
    }

    #[test]
    fn a_final_ancestor_is_judged_at_the_block_holding_it() {
        let mut chain = Chain::new(20)
            .config_at(1, &[key(1), key(2)])
            .config_at(6, &[key(2)]);
        let ancestor = L1Position::FinalAncestor {
            inscribed: inscribed(8),
            descendant_slot: 24,
        };
        assert!(verdict(&mut chain, ancestor, &[key(1)]).is_empty());
    }

    #[test]
    fn a_final_ancestor_held_by_no_block_under_its_descendant_is_an_error() {
        let mut chain = Chain::new(20);
        let mut index = read_through(&mut chain, 40);
        let ancestor = L1Position::FinalAncestor {
            inscribed: inscribed(99),
            descendant_slot: 24,
        };
        assert!(matches!(
            judge(&mut chain, &mut index, ancestor, &[key(1)]),
            Err(Error::FinalInscriptionMissing { .. })
        ));
    }

    #[test]
    fn an_inscription_the_slot_does_not_hold_is_an_error() {
        let mut chain = Chain::new(20)
            .config_at(1, &[key(1), key(2)])
            .config_at(4, &[key(2)]);
        let mut index = read_through(&mut chain, 40);
        // The removal is final at heights 8 and 9, whose inscriptions a mixed event swaps.
        for (height, held) in [(8, 9), (9, 8)] {
            let at = L1Position::Final {
                inscribed: inscribed(held),
                slot: height * 2,
            };
            assert!(matches!(
                judge(&mut chain, &mut index, at, &[key(1)]),
                Err(Error::InscriptionNotInSlot { .. })
            ));
        }
    }

    #[test]
    fn another_block_than_the_inscription_carries_is_an_error() {
        let mut chain = Chain::new(20)
            .config_at(1, &[key(1), key(2)])
            .config_at(4, &[key(2)]);
        let mut index = read_through(&mut chain, 40);
        for block in [None, Some(HashType([9; 32]))] {
            let inscribed = InscribedBlock { msg: msg(8), block };
            for at in [
                L1Position::Final {
                    inscribed,
                    slot: 16,
                },
                L1Position::FinalAncestor {
                    inscribed,
                    descendant_slot: 24,
                },
            ] {
                assert!(matches!(
                    judge(&mut chain, &mut index, at, &[key(1)]),
                    Err(Error::InscriptionMismatch(_))
                ));
            }
        }
    }

    #[test]
    fn covered_configs_need_no_read() {
        let mut chain = Chain::new(400).config_at(1, &[key(2)]);
        let mut index = read_through(&mut chain, 800);
        assert_eq!(
            judge(&mut chain, &mut index, at_height(300), &[key(1)]).unwrap(),
            [key(1)].into()
        );
        assert_eq!(
            chain.reads, 5,
            "the anchor, three parents and the last one's slot should be read"
        );
    }

    #[test]
    fn a_config_past_the_covered_slots_is_read_from_l1() {
        // The re-add at height 200 was not final when the index was read.
        let mut chain = Chain::new(400)
            .config_at(1, &[key(2)])
            .config_at(200, &[key(1), key(2)]);
        let mut index = read_through(&mut chain, 300);
        assert!(
            judge(&mut chain, &mut index, at_height(250), &[key(1)])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn an_empty_index_reads_each_slot_once() {
        let mut chain = Chain::new(400).config_at(1, &[key(2)]);
        let mut index = ConfigIndex::empty();
        let keys = [key(1)];

        assert_eq!(
            judge(&mut chain, &mut index, at_height(300), &keys).unwrap(),
            keys.into()
        );
        assert_eq!(
            chain.reads, 13,
            "three scans from the LIB to the anchor, the anchor, three parents, the last one's \
             slot and five scans down to the config should be read"
        );

        chain.reads = 0;
        assert_eq!(
            judge(&mut chain, &mut index, at_height(250), &keys).unwrap(),
            keys.into()
        );
        assert_eq!(
            chain.reads, 5,
            "the anchor, three parents and the last one's slot should be read"
        );
    }

    #[test]
    fn a_search_cut_short_resumes_where_it_stopped() {
        let mut chain = Chain::new(400).config_at(1, &[key(2)]);
        // The third scan down fails.
        chain.failing_read = Some(11);
        let mut index = ConfigIndex::empty();
        let keys = [key(1)];

        assert!(judge(&mut chain, &mut index, at_height(300), &keys).is_err());

        chain.reads = 0;
        assert_eq!(
            judge(&mut chain, &mut index, at_height(300), &keys).unwrap(),
            keys.into()
        );
        assert_eq!(
            chain.reads, 8,
            "the anchor, three parents, the last one's slot and the three scans not made yet should \
             be read"
        );
    }

    #[test]
    fn a_restored_index_reads_only_the_slots_after_it() {
        let mut chain = Chain::new(400).config_at(1, &[key(2)]);
        let bytes = borsh::to_vec(&read_through(&mut chain, 500)).unwrap();
        // The checkpoint was final through slot 600.
        let mut index: ConfigIndex = borsh::from_slice(&bytes).unwrap();
        chain.lib_slot = 600;
        futures::executor::block_on(index.follow_lib(&mut chain, 600)).unwrap();
        assert_eq!(chain.reads, 1, "slots 501 to 600 should be read");

        chain.reads = 0;
        let keys = [key(1)];
        assert_eq!(
            judge(&mut chain, &mut index, at_height(300), &keys).unwrap(),
            keys.into()
        );
        assert_eq!(
            chain.reads, 5,
            "the anchor, three parents and the last one's slot should be read"
        );
    }

    #[test]
    fn nothing_is_read_for_no_keys() {
        let mut chain = Chain::new(10);
        assert!(verdict(&mut chain, at_height(8), &[]).is_empty());
        assert_eq!(chain.reads, 0);
    }
}
