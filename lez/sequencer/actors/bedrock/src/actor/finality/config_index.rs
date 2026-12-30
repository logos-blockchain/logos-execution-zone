//! The channel's final configs, each read from a block shown to be on the chain under the LIB.

use std::{collections::BTreeMap, io, ops::Range};

use borsh::{BorshDeserialize, BorshSerialize};
use logos_blockchain_zone_sdk::node_types::HeaderId;

use super::{Below, BlockPoint, BlockSummary, ChainPart, L1Reader};
use crate::{Result, error::Error};

/// Slots one read of final blocks spans.
const READ_SLOTS: u64 = 100;

/// Covered final slots an index gains before [`ConfigIndex::due_to_store`] returns `true` again.
const STORE_SLOTS: u64 = 1000;

/// The channel's configs in the final slots under a LIB, down to the lowest slot a verdict needed.
///
/// Everything in it was reached from the LIB by parent links, so it is of the chain under that LIB
/// and lacks no block. A newer LIB is linked to the older one before anything is taken from it.
/// What zone-sdk reports final does not count: it does not tell slots with no config from slots
/// whose blocks the node left out.
///
/// The LIB is the node's word. That it is final is not shown here.
#[derive(Clone, Debug)]
pub struct ConfigIndex {
    /// The slots read under the newest LIB followed.
    current: Option<Segment>,
    /// The slots read under an older LIB, which [`Self::current`] was not read down to yet. Read
    /// back from the store, or left behind by the LIB.
    older: Option<Segment>,
    /// The covered slots and config count when [`Self::due_to_store`] last returned `true`, or
    /// when the index was read back.
    stored: (Range<u64>, usize),
}

/// Final slots with no gap, from a block that was the LIB down.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct Segment {
    /// The slots whose blocks were all read.
    covered: Range<u64>,
    /// The key list of the last config in each block holding one, by slot.
    config_keys: BTreeMap<u64, Vec<[u8; 32]>>,
    /// Blocks on the chain by slot, the top one last, no covered slot more than [`READ_SLOTS`]
    /// under one.
    blocks: BTreeMap<u64, StoredId>,
    /// The block to read on down from: the first under the covered slots, or the lowest in them
    /// while its parent can't be read. `None` once slot 0 was read.
    next: Option<(u64, StoredId)>,
}

/// A [`HeaderId`] as stored.
type StoredId = [u8; 32];

impl Segment {
    fn at(top: BlockPoint) -> Self {
        let id = top.id.into();
        let end = top.slot.saturating_add(1);
        Self {
            covered: end..end,
            config_keys: BTreeMap::new(),
            blocks: [(top.slot, id)].into(),
            next: Some((top.slot, id)),
        }
    }

    fn top(&self) -> Option<BlockPoint> {
        self.blocks.last_key_value().map(point)
    }

    /// Whether the parts agree. One that was stored may be damaged.
    fn is_well_formed(&self) -> bool {
        let Range { start, end } = self.covered;
        let known = |slot: &u64| self.covered.contains(slot);
        start < end
            && self
                .top()
                .is_some_and(|top| top.slot.checked_add(1) == Some(end))
            && self.config_keys.keys().all(known)
            && self.blocks.keys().all(known)
            && self.next.is_none_or(|(slot, _)| slot <= start)
            && (self.next.is_some() || start == 0)
    }

    /// Reads on down, not under slot `floor`. `below` is a block looked for there.
    ///
    /// An error says why no block was read that was not before.
    async fn read_down<R: L1Reader>(
        &mut self,
        reader: &mut R,
        floor: u64,
        below: Option<BlockPoint>,
    ) -> Result<()> {
        let Some((slot, id)) = self.next else {
            return Ok(());
        };
        let top = BlockPoint {
            slot,
            id: id.into(),
        };
        let from = slot
            .saturating_sub(READ_SLOTS.saturating_sub(1))
            .max(floor)
            .min(slot);
        let ChainPart {
            block_summaries,
            below,
        } = reader.chain_down_to(top, from, below).await?;

        let start_before = self.covered.start;
        for block_summary in &block_summaries {
            if let Some(keys) = block_summary.config_keys.last() {
                self.config_keys.insert(block_summary.slot, keys.clone());
            }
        }
        if !block_summaries.is_empty() {
            self.blocks.insert(slot, id);
        }
        match below {
            Below::Block(block) => {
                // The links pass over the slots between.
                self.covered.start = block.slot.saturating_add(1);
                self.next = Some((block.slot, block.id.into()));
            }
            Below::Nothing => {
                self.covered.start = 0;
                self.next = None;
            }
            Below::Unread(err) => {
                // The slots down to the lowest block read are known all the same.
                let Some(lowest) = block_summaries.first() else {
                    return Err(err);
                };
                self.covered.start = lowest.slot;
                self.next = Some((lowest.slot, lowest.id.into()));
                if self.covered.start >= start_before {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Adds the slots of `older`, whose top block this segment was read down to.
    fn join(&mut self, older: Self) {
        self.covered.start = older.covered.start;
        self.next = older.next;
        self.config_keys.extend(older.config_keys);
        let lowest = self.blocks.first_key_value().map(|(slot, _)| *slot);
        let mut blocks = older.blocks;
        // The LIB moves a few slots at a time, so not every one it was at is kept.
        if let Some((top, id)) = blocks.pop_last() {
            let under = blocks.last_key_value().map_or(0, |(slot, _)| *slot);
            if lowest.is_none_or(|lowest| lowest.saturating_sub(under) > READ_SLOTS) {
                blocks.insert(top, id);
            }
        }
        self.blocks.append(&mut blocks);
    }
}

impl ConfigIndex {
    /// An index covering no slot.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            current: None,
            older: None,
            stored: (u64::MAX..u64::MAX, 0),
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.current.is_none() && self.older.is_none()
    }

    /// Whether the index starts lower, holds other configs, or covers [`STORE_SLOTS`] more slots
    /// than when this last returned `true`.
    ///
    /// Not while an older part is still to be linked: what is stored then has it.
    pub fn due_to_store(&mut self) -> bool {
        let (stored_covered, stored_configs) = &self.stored;
        let Some(segment) = self
            .current
            .as_ref()
            .filter(|segment| self.older.is_none() && !segment.covered.is_empty())
        else {
            return false;
        };
        let due = segment.covered.start < stored_covered.start
            || segment.config_keys.len() != *stored_configs
            || segment.covered.end >= stored_covered.end.saturating_add(STORE_SLOTS);
        if due {
            self.stored = (segment.covered.clone(), segment.config_keys.len());
        }
        due
    }

    /// The key list of the latest config at or under the final block `at`, which is shown to be on
    /// the chain under the LIB.
    ///
    /// Slots not covered yet are read from L1, each once.
    pub async fn config_keys_in_effect<R: L1Reader>(
        &mut self,
        reader: &mut R,
        at: BlockPoint,
    ) -> Result<Option<Vec<[u8; 32]>>> {
        if self.final_block_at(reader, at.slot).await? != Some(at.id) {
            return Err(Error::BlockNotFinal(at.id));
        }
        let segment = self.cover(reader, at.slot).await?;
        loop {
            if let Some((_, keys)) = segment.config_keys.range(..=at.slot).next_back() {
                return Ok(Some(keys.clone()));
            }
            if segment.next.is_none() {
                return Ok(None);
            }
            segment.read_down(reader, 0, None).await?;
        }
    }

    /// The summary of the block at the final slot `slot` of the chain under the LIB.
    pub async fn final_block<R: L1Reader>(
        &mut self,
        reader: &mut R,
        slot: u64,
    ) -> Result<BlockSummary> {
        let id = self
            .final_block_at(reader, slot)
            .await?
            .ok_or(Error::FinalBlockMissing(slot))?;
        reader.block_summary(id).await
    }

    /// Links the node's LIB to the slots covered, unless they have the final slot `slot` already.
    /// An empty index is left empty.
    pub async fn follow_lib<R: L1Reader>(&mut self, reader: &mut R, slot: u64) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        self.link(reader, slot).await.map(|_| ())
    }

    /// Links the LIB the node has now to the slots covered. A LIB under them is an error, as the
    /// node has yet to show that it is on their chain, and slots a later one is not linked to
    /// are dropped.
    pub async fn move_to_lib<R: L1Reader>(&mut self, reader: &mut R) -> Result<()> {
        let linked = self.link_older(reader).await;
        let lib = reader.lib().await?;
        if linked.is_err() && self.current.as_ref().and_then(Segment::top) != Some(lib) {
            // The part being linked may be of a node that is gone.
            self.current = None;
        }
        self.move_to(lib)?;
        self.link_older(reader).await
    }

    /// The id of the block at `slot`, `None` if the slot has none.
    async fn final_block_at<R: L1Reader>(
        &mut self,
        reader: &mut R,
        slot: u64,
    ) -> Result<Option<HeaderId>> {
        let segment = self.cover(reader, slot).await?;
        let Some(top) = segment.blocks.range(slot..).next().map(point) else {
            return Err(Error::SlotNotFinal(slot));
        };
        if top.slot == slot {
            return Ok(Some(top.id));
        }
        let ChainPart {
            block_summaries,
            below,
        } = reader.chain_down_to(top, slot, None).await?;
        match (block_summaries.first(), below) {
            (Some(lowest), _) if lowest.slot == slot => Ok(Some(lowest.id)),
            (_, Below::Unread(err)) => Err(err),
            _ => Ok(None),
        }
    }

    /// Covers the slots from the LIB down to `slot`.
    async fn cover<R: L1Reader>(&mut self, reader: &mut R, slot: u64) -> Result<&mut Segment> {
        let segment = self.link(reader, slot).await?;
        while slot < segment.covered.start {
            segment.read_down(reader, 0, None).await?;
        }
        Ok(segment)
    }

    /// Links the node's LIB to the slots covered, unless they have `slot` already.
    async fn link<R: L1Reader>(&mut self, reader: &mut R, slot: u64) -> Result<&mut Segment> {
        let has_slot = |segment: &Segment| slot < segment.covered.end;
        // A part being linked is finished first, so there are never three.
        self.link_older(reader).await?;
        if !self.current.as_ref().is_some_and(has_slot) {
            let lib = reader.lib().await?;
            if slot > lib.slot {
                return Err(Error::SlotNotFinal(slot));
            }
            self.move_to(lib)?;
            self.link_older(reader).await?;
        }
        self.current.as_mut().ok_or(Error::SlotNotFinal(slot))
    }

    /// Starts a new part at `lib`, unless the current one does.
    fn move_to(&mut self, lib: BlockPoint) -> Result<()> {
        let known = self.current.as_ref().or(self.older.as_ref());
        if let Some(top) = known.and_then(Segment::top) {
            // A node behind what was read has yet to show that it is on the same chain.
            if top.slot > lib.slot {
                return Err(Error::SlotNotFinal(top.slot));
            }
            if top == lib && self.current.is_some() {
                return Ok(());
            }
        }
        self.older = self.current.take().or_else(|| self.older.take());
        self.current = Some(Segment::at(lib));
        Ok(())
    }

    /// Reads the current part down to the older one and joins them. An older one that is damaged,
    /// or not of the chain, is dropped.
    async fn link_older<R: L1Reader>(&mut self, reader: &mut R) -> Result<()> {
        let Self { current, older, .. } = self;
        let Some(current) = current else {
            return Ok(());
        };
        let Some(top) = older
            .as_ref()
            .filter(|older| older.is_well_formed())
            .and_then(Segment::top)
        else {
            *older = None;
            return Ok(());
        };
        while let Some((slot, _)) = current.next
            && slot > top.slot
        {
            let floor = top.slot.saturating_add(1);
            current.read_down(reader, floor, Some(top)).await?;
        }
        if current.next.map(|(slot, id)| (slot, HeaderId::from(id))) == Some((top.slot, top.id))
            && let Some(older) = older.take()
        {
            current.join(older);
        }
        *older = None;
        Ok(())
    }

    #[cfg(test)]
    pub fn sample(
        covered: Range<u64>,
        config_keys: impl IntoIterator<Item = (u64, Vec<[u8; 32]>)>,
        top: (u64, [u8; 32]),
        next: Option<(u64, [u8; 32])>,
    ) -> Self {
        let segment = Segment {
            covered,
            config_keys: config_keys.into_iter().collect(),
            blocks: [top].into(),
            next,
        };
        Self {
            current: None,
            older: Some(segment),
            stored: (0..0, 0),
        }
    }
}

/// Stored as the part [`ConfigIndex::due_to_store`] is about.
impl BorshSerialize for ConfigIndex {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.older
            .as_ref()
            .or(self.current.as_ref())
            .serialize(writer)
    }
}

/// Read back as an older part, so that nothing in it is used before the node's LIB is linked to it,
/// and not due to store again right away.
impl BorshDeserialize for ConfigIndex {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let older = Option::<Segment>::deserialize_reader(reader)?;
        let stored = older.as_ref().map_or((u64::MAX..u64::MAX, 0), |segment| {
            (segment.covered.clone(), segment.config_keys.len())
        });
        Ok(Self {
            current: None,
            older,
            stored,
        })
    }
}

fn point((slot, id): (&u64, &StoredId)) -> BlockPoint {
    BlockPoint {
        slot: *slot,
        id: HeaderId::from(*id),
    }
}
