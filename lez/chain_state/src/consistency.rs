//! Startup check that a local store still belongs to the chain the connected
//! channel serves.

use block_execution::Tip;
use common::HashType;
use lee_core::BlockId;
use logos_blockchain_zone_sdk::Slot;

/// Result of comparing a caller's stored chain against the channel.
pub enum ChainConsistency {
    /// Channel still serves our anchor block (the stored tip position, or the
    /// parked block while stalled).
    Consistent,
    /// We could not determine the outcome due to one of:
    ///
    /// - cold store (no anchor to compare at)
    /// - the channel served only blocks newer than the anchor
    /// - or the channel read was inconclusive (timeout / error / empty stream)
    ///
    /// NOTE: None of these prove a reset, so the caller proceeds.
    /// A genuine divergence is still caught later when applying the channel history.
    Inconclusive,
    /// Positive evidence that the channel is a different chain than the store.
    ///
    /// Details in [`ChainMismatch`], and impl's Display trait.
    Inconsistent(ChainMismatch),
}

/// The evidence behind a [`ChainConsistency::Inconsistent`].
#[derive(Debug, Clone)]
pub enum ChainMismatch {
    /// The channel serves a different block at the anchor's id.
    Block {
        ours: (BlockId, HashType),
        channel: (BlockId, HashType),
    },
    /// The channel serves a block at/below the anchor's id past the anchor
    /// slot; on the same chain those ids live at earlier slots.
    ReinscribedBlock {
        channel: (BlockId, HashType),
        slot: Slot,
        anchor_slot: Slot,
    },
    /// The channel has content past the anchor slot but no longer the
    /// inscription we anchored on.
    AnchorSlotChanged { anchor_slot: Slot },
    /// The channel does not exist on the connected chain.
    ChannelMissing,
    /// The channel's history ends before the anchor slot.
    ChannelBehindAnchor { tip_slot: Slot, anchor_slot: Slot },
}

impl std::fmt::Display for ChainMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Block { ours, channel } => write!(
                f,
                "stored block {} {} != channel block {} {}",
                ours.0, ours.1, channel.0, channel.1
            ),
            Self::ReinscribedBlock {
                channel,
                slot,
                anchor_slot,
            } => write!(
                f,
                "channel re-serves block {} {} at slot {} past our anchor slot {}",
                channel.0,
                channel.1,
                slot.into_inner(),
                anchor_slot.into_inner()
            ),
            Self::AnchorSlotChanged { anchor_slot } => write!(
                f,
                "channel content at slot {} no longer includes the inscription we parked on",
                anchor_slot.into_inner()
            ),
            Self::ChannelMissing => write!(f, "channel does not exist on the connected chain"),
            Self::ChannelBehindAnchor {
                tip_slot,
                anchor_slot,
            } => write!(
                f,
                "channel tip slot {} is behind our anchor slot {}",
                tip_slot.into_inner(),
                anchor_slot.into_inner()
            ),
        }
    }
}

/// A block that must still be inscribed at `slot` if the channel is the chain
/// the store was built from: the tip at the read cursor, or the recorded
/// parked block while stalled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    slot: Slot,
    /// The anchor block's `(id, hash)`.
    ///
    /// `None` when anchored on an undeserializable inscription (no header was recorded).
    block: Option<(BlockId, HashType)>,
}

impl Anchor {
    /// Builds an anchor at `slot` on the block `(id, hash)`, or a headerless
    /// anchor (`None`) when only the slot is known.
    #[must_use]
    pub const fn new(slot: Slot, block: Option<(BlockId, HashType)>) -> Self {
        Self { slot, block }
    }

    /// Probes a channel message read at/after the anchor slot. `block_tip` is the id and hash of
    /// the block the message carries, [`None`] when it is not a decodable block. See
    /// [`verify_chain_consistency`].
    fn probe_anchor_slot(&self, block_tip: Option<Tip>, slot: Slot) -> AnchorProbe {
        if slot < self.slot {
            return AnchorProbe::KeepLooking;
        }
        let Some((anchor_id, anchor_hash)) = self.block else {
            // Anchored on an undeserializable inscription: any message still
            // present at that slot means the history is intact.
            return if slot == self.slot {
                AnchorProbe::SameChain
            } else {
                AnchorProbe::Mismatch(ChainMismatch::AnchorSlotChanged {
                    anchor_slot: self.slot,
                })
            };
        };
        let Some(tip) = block_tip else {
            return AnchorProbe::KeepLooking;
        };
        let (id, hash) = (tip.block_id, tip.hash);
        if id == anchor_id {
            return if hash == anchor_hash {
                AnchorProbe::SameChain
            } else {
                AnchorProbe::Mismatch(ChainMismatch::Block {
                    ours: (anchor_id, anchor_hash),
                    channel: (id, hash),
                })
            };
        }
        if id > anchor_id {
            return AnchorProbe::Bail;
        }
        if slot == self.slot {
            // Older ids can share the anchor's slot on the same chain.
            return AnchorProbe::KeepLooking;
        }
        // An id below the anchor served past the anchor slot is impossible on the
        // same chain, even if the content is identical (deterministic genesis).
        AnchorProbe::Mismatch(ChainMismatch::ReinscribedBlock {
            channel: (id, hash),
            slot,
            anchor_slot: self.slot,
        })
    }
}

/// Classifies a stored chain against the channel one message at a time.
///
/// The shared driver behind both consistency consumers:
/// [`verify_chain_consistency`] runs it over a channel it reads itself, while a
/// caller that already streams the channel history (e.g. a reconstructing
/// sequencer) feeds it the same messages it replays. Run [`Self::check_frontier`]
/// once the channel tip is known, then feed messages in slot order via
/// [`Self::observe`] until a verdict is reached.
pub struct AnchorConsistencyCheck {
    anchor: Anchor,
    verdict: Option<ChainConsistency>,
}

impl AnchorConsistencyCheck {
    /// New checker for `anchor` with an undetermined verdict.
    #[must_use]
    pub const fn new(anchor: Anchor) -> Self {
        Self {
            anchor,
            verdict: None,
        }
    }

    /// Applies the frontier check against a known channel tip. Skip it when the
    /// tip could not be read, leaving the verdict to the message scan.
    pub fn check_frontier(&mut self, channel_tip_slot: Option<Slot>) {
        if self.verdict.is_none() {
            self.verdict = frontier_verdict(self.anchor.slot, channel_tip_slot)
                .map(ChainConsistency::Inconsistent);
        }
    }

    /// Feeds the next channel message in slot order. `block_tip` is the id and hash of the block
    /// the message carries, [`None`] when it is not a decodable block. Returns the verdict once
    /// it is known so the caller can stop, or `None` while still undetermined.
    pub fn observe(&mut self, block_tip: Option<Tip>, slot: Slot) -> Option<&ChainConsistency> {
        if self.verdict.is_none() {
            self.verdict = match self.anchor.probe_anchor_slot(block_tip, slot) {
                AnchorProbe::SameChain => Some(ChainConsistency::Consistent),
                AnchorProbe::Mismatch(mismatch) => Some(ChainConsistency::Inconsistent(mismatch)),
                AnchorProbe::Bail => Some(ChainConsistency::Inconclusive),
                AnchorProbe::KeepLooking => None,
            };
        }
        self.verdict.as_ref()
    }

    /// The verdict reached so far, or `None` while undetermined.
    #[must_use]
    pub const fn verdict(&self) -> Option<&ChainConsistency> {
        self.verdict.as_ref()
    }

    /// Consumes the checker, defaulting an undetermined verdict (the anchor slot
    /// was never observed) to [`ChainConsistency::Inconclusive`].
    #[must_use]
    pub fn finish(self) -> ChainConsistency {
        self.verdict.unwrap_or(ChainConsistency::Inconclusive)
    }
}

/// What a single channel message tells the anchored consistency check.
enum AnchorProbe {
    /// The anchor is still in place: same chain.
    SameChain,
    Mismatch(ChainMismatch),
    /// Only newer ids past the anchor: plausible on the same chain, so stop
    /// scanning without a verdict.
    Bail,
    KeepLooking,
}

/// Checks the channel frontier against the anchor slot.
///
/// The anchor block was finalized at `anchor_slot`, so on the same chain the
/// channel tip can never be behind it, and the channel must exist.
fn frontier_verdict(anchor_slot: Slot, channel_tip_slot: Option<Slot>) -> Option<ChainMismatch> {
    match channel_tip_slot {
        None => Some(ChainMismatch::ChannelMissing),
        Some(tip_slot) if tip_slot < anchor_slot => Some(ChainMismatch::ChannelBehindAnchor {
            tip_slot,
            anchor_slot,
        }),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use common::block::{Block, HashableBlockData};

    use super::*;

    fn test_block(block_id: BlockId, timestamp: u64) -> Block {
        HashableBlockData {
            block_id,
            prev_block_hash: HashType([0; 32]),
            timestamp,
            transactions: vec![],
            receipts: Vec::new(),
        }
        .into_pending_block()
    }

    fn anchor_for(block: &Block, slot: Slot) -> Anchor {
        Anchor::new(slot, Some((block.header.block_id, block.header.hash)))
    }

    #[test]
    fn probe_finds_anchor_block_at_slot() {
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        assert!(matches!(
            anchor.probe_anchor_slot(Some(Tip::from(&tip)), Slot::from(1_000)),
            AnchorProbe::SameChain
        ));
    }

    #[test]
    fn probe_flags_different_block_at_anchor_id() {
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        // Same id, different content (timestamp) => different hash.
        let other = test_block(5, 43);
        assert!(matches!(
            anchor.probe_anchor_slot(Some(Tip::from(&other)), Slot::from(1_000)),
            AnchorProbe::Mismatch(ChainMismatch::Block { .. })
        ));
    }

    #[test]
    fn probe_flags_old_id_reinscribed_past_the_anchor_slot() {
        // A reset chain re-inscribes from genesis at later slots. Even if the
        // content is byte-identical (deterministic genesis), an id at/below
        // the anchor past the anchor slot is impossible on the same chain.
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        let genesis = test_block(1, 0);
        assert!(matches!(
            anchor.probe_anchor_slot(Some(Tip::from(&genesis)), Slot::from(1_001)),
            AnchorProbe::Mismatch(ChainMismatch::ReinscribedBlock { .. })
        ));
    }

    #[test]
    fn probe_skips_older_blocks_sharing_the_anchor_slot() {
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        let earlier = test_block(4, 41);
        assert!(matches!(
            anchor.probe_anchor_slot(Some(Tip::from(&earlier)), Slot::from(1_000)),
            AnchorProbe::KeepLooking
        ));
    }

    #[test]
    fn probe_bails_on_newer_ids_past_the_anchor() {
        // Blocks newer than the anchor are plausible on the same chain (e.g.
        // published while we were down), so they must never count as evidence.
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        let newer = test_block(6, 43);
        assert!(matches!(
            anchor.probe_anchor_slot(Some(Tip::from(&newer)), Slot::from(1_001)),
            AnchorProbe::Bail
        ));
    }

    #[test]
    fn probe_skips_a_message_that_is_not_a_block_for_a_block_anchor() {
        let tip = test_block(5, 42);
        let anchor = anchor_for(&tip, Slot::from(1_000));
        assert!(matches!(
            anchor.probe_anchor_slot(None, Slot::from(1_000)),
            AnchorProbe::KeepLooking
        ));
    }

    /// A headerless anchor was recorded on an undecodable inscription, so that inscription,
    /// still served at the anchor slot, is the evidence of the same chain.
    #[test]
    fn an_undecodable_message_at_the_slot_of_a_headerless_anchor_is_the_same_chain() {
        let mut check = AnchorConsistencyCheck::new(Anchor::new(Slot::from(1_000), None));

        assert!(matches!(
            check.observe(None, Slot::from(1_000)),
            Some(ChainConsistency::Consistent)
        ));
        assert!(matches!(
            check.observe(Some(Tip::from(&test_block(6, 43))), Slot::from(1_001)),
            Some(ChainConsistency::Consistent)
        ));
    }

    #[test]
    fn a_headerless_anchor_with_no_message_at_its_slot_has_changed() {
        let mut check = AnchorConsistencyCheck::new(Anchor::new(Slot::from(1_000), None));

        assert!(matches!(
            check.observe(Some(Tip::from(&test_block(6, 43))), Slot::from(1_001)),
            Some(ChainConsistency::Inconsistent(
                ChainMismatch::AnchorSlotChanged { .. }
            ))
        ));
    }

    #[test]
    fn frontier_flags_missing_channel_and_short_history() {
        assert!(matches!(
            frontier_verdict(Slot::from(1_000), None),
            Some(ChainMismatch::ChannelMissing)
        ));
        assert!(matches!(
            frontier_verdict(Slot::from(1_000), Some(Slot::from(999))),
            Some(ChainMismatch::ChannelBehindAnchor { .. })
        ));
        assert!(frontier_verdict(Slot::from(1_000), Some(Slot::from(1_000))).is_none());
        assert!(frontier_verdict(Slot::from(1_000), Some(Slot::from(2_000))).is_none());
    }
}
