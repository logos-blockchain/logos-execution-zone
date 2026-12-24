//! Two-tier chain state: an irreversible `final` tier, and a `head` the
//! sequencer builds on, derived by folding `final` over the channel's
//! unfinalized message lineage.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    sync::Arc,
};

use borsh::{BorshDeserialize, BorshSerialize};
use common::{
    HashType,
    block::Block,
    transaction::{TxEvents, injected_deposit_op_id},
};
use lee::V03State;
use lee_core::BlockId;
use logos_blockchain_zone_sdk::core::mantle::{NoteId, ops::channel::MsgId};
use sequencer_stake_core::SequencerKey;
use tracing::{error, warn};

use crate::{
    AcceptOutcome, BlockIngestError,
    apply::{Tip, apply_judged_block_to_state, check_injected_deposits, validate_against_tip},
};

/// Attempts at a block whose failure may be transient before it counts as invalid.
const APPLY_ATTEMPTS: usize = 3;

/// One inscription on the channel's message lineage.
#[derive(Clone, Debug)]
pub struct ChannelEntry {
    pub msg: MsgId,
    pub parent: MsgId,
    /// `None` for an entry that carries no block: an empty or undecodable payload.
    pub block: Option<Block>,
    /// Keys `block` may release in full: those absent from the config in effect `finality_depth`
    /// L1 blocks under where it landed and from every config since.
    pub finally_absent_keys: BTreeSet<SequencerKey>,
    /// The slot of the final L1 block holding the entry, `None` until it is reported final.
    pub final_slot: Option<u64>,
    /// Its op's order within `final_slot`, `None` until it is reported final.
    pub final_index: Option<u32>,
    /// The channel notes its L1 tx spends to pin deposits; a pinned deposit precedes it on L1.
    pub pinned_notes: BTreeSet<[u8; 32]>,
}

impl ChannelEntry {
    /// Where the entry sits on final L1, once reported final.
    #[must_use]
    pub fn final_order(&self) -> Option<L1Order> {
        Some(L1Order {
            slot: self.final_slot?,
            index: self.final_index?,
        })
    }
}

/// An op's place on final L1: its slot, then its order in the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct L1Order {
    pub slot: u64,
    pub index: u32,
}

/// What recording one of our own publishes did.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishRecord {
    /// The entry is in the view and its block entered the head.
    Extended,
    /// The entry is in the view but the head did not gain its block.
    Skipped,
    /// The view already holds the entry.
    AlreadyInView,
    /// The view moved past the entry's parent since the block was built.
    Stale,
}

/// A deposit this node saw on L1: the mint it backs, its channel notes, whether it is final, and
/// where when known.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
struct L1Deposit {
    mint: HashType,
    notes: Vec<[u8; 32]>,
    is_final: bool,
    final_at: Option<L1Order>,
}

/// A deposit seen on L1, to record with [`ChainState::record_l1_deposits`].
pub struct L1DepositRecord {
    pub op_id: [u8; 32],
    pub mint: HashType,
    /// Its channel notes, which a pin of it spends. Empty when unknown.
    pub notes: Vec<[u8; 32]>,
    pub is_final: bool,
    pub final_at: Option<L1Order>,
}

/// The persisted form of the view.
#[derive(BorshSerialize, BorshDeserialize)]
struct StoredView {
    final_msg: [u8; 32],
    entries: Vec<StoredEntry>,
    l1_deposits: BTreeMap<[u8; 32], L1Deposit>,
}

#[derive(BorshSerialize, BorshDeserialize)]
struct StoredEntry {
    msg: [u8; 32],
    parent: [u8; 32],
    block: Option<Block>,
    finally_absent_keys: BTreeSet<SequencerKey>,
    pinned_notes: BTreeSet<[u8; 32]>,
}

/// The final tier (irreversible, from `finalized`) and the head, which is
/// always `final_state` folded over `view`.
///
/// `view` is the only unfinalized input. The fold applies every entry whose
/// block extends the tip so far and skips the rest, so every node holding the
/// same view derives the same head, and the pin is the view's last entry.
///
/// Each entry keeps the head it folded to, so a view that changes past an
/// entry refolds from there rather than from `final_state`. The states share
/// structure, so keeping one per entry costs only what each block changed.
pub struct ChainState {
    final_state: V03State,
    final_tip: Option<Tip>,
    /// The final states before `final_state`, oldest first: the state after each of the
    /// finalized blocks below the final tip, one per block id with none missing, at most
    /// `final_history_len` of them. They share structure with `final_state`, so each costs only
    /// what its block changed.
    final_history: VecDeque<(BlockId, V03State)>,
    final_history_len: usize,
    /// The newest finalized entry on the message lineage, block or not.
    final_msg: MsgId,
    /// Blocks the final tier applied since the last [`Self::take_newly_final`].
    newly_final: Vec<Block>,

    /// The unfinalized message lineage, oldest first, chained on `final_msg`.
    view: Vec<ChannelEntry>,
    /// `folds[i]` is the head after folding `view[..=i]`.
    folds: Vec<Fold>,
    /// Deposits seen on L1 and not yet minted final. The view mints any of them, the final tier
    /// only final ones.
    l1_deposits: BTreeMap<[u8; 32], L1Deposit>,
    /// Where the entry being finalized sits on L1, set only during [`Self::apply_finalized_at`].
    finalizing_at: Option<L1Order>,
}

/// Why [`ChainState::final_state_at`] has no state after a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FinalStateUnavailable {
    /// The block is above the final tip, or nothing is final yet.
    #[error("Block {block_id} is not final; the final tip is {final_tip:?}")]
    NotFinal {
        block_id: BlockId,
        final_tip: Option<BlockId>,
    },
    /// The block is final, but below the oldest state the final history keeps.
    #[error(
        "The state after block {block_id} is not kept; the oldest kept is after block {oldest}"
    )]
    NotRetained { block_id: BlockId, oldest: BlockId },
}

/// The head after folding one view entry.
struct Fold {
    state: V03State,
    tip: Option<Tip>,
    /// The events of the entry's block, when the fold applied it.
    applied: Option<Vec<TxEvents>>,
}

impl ChainState {
    /// Fresh state anchored at the genesis/initial state, no blocks applied.
    #[must_use]
    pub const fn new(initial_state: V03State) -> Self {
        Self::from_final(initial_state, None)
    }

    /// State restored from a persisted final tier, with an empty view.
    #[must_use]
    pub const fn from_final(final_state: V03State, final_tip: Option<Tip>) -> Self {
        Self {
            final_state,
            final_tip,
            final_history: VecDeque::new(),
            final_history_len: 0,
            final_msg: MsgId::root(),
            newly_final: Vec::new(),
            view: Vec::new(),
            folds: Vec::new(),
            l1_deposits: BTreeMap::new(),
            finalizing_at: None,
        }
    }

    /// State the sequencer builds its next block on.
    #[must_use]
    pub fn head_state(&self) -> &V03State {
        self.folds
            .last()
            .map_or(&self.final_state, |fold| &fold.state)
    }

    /// A shared handle on the head state, for callers that need to own it.
    #[must_use]
    pub fn share_head_state(&self) -> Arc<V03State> {
        Arc::new(self.head_state().clone())
    }

    /// The last fold's state, or the final state when the view is empty, for
    /// tests to mutate.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn head_state_mut(&mut self) -> &mut V03State {
        self.folds
            .last_mut()
            .map_or(&mut self.final_state, |fold| &mut fold.state)
    }

    #[must_use]
    pub const fn final_state(&self) -> &V03State {
        &self.final_state
    }

    /// Keeps the states after the `blocks` finalized blocks below the final tip from now on, so
    /// [`Self::final_state_at`] answers for them. History is not persisted: it starts at the
    /// final tip the chain is built with.
    #[must_use]
    pub fn with_final_history(mut self, blocks: usize) -> Self {
        self.final_history_len = blocks;
        self.trim_final_history();
        self
    }

    /// The state after the finalized block `block_id`: the final state at the final tip, or one
    /// the final history keeps below it.
    ///
    /// # Errors
    ///
    /// When `block_id` is above the final tip, or below the oldest state the history keeps.
    pub fn final_state_at(&self, block_id: BlockId) -> Result<&V03State, FinalStateUnavailable> {
        let final_tip = self.final_tip.as_ref().map(|tip| tip.block_id);
        match final_tip {
            Some(tip) if block_id == tip => return Ok(&self.final_state),
            Some(tip) if block_id < tip => {}
            _ => {
                return Err(FinalStateUnavailable::NotFinal {
                    block_id,
                    final_tip,
                });
            }
        }
        let oldest = self
            .final_history
            .front()
            .map_or(final_tip, |(oldest, _)| Some(*oldest));
        let Some(oldest) = oldest.filter(|oldest| *oldest <= block_id) else {
            return Err(FinalStateUnavailable::NotRetained {
                block_id,
                oldest: oldest.unwrap_or(block_id),
            });
        };
        // The history has no gaps, so the state after `block_id` sits `block_id - oldest` in.
        let kept = block_id
            .checked_sub(oldest)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|index| self.final_history.get(index));
        match kept {
            Some((kept_id, state)) if *kept_id == block_id => Ok(state),
            _ => Err(FinalStateUnavailable::NotRetained { block_id, oldest }),
        }
    }

    /// The ids of the oldest and the newest finalized block [`Self::final_state_at`] answers
    /// for, `None` before any block is final.
    #[must_use]
    pub fn final_state_range(&self) -> Option<(BlockId, BlockId)> {
        let tip = self.final_tip.as_ref()?.block_id;
        let oldest = self
            .final_history
            .front()
            .map_or(tip, |(oldest, _)| *oldest);
        Some((oldest, tip))
    }

    /// Moves the final state the tier leaves into the history.
    fn retain_final(&mut self, block_id: BlockId, state: V03State) {
        if self.final_history_len == 0 {
            return;
        }
        // A tier that moved by more than one block, or back, would leave a gap.
        if self
            .final_history
            .back()
            .is_some_and(|(newest, _)| newest.checked_add(1) != Some(block_id))
        {
            self.final_history.clear();
        }
        self.final_history.push_back((block_id, state));
        self.trim_final_history();
    }

    fn trim_final_history(&mut self) {
        while self.final_history.len() > self.final_history_len {
            self.final_history.pop_front();
        }
    }

    /// A shared handle on the final state, for callers that need to own it.
    #[must_use]
    pub fn share_final_state(&self) -> Arc<V03State> {
        Arc::new(self.final_state.clone())
    }

    /// Parent the next produced block must chain on.
    #[must_use]
    pub fn head_tip(&self) -> Option<Tip> {
        self.folds
            .last()
            .map_or_else(|| self.final_tip.clone(), |fold| fold.tip.clone())
    }

    /// The blocks the head holds above the final tier.
    pub fn head_blocks(&self) -> impl Iterator<Item = &Block> {
        self.view
            .iter()
            .zip(&self.folds)
            .filter(|(_, fold)| fold.applied.is_some())
            .filter_map(|(entry, _)| entry.block.as_ref())
    }

    /// Parent the next inscription must chain on: the view's last entry.
    #[must_use]
    pub fn pin(&self) -> MsgId {
        self.view.last().map_or(self.final_msg, |entry| entry.msg)
    }

    /// Every block the final tier applied since the last call, ancestors a
    /// finalized entry pulled in included.
    pub fn take_newly_final(&mut self) -> Vec<Block> {
        std::mem::take(&mut self.newly_final)
    }

    #[must_use]
    pub const fn final_msg(&self) -> MsgId {
        self.final_msg
    }

    /// The first view entry not chained on the one before it, or on
    /// `final_msg` for the first. Entries the tier already holds are skipped.
    #[must_use]
    pub fn check_for_gaps_in_lineage(&self) -> Option<&ChannelEntry> {
        let final_id = self.final_tip.as_ref().map(|tip| tip.block_id);
        let settled = |entry: &ChannelEntry| {
            entry
                .block
                .as_ref()
                .is_some_and(|block| final_id.is_some_and(|id| block.header.block_id <= id))
        };
        let start = self
            .view
            .iter()
            .position(|entry| !settled(entry))
            .unwrap_or(self.view.len());
        // The first kept entry chains on the last skipped one, not on `final_msg`.
        let mut parent = start
            .checked_sub(1)
            .map_or(self.final_msg, |prev| self.view[prev].msg);
        self.view[start..].iter().find(|entry| {
            let gap = entry.parent != parent;
            parent = entry.msg;
            gap
        })
    }

    #[must_use]
    pub fn view(&self) -> &[ChannelEntry] {
        &self.view
    }

    /// The held entry `msg` and the held entries it chains on, nearest first.
    #[must_use]
    pub fn held_lineage(&self, msg: MsgId) -> Vec<ChannelEntry> {
        let mut lineage = Vec::new();
        let mut next = msg;
        while lineage.len() < self.view.len()
            && let Some(entry) = self.view.iter().find(|entry| entry.msg == next)
        {
            next = entry.parent;
            lineage.push(entry.clone());
        }
        lineage
    }

    /// Gives each held entry named in `finally_absent_keys` its keys, refolding the view from the
    /// first one that changes.
    pub fn set_finally_absent_keys(
        &mut self,
        finally_absent_keys: impl IntoIterator<Item = (MsgId, BTreeSet<SequencerKey>)>,
    ) {
        let mut first_changed: Option<usize> = None;
        for (msg, keys) in finally_absent_keys {
            let Some((idx, entry)) = self
                .view
                .iter_mut()
                .enumerate()
                .find(|(_, entry)| entry.msg == msg)
            else {
                continue;
            };
            if entry.finally_absent_keys != keys {
                entry.finally_absent_keys = keys;
                first_changed = Some(first_changed.map_or(idx, |first| first.min(idx)));
            }
        }
        if let Some(idx) = first_changed {
            self.fold_from(idx);
        }
    }

    /// Records deposits seen on L1, refolding the view from the first entry that mints one that is
    /// new or just became final.
    pub fn record_l1_deposits(&mut self, deposits: impl IntoIterator<Item = L1DepositRecord>) {
        let mut changed = HashSet::new();
        for record in deposits {
            let deposit = self.l1_deposits.entry(record.op_id).or_insert_with(|| {
                changed.insert(record.op_id);
                L1Deposit {
                    mint: record.mint,
                    notes: Vec::new(),
                    is_final: false,
                    final_at: None,
                }
            });
            if deposit.notes.is_empty() && !record.notes.is_empty() {
                deposit.notes = record.notes;
                changed.insert(record.op_id);
            }
            if record.is_final && !deposit.is_final {
                deposit.is_final = true;
                changed.insert(record.op_id);
            }
            deposit.final_at = deposit.final_at.or(record.final_at);
        }
        let first_minting = self.view.iter().position(|entry| {
            entry.block.as_ref().is_some_and(|block| {
                block
                    .body
                    .transactions
                    .iter()
                    .filter_map(injected_deposit_op_id)
                    .any(|op_id| changed.contains(&op_id))
            })
        });
        if let Some(idx) = first_minting {
            self.fold_from(idx);
        }
    }

    /// Whether a deposit with this op id is recorded, final or not.
    #[must_use]
    pub fn knows_l1_deposit(&self, op_id: &[u8; 32]) -> bool {
        self.l1_deposits.contains_key(op_id)
    }

    /// Forgets non-final deposits neither kept nor minted in the view: ones a reorg dropped.
    pub fn retain_unfinal_l1_deposits(&mut self, keep: impl Fn(&[u8; 32]) -> bool) {
        let minted_in_view: HashSet<[u8; 32]> = self
            .view
            .iter()
            .filter_map(|entry| entry.block.as_ref())
            .flat_map(|block| {
                block
                    .body
                    .transactions
                    .iter()
                    .filter_map(injected_deposit_op_id)
            })
            .collect();
        self.l1_deposits.retain(|op_id, deposit| {
            deposit.is_final || keep(op_id) || minted_in_view.contains(op_id)
        });
    }

    #[must_use]
    pub fn final_tip(&self) -> Option<Tip> {
        self.final_tip.clone()
    }

    /// The view and `final_msg` in their persisted form. A skipped entry keeps its block: a
    /// deposit recorded later can back it.
    #[must_use]
    pub fn encode_view(&self) -> Vec<u8> {
        let stored = StoredView {
            final_msg: self.final_msg.into(),
            entries: self
                .view
                .iter()
                .map(|entry| StoredEntry {
                    msg: entry.msg.into(),
                    parent: entry.parent.into(),
                    block: entry.block.clone(),
                    finally_absent_keys: entry.finally_absent_keys.clone(),
                    pinned_notes: entry.pinned_notes.clone(),
                })
                .collect(),
            l1_deposits: self.l1_deposits.clone(),
        };
        borsh::to_vec(&stored).expect("view serializes")
    }

    /// Installs a persisted view on the restored final tier and folds it.
    pub fn restore_view(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        let stored = StoredView::try_from_slice(bytes)?;
        self.l1_deposits = stored.l1_deposits;
        self.final_msg = MsgId::from(stored.final_msg);
        self.view = stored
            .entries
            .into_iter()
            .map(|entry| ChannelEntry {
                msg: MsgId::from(entry.msg),
                parent: MsgId::from(entry.parent),
                block: entry.block,
                finally_absent_keys: entry.finally_absent_keys,
                final_slot: None,
                final_index: None,
                pinned_notes: entry.pinned_notes,
            })
            .collect();
        self.fold_from(0);
        Ok(())
    }

    /// Entries that entered the view, on a channel update that dropped nothing.
    pub fn apply_extension(&mut self, adopted: Vec<ChannelEntry>) {
        for entry in adopted {
            // The sdk re-reports held entries after a restart.
            if self.view.iter().any(|held| held.msg == entry.msg) {
                continue;
            }
            if entry.parent != self.pin() {
                warn!(
                    msg_id = %entry.msg,
                    parent = %entry.parent,
                    pin = %self.pin(),
                    "Adopted channel entry does not chain on the pin"
                );
            }
            self.push(entry);
        }
    }

    /// The whole view at the new tip, on a channel update that dropped entries.
    pub fn apply_conflict(&mut self, canonical: Vec<ChannelEntry>) {
        let mut seen = HashSet::new();
        let canonical: Vec<ChannelEntry> = canonical
            .into_iter()
            .filter(|entry| seen.insert(entry.msg))
            .collect();
        let mut parent = self.final_msg;
        for entry in &canonical {
            if entry.parent != parent {
                warn!(
                    msg_id = %entry.msg,
                    parent = %entry.parent,
                    expected_parent = %parent,
                    "Channel view entry does not chain on the previous one"
                );
            }
            parent = entry.msg;
        }
        // The entries both views hold with the same verdict keep their folds: a `MsgId` commits to
        // its payload, so the same id carries the same block. Its pins ride in the L1 tx instead.
        let fork = self
            .view
            .iter()
            .zip(&canonical)
            .take_while(|(held, entry)| {
                held.msg == entry.msg
                    && held.finally_absent_keys == entry.finally_absent_keys
                    && held.pinned_notes == entry.pinned_notes
            })
            .count();
        self.view = canonical;
        self.fold_from(fork);
    }

    /// Records an inscription of ours, which chains on the pin it was built on.
    pub fn record_publish(&mut self, entry: ChannelEntry) -> PublishRecord {
        if self.view.iter().any(|held| held.msg == entry.msg) {
            return PublishRecord::AlreadyInView;
        }
        let hash = entry.block.as_ref().map(|block| block.header.hash);
        let in_head = |chain: &Self| {
            chain
                .head_blocks()
                .any(|block| Some(block.header.hash) == hash)
        };
        let held_before = in_head(self);
        let on_pin = entry.parent == self.pin();
        if !on_pin && !self.insert_before_child(&entry) {
            return PublishRecord::Stale;
        }
        if on_pin {
            self.push(entry);
        }
        if !held_before && in_head(self) {
            PublishRecord::Extended
        } else {
            PublishRecord::Skipped
        }
    }

    /// [`Self::apply_finalized`] for an entry at `at` on L1: only deposits before it back its
    /// mints. A held ancestor it finalizes is judged at `at` too.
    pub fn apply_finalized_at(
        &mut self,
        msg: MsgId,
        parent: MsgId,
        block: Option<&Block>,
        finally_absent_keys: &BTreeSet<SequencerKey>,
        at: Option<L1Order>,
    ) -> Option<AcceptOutcome> {
        let outer = std::mem::replace(&mut self.finalizing_at, at);
        let outcome = self.apply_finalized(msg, parent, block, finally_absent_keys);
        self.finalizing_at = outer;
        outcome
    }

    /// A finalized entry chained on `parent`. Returns the final tier's outcome
    /// for its block, `None` when it carries none. `final_msg` moves only to an
    /// entry chained on it; anything else leaves the view if held, and its
    /// block still applies to the final tier.
    pub fn apply_finalized(
        &mut self,
        msg: MsgId,
        parent: MsgId,
        block: Option<&Block>,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> Option<AcceptOutcome> {
        // Finality is prefix-monotone: the held entries this one chains on
        // finalize first, found by parent link since a stale re-report can
        // sit out of order in the view.
        if let Some(ancestor) = self.view.iter().find(|entry| entry.msg == parent).cloned() {
            self.apply_finalized(
                ancestor.msg,
                ancestor.parent,
                ancestor.block.as_ref(),
                &ancestor.finally_absent_keys,
            );
        }

        if parent != self.final_msg {
            let outcome = self.apply_finalized_redelivery(msg, block, finally_absent_keys);
            if let (Some(AcceptOutcome::Applied(_)), Some(block)) = (&outcome, block) {
                error!(
                    block_id = block.header.block_id,
                    msg_id = %msg,
                    "Block in a finalized message extended the final tier"
                );
            }
            return outcome;
        }

        self.apply_reconstructed(msg, block, finally_absent_keys)
    }

    /// A finalized entry read in lineage order during reconstruction, so it
    /// always becomes the final entry.
    pub fn apply_reconstructed(
        &mut self,
        msg: MsgId,
        block: Option<&Block>,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> Option<AcceptOutcome> {
        let outcome = block.map(|block| self.apply_final_block(block, finally_absent_keys));
        self.advance_final_msg(msg);
        outcome
    }

    /// A finalized entry not chained on `final_msg`: its block applies to the
    /// final tier, `final_msg` stays, and a held copy leaves the view.
    pub fn apply_finalized_redelivery(
        &mut self,
        msg: MsgId,
        block: Option<&Block>,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> Option<AcceptOutcome> {
        // TODO: Drop this apply once host failures retry until they succeed (see
        // `BlockIngestError::is_retryable`) and a store restored with a root `final_msg`
        // over a held tier is repaired elsewhere.
        let outcome = block.map(|block| self.apply_final_block(block, finally_absent_keys));
        let held_at = self.view.iter().position(|entry| entry.msg == msg);
        if let Some(idx) = held_at {
            self.view.remove(idx);
        }
        // The folds sit on the final tier, so none survives it moving.
        match held_at {
            _ if matches!(outcome, Some(AcceptOutcome::Applied(_))) => self.fold_from(0),
            Some(idx) => self.fold_from(idx),
            None => {}
        }
        outcome
    }

    /// Makes `msg` the final entry and keeps only the view entries chained on it.
    fn advance_final_msg(&mut self, msg: MsgId) {
        let held = self.view.iter().any(|entry| entry.msg == msg);
        self.final_msg = msg;
        let mut lineage = HashSet::from([msg]);
        let mut kept_any = false;
        let mut prefix_only = true;
        let held_len = self.view.len();
        self.view.retain(|entry| {
            let keep = lineage.contains(&entry.parent) && lineage.insert(entry.msg);
            kept_any |= keep;
            // A dropped entry after a kept one means the drop is not a prefix.
            prefix_only &= keep || !kept_any;
            keep
        });
        let dropped = held_len.saturating_sub(self.view.len());
        // The rest of the view keeps its folds only if they sit on the final
        // tier, which they do when the dropped prefix folded to the final tip.
        let on_final = held
            && prefix_only
            && dropped
                .checked_sub(1)
                .is_some_and(|last| self.folds[last].tip == self.final_tip);
        if on_final {
            self.folds.drain(..dropped);
        } else {
            self.fold_from(0);
        }
    }

    /// Inserts `entry` before a held entry chained on it, when it chains on
    /// that entry's predecessor: the view learned of the child first.
    fn insert_before_child(&mut self, entry: &ChannelEntry) -> bool {
        let Some(idx) = self.view.iter().position(|held| held.parent == entry.msg) else {
            return false;
        };
        let before = idx
            .checked_sub(1)
            .map_or(self.final_msg, |prev| self.view[prev].msg);
        if entry.parent != before {
            return false;
        }
        self.view.insert(idx, entry.clone());
        self.fold_from(idx);
        true
    }

    /// Appends `entry` to the view and folds it onto the head.
    fn push(&mut self, entry: ChannelEntry) {
        let idx = self.view.len();
        self.view.push(entry);
        self.fold_from(idx);
    }

    /// Refolds the view from `idx` on, after it changed there.
    fn fold_from(&mut self, idx: usize) {
        self.folds.truncate(idx);
        while let Some(entry) = self.view.get(self.folds.len()) {
            let fold = self.fold_next(entry);
            self.folds.push(fold);
        }
    }

    /// The head after folding `entry` onto the current one.
    fn fold_next(&self, entry: &ChannelEntry) -> Fold {
        let tip = self.head_tip();
        if let Some(block) = &entry.block
            && let Some((state, events)) = fold_block(
                tip.as_ref(),
                block,
                self.head_state(),
                &entry.finally_absent_keys,
                &entry.pinned_notes,
                &self.l1_deposits,
            )
        {
            return Fold {
                state,
                tip: Some(Tip::from(block)),
                applied: Some(events),
            };
        }
        Fold {
            state: self.head_state().clone(),
            tip,
            applied: None,
        }
    }

    /// Applies a finalized block straight to the final tier.
    fn apply_final_block(
        &mut self,
        block: &Block,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> AcceptOutcome {
        // The final tip again is a re-delivery. A block below it cannot be
        // checked against the tier, so it is not taken as final; a different
        // block at the tip height falls through to validation and parks.
        if let Some(tip) = &self.final_tip {
            if block.header.block_id == tip.block_id && block.header.hash == tip.hash {
                return AcceptOutcome::AlreadyApplied;
            }
            if block.header.block_id < tip.block_id {
                return AcceptOutcome::Parked(BlockIngestError::UnexpectedBlockId {
                    expected: tip.block_id.saturating_add(1),
                    got: block.header.block_id,
                });
            }
        }

        if let Err(err) = check_injected_deposits(block, |op_id| {
            self.l1_deposits
                .get(op_id)
                .filter(|deposit| {
                    deposit.is_final
                        && match (deposit.final_at, self.finalizing_at) {
                            (Some(deposit_at), Some(block_at)) => deposit_at < block_at,
                            _ => true,
                        }
                })
                .map(|deposit| deposit.mint)
        }) {
            return AcceptOutcome::Parked(err);
        }

        let applied = match self.folded(block, finally_absent_keys) {
            Some(folded) => Ok(folded),
            None => apply_with_retries(
                self.final_tip.as_ref(),
                block,
                &self.final_state,
                finally_absent_keys,
            ),
        };
        match applied {
            Ok((state, events)) => {
                for op_id in block
                    .body
                    .transactions
                    .iter()
                    .filter_map(injected_deposit_op_id)
                {
                    self.l1_deposits.remove(&op_id);
                }
                let left = std::mem::replace(&mut self.final_state, state);
                if let Some(tip) = self.final_tip.replace(Tip::from(block)) {
                    self.retain_final(tip.block_id, left);
                }
                self.newly_final.push(block.clone());
                AcceptOutcome::Applied(vec![(block.header.block_id, events)])
            }
            Err(err) => AcceptOutcome::Parked(err),
        }
    }

    /// The state and events the fold reached by applying `block`, when that
    /// fold sat on the final tier: `block` extends the final tip, so the head
    /// it was applied to holds the same chain as the final state.
    ///
    /// A block the fold skipped is applied again rather than taken as skipped,
    /// so a transient failure gets another chance before it parks.
    fn folded(
        &self,
        block: &Block,
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> Option<(V03State, Vec<TxEvents>)> {
        validate_against_tip(self.final_tip.as_ref(), block).ok()?;
        self.view.iter().zip(&self.folds).find_map(|(entry, fold)| {
            let events = fold.applied.as_ref()?;
            let held = entry.block.as_ref()?;
            (held.header.hash == block.header.hash
                && entry.finally_absent_keys == *finally_absent_keys)
                .then(|| (fold.state.clone(), events.clone()))
        })
    }
}

/// The bytes `note` is kept as in [`ChannelEntry::pinned_notes`] and deposit records.
#[must_use]
pub fn note_key(note: &NoteId) -> [u8; 32] {
    note.as_bytes()
        .as_ref()
        .try_into()
        .expect("`NoteId` is a 32-byte field element")
}

/// `state` after `block` when it extends `tip`, `None` when the fold skips it.
///
/// A deposit backs a mint once final, or when the entry pins every note of it: the pin is valid on
/// L1 only where the deposit precedes it.
fn fold_block(
    tip: Option<&Tip>,
    block: &Block,
    state: &V03State,
    finally_absent_keys: &BTreeSet<SequencerKey>,
    pinned_notes: &BTreeSet<[u8; 32]>,
    l1_deposits: &BTreeMap<[u8; 32], L1Deposit>,
) -> Option<(V03State, Vec<TxEvents>)> {
    validate_against_tip(tip, block).ok()?;
    check_injected_deposits(block, |op_id| {
        l1_deposits
            .get(op_id)
            .filter(|deposit| {
                deposit.is_final
                    || (!deposit.notes.is_empty()
                        && deposit.notes.iter().all(|note| pinned_notes.contains(note)))
            })
            .map(|deposit| deposit.mint)
    })
    .and_then(|()| apply_with_retries(tip, block, state, finally_absent_keys))
    .inspect_err(|err| {
        warn!(
            block_id = block.header.block_id,
            block_hash = %block.header.hash,
            error = %err,
            "Skipping channel block"
        );
    })
    .ok()
}

/// Applies `block` on a copy of `state`, retrying a failure that may be transient.
fn apply_with_retries(
    tip: Option<&Tip>,
    block: &Block,
    state: &V03State,
    finally_absent_keys: &BTreeSet<SequencerKey>,
) -> Result<(V03State, Vec<TxEvents>), BlockIngestError> {
    let mut attempt = 1;
    loop {
        let mut next = state.clone();
        match validate_against_tip(tip, block)
            .and_then(|()| apply_judged_block_to_state(block, &mut next, Some(finally_absent_keys)))
        {
            Ok(block_events) => return Ok((next, block_events)),
            Err(err) if err.is_retryable() && attempt < APPLY_ATTEMPTS => {
                warn!(
                    block_id = block.header.block_id,
                    attempt,
                    error = %err,
                    "Block failed to apply, retrying"
                );
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use common::{
        HashType,
        test_utils::{create_transaction_native_token_transfer_in, produce_dummy_block},
    };
    use lee::test_utils::TestSigner;
    use testnet_initial_state::{initial_pub_accounts_private_keys, test_initial_state};

    use super::*;

    const INITIAL_TO_BALANCE: u128 = 20_000_000_000_000;
    const NO_RELEASES: &BTreeSet<SequencerKey> = &BTreeSet::new();

    fn msg(n: u8) -> MsgId {
        MsgId::from([n; 32])
    }

    /// The shared initial state with the test producer's reward account claimed,
    /// simulating the stake a real sequencer holds before producing: fee
    /// settlement credits it, and crediting an unclaimed account is rejected.
    fn claimed_initial_state() -> V03State {
        test_initial_state().with_public_accounts([common::test_utils::producer_seed()])
    }

    fn entry(n: u8, parent: MsgId, block: Option<&Block>) -> ChannelEntry {
        ChannelEntry {
            msg: msg(n),
            parent,
            block: block.cloned(),
            finally_absent_keys: BTreeSet::new(),
            final_slot: None,
            final_index: None,
            pinned_notes: BTreeSet::new(),
        }
    }

    fn deposit(
        op_id: [u8; 32],
        mint: HashType,
        is_final: bool,
        final_at: Option<L1Order>,
    ) -> L1DepositRecord {
        L1DepositRecord {
            op_id,
            mint,
            notes: vec![[0xd0; 32]],
            is_final,
            final_at,
        }
    }

    /// Blocks 1..=n chained on one another.
    fn chain_of(n: u64) -> Vec<Block> {
        let mut blocks: Vec<Block> = Vec::new();
        for id in 1..=n {
            let prev = blocks.last().map(|block| block.header.hash);
            blocks.push(produce_dummy_block(id, prev, vec![]));
        }
        blocks
    }

    /// One view entry per block, entry `i + 1` carrying `blocks[i]`.
    fn entries_for(blocks: &[Block]) -> Vec<ChannelEntry> {
        let mut parent = MsgId::root();
        blocks
            .iter()
            .zip(1_u8..)
            .map(|(block, n)| {
                let entry = entry(n, parent, Some(block));
                parent = entry.msg;
                entry
            })
            .collect()
    }

    /// A valid block 2 on `blocks[0]` that differs from `blocks[1]`.
    fn competing_block2(blocks: &[Block]) -> Block {
        let accounts = initial_pub_accounts_private_keys();
        let signer = TestSigner::from(&accounts[0].secret);
        let mut on_block1 = ChainState::new(claimed_initial_state());
        on_block1.apply_extension(vec![entry(1, MsgId::root(), Some(&blocks[0]))]);
        let tx = create_transaction_native_token_transfer_in(
            &on_block1.head_state().zone(),
            accounts[0].account_id,
            0,
            accounts[1].account_id,
            1,
            &signer,
        );
        settled(on_block1.head_state(), 2, blocks[0].header.hash, vec![tx])
    }

    fn head_id(chain: &ChainState) -> Option<u64> {
        chain.head_tip().map(|tip| tip.block_id)
    }

    fn state_bytes(state: &V03State) -> Vec<u8> {
        borsh::to_vec(state).expect("state serializes")
    }

    /// The head equals a fresh fold of `final` over the view.
    fn assert_head_is_the_fold(chain: &ChainState) {
        let mut fresh = ChainState::from_final(chain.final_state().clone(), chain.final_tip());
        fresh.final_msg = chain.final_msg;
        fresh.view = chain.view.clone();
        fresh.fold_from(0);
        let hashes = |of: &ChainState| {
            of.head_blocks()
                .map(|block| block.header.hash)
                .collect::<Vec<_>>()
        };
        assert_eq!(hashes(&fresh), hashes(chain));
        assert_eq!(
            state_bytes(fresh.head_state()),
            state_bytes(chain.head_state()),
            "head_state must equal final_state folded over the view"
        );
    }

    /// Builds a block whose fee transaction settles `txs` against `state`.
    fn settled(
        state: &V03State,
        id: u64,
        prev: HashType,
        txs: Vec<common::transaction::LeeTransaction>,
    ) -> Block {
        use common::{
            block::HashableBlockData,
            test_utils::producer_account_for_testing,
            transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation},
        };
        let timestamp = id.saturating_mul(100);
        let (summary, payout, receipts) =
            crate::apply::derive_block_summary(state, &txs, id, timestamp)
                .expect("test transactions settle");
        let producer = producer_account_for_testing();
        let mut transactions = txs;
        transactions.push(LeeTransaction::Public(fee_invocation(
            summary,
            payout,
            FeePayee::Present(producer),
        )));
        transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
        HashableBlockData {
            block_id: id,
            prev_block_hash: prev,
            timestamp,
            transactions,
            receipts,
        }
        .into_pending_block()
    }

    #[test]
    fn an_extension_advances_the_head_and_the_pin() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));

        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(chain.pin(), msg(2));
        assert!(chain.final_tip().is_none());
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn an_entry_without_a_block_moves_the_pin_but_not_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), None),
            entry(3, msg(2), Some(&blocks[1])),
        ]);

        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(chain.pin(), msg(3));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn an_invalid_block_is_skipped_and_the_next_block_chains_on_the_last_valid_one() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        let broken = produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&broken)),
        ]);
        assert_eq!(head_id(&chain), Some(1));
        assert_eq!(chain.pin(), msg(2));

        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[1]))]);
        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(chain.head_tip().unwrap().hash, blocks[1].header.hash);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_duplicate_height_on_the_channel_never_rewinds_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        let duplicate = competing_block2(&blocks);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&blocks[1])),
            entry(3, msg(2), Some(&duplicate)),
            entry(4, msg(3), Some(&blocks[2])),
        ]);

        assert_eq!(head_id(&chain), Some(3));
        assert_eq!(chain.head_tip().unwrap().hash, blocks[2].header.hash);
        assert_eq!(chain.pin(), msg(4));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn an_adopted_entry_off_the_pin_leaves_a_lineage_gap() {
        let blocks = chain_of(3);
        let entries = entries_for(&blocks);
        let mut chain = ChainState::new(claimed_initial_state());
        assert!(chain.check_for_gaps_in_lineage().is_none());

        chain.apply_extension(vec![entries[0].clone(), entries[2].clone()]);
        assert_eq!(
            chain.check_for_gaps_in_lineage().map(|entry| entry.msg),
            Some(entries[2].msg)
        );
    }

    #[test]
    fn an_entry_without_a_block_is_no_lineage_gap() {
        let blocks = chain_of(1);
        let entries = entries_for(&blocks);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.apply_extension(vec![entries[0].clone(), entry(9, entries[0].msg, None)]);
        assert!(chain.check_for_gaps_in_lineage().is_none());
    }

    #[test]
    fn a_conflict_seating_already_final_entries_is_no_lineage_gap() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(4);
        finalize_all(&mut chain, &blocks[..3]);

        chain.apply_conflict(entries_for(&blocks));

        assert!(chain.check_for_gaps_in_lineage().is_none());
    }

    #[test]
    fn a_gap_above_already_final_entries_is_still_found() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(4);
        finalize_all(&mut chain, &blocks[..2]);
        let entries = entries_for(&blocks);

        // Entry 3 is missing.
        chain.apply_conflict(vec![
            entries[0].clone(),
            entries[1].clone(),
            entries[3].clone(),
        ]);

        assert_eq!(
            chain.check_for_gaps_in_lineage().map(|entry| entry.msg),
            Some(entries[3].msg)
        );
    }

    #[test]
    fn an_extension_is_appended_as_the_sdk_sends_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));

        // Chained elsewhere: appended all the same, and the fold skips its block.
        let off_pin = competing_block2(&blocks);
        chain.apply_extension(vec![entry(9, msg(1), Some(&off_pin))]);

        assert_eq!(chain.view().len(), 3);
        assert_eq!(chain.pin(), msg(9));
        assert_eq!(chain.head_tip().unwrap().hash, blocks[1].header.hash);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn an_extension_skips_entries_already_in_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));

        // The sdk re-reports the held entries ahead of a new one.
        let mut more = blocks.clone();
        more.push(produce_dummy_block(3, Some(blocks[1].header.hash), vec![]));
        chain.apply_extension(entries_for(&more));

        assert_eq!(chain.view().len(), 3);
        assert_eq!(chain.pin(), msg(3));
        assert_eq!(chain.head_tip().unwrap().hash, more[2].header.hash);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_conflict_rebuilds_the_head_from_the_canonical_chain() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));

        let block2_prime = competing_block2(&blocks);
        chain.apply_conflict(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(12, msg(1), Some(&block2_prime)),
        ]);

        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(chain.head_tip().unwrap().hash, block2_prime.header.hash);
        assert_eq!(chain.pin(), msg(12));
        assert_head_is_the_fold(&chain);
    }

    /// A block-2 deposit in the injected shape, unbacked unless its mint is recorded.
    fn block_minting(op_id: [u8; 32], parent: &Block) -> (Block, HashType) {
        let receipt = lee::Actor::new(lee::AccountId::new([1; 32]), programs::bridge_account_id());
        let mint = common::transaction::LeeTransaction::Public(lee::PublicTransaction::new(
            lee::public_transaction::Message::try_new(
                receipt,
                vec![(receipt, lee::Authority::None)],
                std::collections::BTreeMap::new(),
                bridge_core::Message::Deposit {
                    l1_deposit_op_id: op_id,
                    recipient_id: lee::AccountId::new([3; 32]),
                    amount: 5,
                },
            )
            .expect("a deposit message builds"),
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ));
        let hash = mint.hash();
        (
            produce_dummy_block(2, Some(parent.header.hash), vec![mint]),
            hash,
        )
    }

    #[test]
    fn an_unbacked_deposit_is_skipped_in_the_view_and_parks_final() {
        let mut chain = ChainState::new(claimed_initial_state());
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, _) = block_minting([7; 32], &genesis);
        chain.apply_extension(entries_for(&[genesis, block.clone()]));

        assert_eq!(head_id(&chain), Some(1));
        let outcome = chain.apply_finalized(msg(2), msg(1), Some(&block), NO_RELEASES);
        assert!(matches!(
            outcome,
            Some(AcceptOutcome::Parked(BlockIngestError::UnbackedDeposit {
                tx_index: 0,
                ..
            }))
        ));
    }

    #[test]
    fn a_deposit_seen_only_before_finality_does_not_back_a_final_block() {
        let mut chain = ChainState::new(claimed_initial_state());
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting([7; 32], &genesis);
        chain.record_l1_deposits([deposit([7; 32], mint, false, None)]);
        chain.apply_extension(entries_for(&[genesis, block.clone()]));

        let outcome = chain.apply_finalized(msg(2), msg(1), Some(&block), NO_RELEASES);
        assert!(matches!(
            outcome,
            Some(AcceptOutcome::Parked(
                BlockIngestError::UnbackedDeposit { .. }
            ))
        ));
    }

    /// A block on `parent` minting a deposit that executes, with the mint's hash.
    fn block_minting_for_real(op_id: [u8; 32], parent: &Block) -> (Block, HashType) {
        let recipient = bridge_core::DepositRecipient::Identified(
            TestSigner::from(&initial_pub_accounts_private_keys()[0].secret).evidence(),
        );
        let metadata = borsh::to_vec(&bridge_core::DepositMetadata { recipient }).unwrap();
        let mint = common::transaction::LeeTransaction::Public(
            sequencer_bridge::deposit_mint(op_id, 5, &metadata).unwrap(),
        );
        let hash = mint.hash();
        (
            produce_dummy_block(2, Some(parent.header.hash), vec![mint]),
            hash,
        )
    }

    /// The head tip once `block`, pinned on `pinned_notes`, extends genesis.
    fn head_with_mint(
        chain: &mut ChainState,
        genesis: &Block,
        block: &Block,
        pinned_notes: BTreeSet<[u8; 32]>,
    ) -> Option<u64> {
        let mut entries = entries_for(&[genesis.clone(), block.clone()]);
        entries[1].pinned_notes = pinned_notes;
        chain.apply_extension(entries);
        chain.head_tip().map(|tip| tip.block_id)
    }

    #[test]
    fn a_final_deposit_backs_an_unpinned_mint_in_the_head() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting_for_real([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.record_l1_deposits([deposit([7; 32], mint, true, None)]);

        assert_eq!(
            head_with_mint(&mut chain, &genesis, &block, BTreeSet::new()),
            Some(2)
        );
    }

    #[test]
    fn a_deposit_backs_a_pinned_mint_only_once_its_notes_are_known() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting_for_real([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.record_l1_deposits([L1DepositRecord {
            notes: Vec::new(),
            ..deposit([7; 32], mint, false, None)
        }]);

        assert_eq!(
            head_with_mint(&mut chain, &genesis, &block, BTreeSet::from([[0xd0; 32]])),
            Some(1),
            "a deposit with no notes is pinned by any entry"
        );

        chain.record_l1_deposits([deposit([7; 32], mint, false, None)]);
        assert_eq!(chain.head_tip().map(|tip| tip.block_id), Some(2));
    }

    #[test]
    fn a_pin_of_some_of_a_deposits_notes_backs_no_mint() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting_for_real([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.record_l1_deposits([L1DepositRecord {
            notes: vec![[0xd0; 32], [0xd1; 32]],
            ..deposit([7; 32], mint, false, None)
        }]);

        assert_eq!(
            head_with_mint(&mut chain, &genesis, &block, BTreeSet::from([[0xd0; 32]])),
            Some(1)
        );
    }

    #[test]
    fn recorded_deposits_survive_a_view_restore() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.record_l1_deposits([deposit([7; 32], mint, true, None)]);
        let mut restored = ChainState::new(claimed_initial_state());
        restored.restore_view(&chain.encode_view()).unwrap();
        restored.apply_extension(entries_for(&[genesis]));

        // Backed, so it reaches execution, where the stub deposit fails on its accounts.
        let outcome = restored.apply_finalized(msg(2), msg(1), Some(&block), NO_RELEASES);
        assert!(matches!(
            outcome,
            Some(AcceptOutcome::Parked(
                BlockIngestError::StateTransition { .. }
            ))
        ));
    }

    #[test]
    fn an_entry_keeps_its_pinned_notes_through_a_view_restore() {
        let blocks = chain_of(1);
        let mut pinned = entry(1, MsgId::root(), Some(&blocks[0]));
        pinned.pinned_notes = BTreeSet::from([[0xd0; 32]]);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.apply_extension(vec![pinned]);

        let mut restored = ChainState::new(claimed_initial_state());
        restored.restore_view(&chain.encode_view()).unwrap();

        assert_eq!(
            restored.view()[0].pinned_notes,
            BTreeSet::from([[0xd0; 32]])
        );
    }

    #[test]
    fn a_restored_deposit_keeps_its_order_and_backs_no_block_before_it() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        let deposit_at = L1Order { slot: 10, index: 2 };
        chain.record_l1_deposits([deposit([7; 32], mint, true, Some(deposit_at))]);
        // A crash before the checkpoint: the update is read again on the restored view.
        let mut restored = ChainState::new(claimed_initial_state());
        restored.restore_view(&chain.encode_view()).unwrap();
        restored.apply_extension(entries_for(&[genesis]));

        let before = L1Order { slot: 10, index: 1 };
        let outcome =
            restored.apply_finalized_at(msg(2), msg(1), Some(&block), NO_RELEASES, Some(before));
        assert!(matches!(
            outcome,
            Some(AcceptOutcome::Parked(
                BlockIngestError::UnbackedDeposit { .. }
            ))
        ));
    }

    #[test]
    fn only_unkept_unfinal_deposits_no_view_block_mints_are_forgotten() {
        let genesis = produce_dummy_block(1, None, vec![]);
        let (block, mint) = block_minting([7; 32], &genesis);
        let mut chain = ChainState::new(claimed_initial_state());
        chain.record_l1_deposits([
            deposit([1; 32], mint, true, None),
            deposit([2; 32], mint, false, None),
            deposit([3; 32], mint, false, None),
            deposit([7; 32], mint, false, None),
        ]);
        chain.apply_extension(entries_for(&[genesis, block]));

        chain.retain_unfinal_l1_deposits(|op_id| *op_id == [2; 32]);

        assert!(chain.knows_l1_deposit(&[1; 32]), "final");
        assert!(chain.knows_l1_deposit(&[2; 32]), "kept");
        assert!(!chain.knows_l1_deposit(&[3; 32]), "dropped from L1");
        assert!(chain.knows_l1_deposit(&[7; 32]), "minted in the view");
    }

    #[test]
    fn finalizing_the_view_prefix_keeps_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));
        let head_before = state_bytes(chain.head_state());

        let outcome = chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);

        // Block 1 finalized first, as the parent of the entry that finalized.
        assert!(matches!(outcome, Some(AcceptOutcome::Applied(_))));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.final_msg(), msg(2));
        assert_eq!(chain.view().len(), 1);
        assert_eq!(head_id(&chain), Some(3));
        assert_eq!(state_bytes(chain.head_state()), head_before);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_finalized_sibling_drops_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));

        // A different entry on root finalizes, with no block.
        chain.apply_finalized(msg(20), MsgId::root(), None, NO_RELEASES);

        assert!(chain.view().is_empty());
        assert_eq!(chain.pin(), msg(20));
        assert_eq!(head_id(&chain), None);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_finalized_redelivery_leaves_the_view_alone() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        // Block 1 again, and a garbage entry the lineage already passed.
        assert!(matches!(
            chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES),
            Some(AcceptOutcome::AlreadyApplied)
        ));
        chain.apply_finalized(msg(30), msg(31), None, NO_RELEASES);

        assert_eq!(chain.final_msg(), msg(1));
        assert_eq!(chain.view().len(), 2);
        assert_eq!(head_id(&chain), Some(3));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_finalized_block_off_the_lineage_advances_the_tier_not_the_lineage() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        // Block 2 again, on an entry we never saw.
        let outcome = chain.apply_finalized(msg(9), msg(8), Some(&blocks[1]), NO_RELEASES);

        assert!(matches!(outcome, Some(AcceptOutcome::Applied(_))));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.final_msg(), msg(1));
        assert_eq!(chain.pin(), msg(2));
        assert!(
            chain.head_blocks().next().is_none(),
            "the head drops the now-final block"
        );
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn our_publish_extends_the_head_when_it_chains_on_the_pin() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(vec![entry(1, MsgId::root(), Some(&blocks[0]))]);

        assert_eq!(
            chain.record_publish(entry(2, msg(1), Some(&blocks[1]))),
            PublishRecord::Extended
        );
        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(chain.pin(), msg(2));

        // The channel reports it back inside a conflict's common prefix.
        assert_eq!(
            chain.record_publish(entry(2, msg(1), Some(&blocks[1]))),
            PublishRecord::AlreadyInView
        );
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_publish_on_a_pin_that_moved_is_stale() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        let ours = produce_dummy_block(2, Some(blocks[0].header.hash), vec![]);

        assert_eq!(
            chain.record_publish(entry(9, msg(1), Some(&ours))),
            PublishRecord::Stale
        );
        assert_eq!(chain.head_tip().unwrap().hash, blocks[1].header.hash);
    }

    #[test]
    fn the_view_round_trips_through_its_persisted_form() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        let broken = produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&broken)),
            entry(3, msg(2), Some(&blocks[1])),
        ]);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        let mut restored = ChainState::from_final(chain.final_state().clone(), chain.final_tip());
        restored.restore_view(&chain.encode_view()).unwrap();

        assert_eq!(restored.final_msg(), msg(1));
        assert_eq!(restored.pin(), msg(3));
        assert!(
            restored.view()[0].block.is_some(),
            "a skipped block is kept for a later refold"
        );
        assert_eq!(head_id(&restored), Some(2));
        assert_eq!(
            state_bytes(restored.head_state()),
            state_bytes(chain.head_state())
        );
    }

    #[test]
    fn newly_final_blocks_include_the_ancestors_a_finalized_entry_pulls_in() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks[..2]));

        chain.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES);

        let ids: Vec<u64> = chain
            .take_newly_final()
            .iter()
            .map(|block| block.header.block_id)
            .collect();
        assert_eq!(ids, vec![1, 2, 3]);
        assert!(chain.take_newly_final().is_empty());
    }

    #[test]
    fn a_finalized_entry_finalizes_its_ancestors_in_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks[..2]));

        // Entry 3 was never adopted, but it chains on entry 2.
        let outcome = chain.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES);

        assert!(matches!(outcome, Some(AcceptOutcome::Applied(_))));
        assert_eq!(chain.final_tip().unwrap().block_id, 3);
        assert_eq!(chain.final_msg(), msg(3));
        assert!(chain.view().is_empty());
        assert_eq!(head_id(&chain), Some(3));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_block_reinscribed_under_a_new_entry_is_already_final() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(1);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        // The same block again, as the next entry on the lineage.
        let outcome = chain.apply_finalized(msg(2), msg(1), Some(&blocks[0]), NO_RELEASES);

        assert!(matches!(outcome, Some(AcceptOutcome::AlreadyApplied)));
        assert_eq!(chain.final_tip().unwrap().hash, blocks[0].header.hash);
        assert_eq!(chain.final_msg(), msg(2), "the lineage moves past the copy");
    }

    #[test]
    fn a_hash_alias_with_the_wrong_id_is_not_absorbed() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        // Block 1's hash claimed at height 2: the hash no longer matches.
        let mut alias = blocks[0].clone();
        alias.header.block_id = 2;
        alias.header.prev_block_hash = blocks[0].header.hash;

        // Unfinalized, the fold skips it; the real block 2 still applies.
        chain.apply_extension(vec![
            entry(2, msg(1), Some(&alias)),
            entry(3, msg(2), Some(&blocks[1])),
        ]);
        assert_eq!(chain.head_tip().unwrap().hash, blocks[1].header.hash);

        // Finalized, it parks.
        assert!(matches!(
            chain.apply_finalized(msg(2), msg(1), Some(&alias), NO_RELEASES),
            Some(AcceptOutcome::Parked(BlockIngestError::HashMismatch { .. }))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 1);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn finalizing_an_unheld_parent_keeps_its_children_in_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(5);
        for (block, n) in blocks[..3].iter().zip(1_u8..) {
            let parent = if n == 1 { MsgId::root() } else { msg(n - 1) };
            chain.apply_finalized(msg(n), parent, Some(block), NO_RELEASES);
        }
        // Entry 5 arrives before entry 4 finalizes.
        chain.apply_extension(vec![entry(5, msg(4), Some(&blocks[4]))]);
        assert_eq!(head_id(&chain), Some(3));

        chain.apply_finalized(msg(4), msg(3), Some(&blocks[3]), NO_RELEASES);

        assert_eq!(chain.view().len(), 1);
        assert_eq!(chain.pin(), msg(5));
        assert_eq!(head_id(&chain), Some(5));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn finalizing_drops_a_stray_entry_listed_after_a_kept_one_from_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        // Entry 3 chains on the root, not on entry 2, yet its block folds on block 2.
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&blocks[1])),
            entry(3, MsgId::root(), Some(&blocks[2])),
        ]);
        assert_eq!(head_id(&chain), Some(3));

        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        assert_eq!(chain.view().len(), 1);
        assert_eq!(chain.pin(), msg(2));
        assert_eq!(head_id(&chain), Some(2));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_foreign_block_below_the_final_tip_is_not_taken_as_final() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        for (block, n) in blocks.iter().zip(1_u8..) {
            let parent = if n == 1 { MsgId::root() } else { msg(n - 1) };
            chain.apply_finalized(msg(n), parent, Some(block), NO_RELEASES);
        }
        let foreign = competing_block2(&blocks);

        assert!(matches!(
            chain.apply_finalized(msg(4), msg(3), Some(&foreign), NO_RELEASES),
            Some(AcceptOutcome::Parked(_))
        ));
        assert_eq!(chain.final_tip().unwrap().hash, blocks[2].header.hash);
    }

    #[test]
    fn finalizing_past_a_skipped_entry_trims_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        let bad = produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&bad)),
            entry(3, msg(2), Some(&blocks[1])),
            entry(4, msg(3), Some(&blocks[2])),
        ]);
        let head_before = state_bytes(chain.head_state());

        chain.apply_finalized(msg(3), msg(2), Some(&blocks[1]), NO_RELEASES);

        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.final_msg(), msg(3));
        assert_eq!(chain.view().len(), 1);
        assert_eq!(head_id(&chain), Some(3));
        assert_eq!(state_bytes(chain.head_state()), head_before);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn finalizing_a_rival_of_the_head_refolds_onto_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);
        let rival = competing_block2(&blocks);

        chain.apply_finalized(msg(9), msg(1), Some(&rival), NO_RELEASES);

        assert!(chain.view().is_empty());
        assert_eq!(chain.head_blocks().count(), 0);
        assert_eq!(chain.head_tip().unwrap().hash, rival.header.hash);
        assert_eq!(
            state_bytes(chain.head_state()),
            state_bytes(chain.final_state())
        );
    }

    #[test]
    fn a_restored_view_finalizes_like_the_live_one() {
        let mut live = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        let bad = produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
        live.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), Some(&bad)),
            entry(3, msg(2), Some(&blocks[1])),
        ]);
        let mut restored = ChainState::new(claimed_initial_state());
        restored.restore_view(&live.encode_view()).unwrap();
        assert_eq!(restored.encode_view(), live.encode_view());

        for chain in [&mut live, &mut restored] {
            chain.apply_finalized(msg(2), msg(1), Some(&bad), NO_RELEASES);
            assert_eq!(chain.final_msg(), msg(2));
            assert_eq!(chain.view().len(), 1);
            assert_eq!(head_id(chain), Some(2));
        }
        assert_eq!(restored.encode_view(), live.encode_view());
    }

    #[test]
    fn a_publish_is_stale_against_the_pin_not_the_head() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(2, msg(1), None),
        ]);

        assert_eq!(
            chain.record_publish(entry(9, msg(1), Some(&blocks[1]))),
            PublishRecord::Stale
        );
        assert_eq!(head_id(&chain), Some(1));
        assert_eq!(
            chain.record_publish(entry(9, msg(2), Some(&blocks[1]))),
            PublishRecord::Extended
        );
        assert_eq!(head_id(&chain), Some(2));
    }

    #[test]
    fn a_publish_of_a_block_the_head_already_holds_is_skipped() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));

        assert_eq!(
            chain.record_publish(entry(9, msg(2), Some(&blocks[1]))),
            PublishRecord::Skipped
        );
        assert_eq!(chain.head_blocks().count(), 2);
    }

    #[test]
    fn our_publish_goes_before_a_peer_entry_that_chained_on_it_first() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(vec![entry(1, MsgId::root(), Some(&blocks[0]))]);
        // A peer built on our inscription before we recorded it.
        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[2]))]);
        assert_eq!(head_id(&chain), Some(1));

        assert_eq!(
            chain.record_publish(entry(2, msg(1), Some(&blocks[1]))),
            PublishRecord::Extended
        );
        let msgs: Vec<MsgId> = chain.view().iter().map(|entry| entry.msg).collect();
        assert_eq!(msgs, vec![msg(1), msg(2), msg(3)]);
        assert_eq!(head_id(&chain), Some(3));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_conflict_naming_an_entry_twice_holds_it_once() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        let mut canonical = entries_for(&blocks);
        canonical.push(canonical[1].clone());

        chain.apply_conflict(canonical);

        assert_eq!(chain.view().len(), 2);
        chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);
        assert!(chain.view().is_empty());
        assert_eq!(chain.pin(), msg(2));
    }

    #[test]
    fn finalizing_a_held_entry_finalizes_the_entries_before_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));

        // Out of order.
        chain.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        assert_eq!(chain.final_tip().unwrap().block_id, 3);
        assert_eq!(
            chain.final_msg(),
            msg(3),
            "a late re-delivery does not rewind it"
        );
        assert!(chain.view().is_empty());
    }

    #[test]
    fn an_invalid_finalized_block_parks_and_the_lineage_moves_past_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(1);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        let bad = produce_dummy_block(3, Some(blocks[0].header.hash), vec![]);
        assert!(matches!(
            chain.apply_finalized(msg(2), msg(1), Some(&bad), NO_RELEASES),
            Some(AcceptOutcome::Parked(_))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 1);
        assert_eq!(chain.final_msg(), msg(2));
    }

    #[test]
    fn a_valid_finalized_successor_applies_after_an_invalid_one() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);
        let bad = produce_dummy_block(3, Some(blocks[0].header.hash), vec![]);
        chain.apply_finalized(msg(2), msg(1), Some(&bad), NO_RELEASES);

        assert!(matches!(
            chain.apply_finalized(msg(3), msg(2), Some(&blocks[1]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_conflicting_finalized_block_at_the_final_tip_parks() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);
        chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);

        let block2_prime = produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
        assert!(matches!(
            chain.apply_finalized(msg(3), msg(1), Some(&block2_prime), NO_RELEASES),
            Some(AcceptOutcome::Parked(_))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
    }

    /// Finalizes `blocks` as entries `1..`, each chained on the one before.
    fn finalize_all(chain: &mut ChainState, blocks: &[Block]) {
        let mut parent = MsgId::root();
        for (block, n) in blocks.iter().zip(1_u8..) {
            chain.apply_finalized(msg(n), parent, Some(block), NO_RELEASES);
            parent = msg(n);
        }
    }

    /// Adopts `blocks`, then finalizes them one by one, returning the final state after each.
    fn finalize_each(chain: &mut ChainState, blocks: &[Block]) -> Vec<Vec<u8>> {
        chain.apply_extension(entries_for(blocks));
        let mut parent = MsgId::root();
        let mut states = Vec::new();
        for (block, n) in blocks.iter().zip(1_u8..) {
            chain.apply_finalized(msg(n), parent, Some(block), NO_RELEASES);
            parent = msg(n);
            states.push(state_bytes(chain.final_state()));
        }
        states
    }

    #[test]
    fn the_final_history_answers_for_each_kept_block_and_refuses_the_rest() {
        let mut chain = ChainState::new(claimed_initial_state()).with_final_history(2);
        let blocks = chain_of(4);
        let states = finalize_each(&mut chain, &blocks);
        assert_ne!(states[1], states[2], "each block moves the clock");

        assert_eq!(chain.final_state_range(), Some((2, 4)));
        for block_id in 2..=4_u64 {
            let state = chain.final_state_at(block_id).expect("a kept block");
            let after = states.get(usize::try_from(block_id).expect("small id") - 1);
            assert_eq!(Some(&state_bytes(state)), after, "state after {block_id}");
        }
        assert_eq!(
            chain.final_state_at(1).err(),
            Some(FinalStateUnavailable::NotRetained {
                block_id: 1,
                oldest: 2
            })
        );
        assert_eq!(
            chain.final_state_at(5).err(),
            Some(FinalStateUnavailable::NotFinal {
                block_id: 5,
                final_tip: Some(4)
            })
        );
    }

    #[test]
    fn without_a_final_history_only_the_final_tip_answers() {
        let mut chain = ChainState::new(claimed_initial_state());
        assert_eq!(chain.final_state_range(), None);
        assert_eq!(
            chain.final_state_at(0).err(),
            Some(FinalStateUnavailable::NotFinal {
                block_id: 0,
                final_tip: None
            })
        );

        finalize_each(&mut chain, &chain_of(3));
        assert_eq!(chain.final_state_range(), Some((3, 3)));
        assert_eq!(
            state_bytes(chain.final_state_at(3).expect("the final tip")),
            state_bytes(chain.final_state())
        );
        assert_eq!(
            chain.final_state_at(2).err(),
            Some(FinalStateUnavailable::NotRetained {
                block_id: 2,
                oldest: 3
            })
        );
    }

    #[test]
    fn a_head_block_is_not_in_the_final_history() {
        let mut chain = ChainState::new(claimed_initial_state()).with_final_history(8);
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));
        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);
        chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);

        assert_eq!(head_id(&chain), Some(3));
        assert_eq!(chain.final_state_range(), Some((1, 2)));
        assert_eq!(
            chain.final_state_at(3).err(),
            Some(FinalStateUnavailable::NotFinal {
                block_id: 3,
                final_tip: Some(2)
            })
        );
    }

    #[test]
    fn shrinking_the_final_history_drops_the_oldest_states() {
        let mut chain = ChainState::new(claimed_initial_state()).with_final_history(8);
        finalize_each(&mut chain, &chain_of(5));
        assert_eq!(chain.final_state_range(), Some((1, 5)));

        let chain = chain.with_final_history(1);
        assert_eq!(chain.final_state_range(), Some((4, 5)));
    }

    #[test]
    fn a_stale_adopted_entry_finalized_below_the_tier_does_not_rewind_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(4);
        finalize_all(&mut chain, &blocks[..3]);

        // The sdk reports entry 1 as adopted after the tier already passed it.
        chain.apply_extension(vec![entry(1, MsgId::root(), Some(&blocks[0]))]);
        assert!(matches!(
            chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES),
            Some(AcceptOutcome::Parked(
                BlockIngestError::UnexpectedBlockId { .. }
            ))
        ));
        assert_eq!(chain.final_msg(), msg(3));
        assert!(chain.view().is_empty());
        assert_eq!(chain.pin(), msg(3));

        // The final tip's own entry, re-adopted and re-finalized.
        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[2]))]);
        assert!(matches!(
            chain.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES),
            Some(AcceptOutcome::AlreadyApplied)
        ));
        assert_eq!(chain.final_msg(), msg(3));
        assert!(chain.view().is_empty());

        chain.apply_extension(vec![entry(4, msg(3), Some(&blocks[3]))]);
        assert!(matches!(
            chain.apply_finalized(msg(4), msg(3), Some(&blocks[3]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_msg(), msg(4));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn stale_adopted_entries_in_one_extension_leave_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        finalize_all(&mut chain, &blocks);

        chain.apply_extension(entries_for(&blocks[..2]));
        chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);

        assert_eq!(chain.final_msg(), msg(3));
        assert!(chain.view().is_empty());
        assert_eq!(chain.pin(), msg(3));
        assert_eq!(chain.final_tip().unwrap().block_id, 3);
    }

    #[test]
    fn a_held_misplaced_block_on_the_final_tier_is_still_next() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(1);
        finalize_all(&mut chain, &blocks);

        let skips_ahead = produce_dummy_block(3, Some(blocks[0].header.hash), vec![]);
        chain.apply_extension(vec![entry(2, msg(1), Some(&skips_ahead))]);
        assert!(matches!(
            chain.apply_finalized(msg(2), msg(1), Some(&skips_ahead), NO_RELEASES),
            Some(AcceptOutcome::Parked(
                BlockIngestError::UnexpectedBlockId { .. }
            ))
        ));

        assert_eq!(chain.final_msg(), msg(2));
        assert!(chain.view().is_empty());
    }

    #[test]
    fn a_held_entry_past_a_gap_is_not_taken_as_final() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        finalize_all(&mut chain, &blocks[..1]);

        // Chained on an entry never seen, carrying a block that does not apply.
        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[2]))]);
        assert!(matches!(
            chain.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES),
            Some(AcceptOutcome::Parked(_))
        ));
        assert_eq!(chain.final_msg(), msg(1));
        assert!(chain.view().is_empty());

        // A block past the gap still advances the tier, not the lineage.
        assert!(matches!(
            chain.apply_finalized(msg(9), msg(8), Some(&blocks[1]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.final_msg(), msg(1));
    }

    #[test]
    fn a_late_redelivery_that_now_applies_does_not_rewind_the_lineage() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        finalize_all(&mut chain, &blocks[..1]);
        // Entry 3 chains on entry 2, whose block never reached the tier.
        chain.apply_finalized(msg(2), msg(1), None, NO_RELEASES);
        chain.apply_finalized(msg(3), msg(2), None, NO_RELEASES);

        assert!(matches!(
            chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.final_msg(), msg(3));
    }

    #[test]
    fn a_reconstructed_entry_always_becomes_the_final_entry() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);

        assert!(matches!(
            chain.apply_reconstructed(msg(1), Some(&blocks[0]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert!(
            chain
                .apply_reconstructed(msg(2), None, NO_RELEASES)
                .is_none()
        );
        assert_eq!(chain.final_msg(), msg(2));
        assert!(matches!(
            chain.apply_reconstructed(msg(3), Some(&blocks[1]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_msg(), msg(3));
        assert_eq!(chain.final_tip().unwrap().block_id, 2);
    }

    #[test]
    fn a_reread_below_the_final_entry_keeps_the_lineage_and_the_view() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        finalize_all(&mut chain, &blocks[..2]);
        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[2]))]);

        // A warm start re-reads entries 1 and 2 before resuming the lineage.
        for (block, n) in blocks[..2].iter().zip(1_u8..) {
            chain.apply_finalized_redelivery(msg(n), Some(block), NO_RELEASES);
        }

        assert_eq!(chain.final_msg(), msg(2));
        assert_eq!(chain.view().len(), 1);
        assert_eq!(head_id(&chain), Some(3));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_stale_reported_entry_behind_a_held_one_does_not_finalize_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(4);
        finalize_all(&mut chain, &blocks[..3]);
        chain.apply_extension(vec![entry(4, msg(3), Some(&blocks[3]))]);

        let mut restored = ChainState::from_final(chain.final_state().clone(), chain.final_tip());
        restored.restore_view(&chain.encode_view()).unwrap();

        // After a restart the sdk re-reports the final tip's entry after entry 4.
        restored.apply_extension(vec![
            entry(3, msg(2), Some(&blocks[2])),
            entry(4, msg(3), Some(&blocks[3])),
        ]);
        let view: Vec<MsgId> = restored.view().iter().map(|entry| entry.msg).collect();
        assert_eq!(view, vec![msg(4), msg(3)]);

        assert!(matches!(
            restored.apply_finalized(msg(3), msg(2), Some(&blocks[2]), NO_RELEASES),
            Some(AcceptOutcome::AlreadyApplied)
        ));
        assert_eq!(
            restored.final_tip().unwrap().block_id,
            3,
            "entry 4 is not final yet"
        );
        assert_eq!(restored.final_msg(), msg(3));
        assert_eq!(restored.pin(), msg(4));
        assert_eq!(head_id(&restored), Some(4));

        assert!(matches!(
            restored.apply_finalized(msg(4), msg(3), Some(&blocks[3]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(restored.final_msg(), msg(4));
        assert!(restored.view().is_empty());
        assert_head_is_the_fold(&restored);
    }

    #[test]
    fn a_held_entry_finalizes_past_a_stale_entry_it_chains_on() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(4);
        finalize_all(&mut chain, &blocks[..3]);
        chain.apply_extension(vec![entry(4, msg(3), Some(&blocks[3]))]);
        chain.apply_extension(vec![entry(3, msg(2), Some(&blocks[2]))]);

        // Entry 4 finalizes first, so the walk reaches the stale entry 3.
        assert!(matches!(
            chain.apply_finalized(msg(4), msg(3), Some(&blocks[3]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_msg(), msg(4));
        assert!(chain.view().is_empty());
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn a_held_entry_without_a_block_finalizes_as_an_ancestor() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        finalize_all(&mut chain, &blocks[..1]);
        chain.apply_extension(vec![
            entry(2, msg(1), None),
            entry(3, msg(2), Some(&blocks[1])),
        ]);

        assert!(matches!(
            chain.apply_finalized(msg(3), msg(2), Some(&blocks[1]), NO_RELEASES),
            Some(AcceptOutcome::Applied(_))
        ));
        assert_eq!(chain.final_msg(), msg(3));
        assert!(chain.view().is_empty());
    }

    #[test]
    fn the_head_reflects_applied_transfers() {
        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let to = accounts[1].account_id;
        let signer = TestSigner::from(&accounts[0].secret);

        let mut chain = ChainState::new(claimed_initial_state());
        let genesis = produce_dummy_block(1, None, vec![]);
        chain.apply_extension(vec![entry(1, MsgId::root(), Some(&genesis))]);

        let tx = create_transaction_native_token_transfer_in(
            &chain.head_state().zone(),
            from,
            0,
            to,
            10,
            &signer,
        );
        let block2 = settled(chain.head_state(), 2, genesis.header.hash, vec![tx]);
        chain.apply_extension(vec![entry(2, msg(1), Some(&block2))]);

        assert_eq!(head_id(&chain), Some(2));
        assert_eq!(
            chain
                .head_state()
                .get_account_by_id(to)
                .data
                .native_balance()
                .unwrap(),
            INITIAL_TO_BALANCE + 10
        );
        assert_head_is_the_fold(&chain);
    }

    /// Marks the fold of `view[idx]` with an account no block creates, so a
    /// test can tell a kept fold from a recomputed one.
    fn mark_fold(chain: &mut ChainState, idx: usize) {
        let state = &mut chain.folds[idx].state;
        *state = state
            .clone()
            .with_public_accounts([(marker(), lee::Account::funded(1))]);
    }

    fn marker() -> lee::AccountId {
        lee::AccountId::new([7; 32])
    }

    fn is_marked(state: &V03State) -> bool {
        state.get_account_by_id_ref(marker()).is_some()
    }

    #[test]
    fn a_conflict_keeps_the_folds_both_views_hold() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));
        mark_fold(&mut chain, 0);

        let block2_prime = competing_block2(&blocks);
        chain.apply_conflict(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(12, msg(1), Some(&block2_prime)),
        ]);

        assert!(is_marked(&chain.folds[0].state));
        assert!(is_marked(chain.head_state()));
        assert_eq!(chain.head_tip().unwrap().hash, block2_prime.header.hash);
    }

    #[test]
    fn a_conflict_from_the_first_entry_refolds_everything() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        mark_fold(&mut chain, 0);

        chain.apply_conflict(vec![
            entry(11, MsgId::root(), Some(&blocks[0])),
            entry(12, msg(11), Some(&blocks[1])),
        ]);

        assert!(!is_marked(chain.head_state()));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn finalizing_a_folded_block_takes_its_fold() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        mark_fold(&mut chain, 0);

        let outcome = chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        assert!(matches!(outcome, Some(AcceptOutcome::Applied(_))));
        assert!(is_marked(chain.final_state()));
        assert_eq!(chain.view().len(), 1);
        assert_eq!(head_id(&chain), Some(2));
    }

    #[test]
    fn finalizing_an_entry_keeps_the_folds_after_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        mark_fold(&mut chain, 1);

        chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        assert!(!is_marked(chain.final_state()));
        assert!(is_marked(chain.head_state()));
        assert_eq!(head_id(&chain), Some(2));
    }

    #[test]
    fn a_redelivery_keeps_the_folds_before_the_entry_it_removes() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(9, msg(1), None),
            entry(2, msg(9), Some(&blocks[1])),
        ]);
        mark_fold(&mut chain, 0);

        chain.apply_finalized_redelivery(msg(9), None, NO_RELEASES);

        assert_eq!(chain.view().len(), 2);
        assert!(is_marked(&chain.folds[0].state));
        assert!(is_marked(chain.head_state()));
        assert_eq!(head_id(&chain), Some(2));
    }

    #[test]
    fn a_publish_inserted_before_its_child_keeps_the_folds_before_it() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(vec![
            entry(1, MsgId::root(), Some(&blocks[0])),
            entry(3, msg(2), Some(&blocks[2])),
        ]);
        mark_fold(&mut chain, 0);

        chain.record_publish(entry(2, msg(1), Some(&blocks[1])));

        assert!(is_marked(&chain.folds[0].state));
        assert!(is_marked(chain.head_state()));
        assert_eq!(head_id(&chain), Some(3));
    }

    #[test]
    fn a_block_the_fold_skipped_is_applied_again_at_finality() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(2);
        chain.apply_extension(entries_for(&blocks));
        // As if block 1 had failed transiently while folding, and block 2,
        // no longer chaining, had been skipped too.
        let unfolded = || Fold {
            state: chain.final_state().clone(),
            tip: None,
            applied: None,
        };
        chain.folds = vec![unfolded(), unfolded()];

        let outcome = chain.apply_finalized(msg(1), MsgId::root(), Some(&blocks[0]), NO_RELEASES);

        assert!(matches!(outcome, Some(AcceptOutcome::Applied(_))));
        assert_eq!(chain.final_tip().unwrap().hash, blocks[0].header.hash);
        assert_eq!(head_id(&chain), Some(2));
        assert_head_is_the_fold(&chain);
    }

    #[test]
    fn finalizing_blocks_the_fold_skipped_refolds_the_entries_after_them() {
        let mut chain = ChainState::new(claimed_initial_state());
        let blocks = chain_of(3);
        chain.apply_extension(entries_for(&blocks));
        // As if blocks 2 and 3 had failed transiently while folding.
        let unfolded = || Fold {
            state: chain.folds[0].state.clone(),
            tip: chain.folds[0].tip.clone(),
            applied: None,
        };
        let (second, third) = (unfolded(), unfolded());
        chain.folds[1] = second;
        chain.folds[2] = third;
        assert_eq!(head_id(&chain), Some(1));

        chain.apply_finalized(msg(2), msg(1), Some(&blocks[1]), NO_RELEASES);

        assert_eq!(chain.final_tip().unwrap().block_id, 2);
        assert_eq!(chain.view().len(), 1);
        assert_eq!(head_id(&chain), Some(3));
        assert_head_is_the_fold(&chain);
    }
}
