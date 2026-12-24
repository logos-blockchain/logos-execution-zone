//! The L1 deposits a block may still mint, and the mint each one backs.

use std::collections::{BTreeMap, BTreeSet, HashSet, btree_map::Entry};

use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use sequencer_bridge::DepositOpId;

use crate::{L1Order, NoteKey};

/// A deposit on L1 and the mint it backs.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct L1Deposit {
    pub op_id: DepositOpId,
    pub mint: HashType,
    /// The channel notes a pin of it spends, empty when unknown.
    pub notes: Vec<NoteKey>,
    pub finality: DepositFinality,
}

impl L1Deposit {
    /// Fills in the notes and finality `newer` adds, returning whether any changed.
    fn merge(&mut self, newer: Self) -> bool {
        let notes_updated = self.notes.is_empty() && !newer.notes.is_empty();
        if notes_updated {
            self.notes = newer.notes;
        }

        let finality_updated = !self.finality.is_final() && newer.finality.is_final();
        if finality_updated {
            self.finality = newer.finality;
        }

        notes_updated || finality_updated
    }
}

/// Whether a deposit is final on L1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum DepositFinality {
    NotFinal,
    /// `at` is its position on final L1.
    Final {
        at: L1Order,
    },
}

impl DepositFinality {
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Final { .. })
    }
}

/// The deposits seen on L1 whose mint is not final yet, by op id.
#[derive(Clone, Default, BorshSerialize, BorshDeserialize)]
pub struct MintableDeposits(BTreeMap<DepositOpId, L1Deposit>);

impl MintableDeposits {
    /// No deposits.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Merges `deposits` in, adding new ones and filling in the notes and finality of present
    /// ones. Returns the diff: the op ids of the deposits it added or changed.
    pub fn merge(&mut self, deposits: impl IntoIterator<Item = L1Deposit>) -> HashSet<DepositOpId> {
        let mut diff = HashSet::new();
        for deposit in deposits {
            let op_id = deposit.op_id;
            match self.0.entry(op_id) {
                Entry::Vacant(vacant) => {
                    vacant.insert(deposit);
                    diff.insert(op_id);
                }
                Entry::Occupied(mut occupied) => {
                    if occupied.get_mut().merge(deposit) {
                        diff.insert(op_id);
                    }
                }
            }
        }
        diff
    }

    /// Whether the deposit of `op_id` is in, final or not.
    #[must_use]
    pub fn contains(&self, op_id: &DepositOpId) -> bool {
        self.0.contains_key(op_id)
    }

    /// The mint `op_id`'s deposit backs in a final block at `block_at`: the deposit must be final
    /// and, when the block's position is known, before the block on L1.
    #[must_use]
    pub fn final_mint(&self, op_id: &DepositOpId, block_at: Option<L1Order>) -> Option<HashType> {
        self.0
            .get(op_id)
            .filter(|deposit| match (deposit.finality, block_at) {
                (DepositFinality::NotFinal, _) => false,
                (DepositFinality::Final { at: deposit_at }, Some(block_at)) => {
                    deposit_at < block_at
                }
                (DepositFinality::Final { .. }, None) => true,
            })
            .map(|deposit| deposit.mint)
    }

    /// The mint `op_id`'s deposit backs in a view entry pinned on `pinned_notes`: the deposit must
    /// be final, or have every note pinned, as the pin is valid on L1 only where the deposit
    /// precedes it.
    #[must_use]
    pub fn view_mint(
        &self,
        op_id: &DepositOpId,
        pinned_notes: &BTreeSet<NoteKey>,
    ) -> Option<HashType> {
        self.0
            .get(op_id)
            .filter(|deposit| {
                deposit.finality.is_final()
                    || (!deposit.notes.is_empty()
                        && deposit.notes.iter().all(|note| pinned_notes.contains(note)))
            })
            .map(|deposit| deposit.mint)
    }

    /// Removes the deposit of `op_id`.
    pub fn remove(&mut self, op_id: &DepositOpId) {
        self.0.remove(op_id);
    }

    /// Retains every final deposit and the non-final ones in `keep`.
    pub fn retain_not_final(&mut self, keep: &HashSet<DepositOpId>) {
        self.0
            .retain(|op_id, deposit| deposit.finality.is_final() || keep.contains(op_id));
    }
}
