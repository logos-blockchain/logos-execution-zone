//! Blocks and states of any era, and the order eras follow one another in.

use std::collections::BTreeSet;

use block_execution::{
    BlockIngestError, MigrationError, Tip, apply_judged_block_to_state, check_injected_deposits,
    full_stake_releases, state_from_previous_era, validate_against_tip, validate_link,
};
use common::{
    HashType,
    block::Block,
    transaction::{LeeTransaction, TxEvents, injected_deposit_op_id},
};
use era_core::{CURRENT_ERA, EraId};
use era_host::{ApplyInput, CallError, Deposit, EraLibrary, LibraryState, PastBlock, PastEras};
use lee::V03State;
use sequencer_stake_core::SequencerKey;

#[cfg(test)]
mod tests;

/// The state asked for is still in a past era, so this node can't read it.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("The chain is still in a past era at this finality")]
pub struct StateInPastEra;

/// The library of a past era is not loaded, or did not make the state asked for.
#[derive(Clone, Debug, thiserror::Error)]
#[error("No state from the library of era {era}: {reason}")]
pub struct PastStateError {
    pub era: u32,
    pub reason: String,
}

/// A block of this node's era, or of a past one.
#[derive(Clone, Debug)]
pub enum EraBlock {
    Current(Block),
    Past(PastBlock),
}

impl EraBlock {
    #[must_use]
    pub const fn era(&self) -> EraId {
        match self {
            Self::Current(_) => CURRENT_ERA,
            Self::Past(block) => block.era(),
        }
    }

    /// The block, when it is of this node's era.
    #[must_use]
    pub const fn as_current(&self) -> Option<&Block> {
        match self {
            Self::Current(block) => Some(block),
            Self::Past(_) => None,
        }
    }

    #[must_use]
    pub const fn block_id(&self) -> u64 {
        match self {
            Self::Current(block) => block.header.block_id,
            Self::Past(block) => block.summary().block_id,
        }
    }

    #[must_use]
    pub const fn hash(&self) -> HashType {
        match self {
            Self::Current(block) => block.header.hash,
            Self::Past(block) => HashType(block.summary().hash),
        }
    }

    /// The tip once this block is applied.
    #[must_use]
    pub const fn tip(&self) -> Tip {
        Tip {
            block_id: self.block_id(),
            hash: self.hash(),
        }
    }

    /// The L1 op ids of the deposits the block mints.
    #[must_use]
    pub fn deposit_op_ids(&self) -> Vec<[u8; 32]> {
        match self {
            Self::Current(block) => block
                .body
                .transactions
                .iter()
                .filter_map(injected_deposit_op_id)
                .collect(),
            Self::Past(block) => block.summary().deposit_op_ids.clone(),
        }
    }

    /// The only keys the block can release in full.
    #[must_use]
    pub fn release_keys(&self) -> BTreeSet<SequencerKey> {
        match self {
            Self::Current(block) => full_stake_releases::finalize_unstake_keys(block),
            Self::Past(block) => block
                .summary()
                .release_keys
                .iter()
                .filter_map(|key| SequencerKey::new(*key))
                .collect(),
        }
    }

    /// Checks that the block continues `tip`. The hash of a past-era block is left to its library,
    /// which checks it when it applies the block.
    pub fn validate_against_tip(&self, tip: Option<&Tip>) -> Result<(), BlockIngestError> {
        match self {
            Self::Current(block) => validate_against_tip(tip, block),
            Self::Past(block) => {
                let summary = block.summary();
                validate_link(tip, summary.block_id, HashType(summary.prev_block_hash))
            }
        }
    }

    /// Refuses a block that mints a deposit not in `deposits`. A past-era block passes: its
    /// library checks it when it applies the block.
    pub(crate) fn check_deposits(&self, deposits: &[Deposit]) -> Result<(), BlockIngestError> {
        match self {
            Self::Current(block) => check_injected_deposits(block, |op_id| {
                deposits
                    .iter()
                    .find(|deposit| deposit.op_id == *op_id)
                    .and_then(mint_hash)
            }),
            Self::Past(_) => Ok(()),
        }
    }
}

impl From<Block> for EraBlock {
    fn from(block: Block) -> Self {
        Self::Current(block)
    }
}

impl From<PastBlock> for EraBlock {
    fn from(block: PastBlock) -> Self {
        Self::Past(block)
    }
}

/// A state of this node's era, or of a past one.
#[expect(
    clippy::large_enum_variant,
    reason = "Nearly every state held is of this node's era"
)]
#[derive(Clone)]
pub enum EraState {
    Current(V03State),
    Past(Box<dyn LibraryState>),
}

impl EraState {
    #[must_use]
    pub fn era(&self) -> EraId {
        match self {
            Self::Current(_) => CURRENT_ERA,
            Self::Past(state) => state.era(),
        }
    }

    /// The state, when it is of this node's era.
    #[must_use]
    pub const fn as_current(&self) -> Option<&V03State> {
        match self {
            Self::Current(state) => Some(state),
            Self::Past(_) => None,
        }
    }

    /// Whether `block` applies to the state without a migration.
    #[must_use]
    pub fn is_in_era_of(&self, block: &EraBlock) -> bool {
        match (self, block) {
            (Self::Current(_), EraBlock::Current(_)) => true,
            (Self::Past(state), EraBlock::Past(block)) => state.era() == block.era(),
            (Self::Current(_), EraBlock::Past(_)) | (Self::Past(_), EraBlock::Current(_)) => false,
        }
    }

    /// The removal finality depth genesis set, `None` before genesis.
    ///
    /// # Panics
    /// If the library of a past era can't read its own state: every verdict on a stake release
    /// after that would be wrong.
    #[must_use]
    pub fn finality_depth(&self) -> Option<u64> {
        match self {
            Self::Current(state) => full_stake_releases::finality_depth(state),
            Self::Past(state) => {
                state
                    .summary()
                    .expect("The library of a past era reads its own state")
                    .finality_depth
            }
        }
    }
}

impl From<V03State> for EraState {
    fn from(state: V03State) -> Self {
        Self::Current(state)
    }
}

impl From<Box<dyn LibraryState>> for EraState {
    fn from(state: Box<dyn LibraryState>) -> Self {
        Self::Past(state)
    }
}

/// The eras a chain runs through: the past ones in order, then this node's.
#[derive(Clone)]
pub struct Eras {
    past: PastEras,
    /// Makes this node's era's first state from the export of the previous era's last one.
    /// Always [`state_from_previous_era`] outside tests, which load this era's own code as the
    /// past one.
    migrate_to_current: fn(&[u8]) -> Result<V03State, MigrationError>,
}

impl Eras {
    #[must_use]
    pub const fn new(past: PastEras) -> Self {
        Self {
            past,
            migrate_to_current: state_from_previous_era,
        }
    }

    /// [`Self::new`] with a migration to this node's era chosen by a test.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn with_migration(
        past: PastEras,
        migrate_to_current: fn(&[u8]) -> Result<V03State, MigrationError>,
    ) -> Self {
        Self {
            past,
            migrate_to_current,
        }
    }

    #[must_use]
    pub const fn past(&self) -> &PastEras {
        &self.past
    }

    /// The state before genesis on the channel `channel_id`, in the past era `era`.
    pub fn open_pre_genesis(
        &self,
        era: EraId,
        channel_id: &[u8; 32],
    ) -> Result<EraState, PastStateError> {
        self.past_state(era, |library| library.open_pre_genesis(channel_id))
    }

    /// The state of the past era `era` that `exported`, a [`LibraryState::export`], holds.
    pub fn import_state(&self, era: EraId, exported: &[u8]) -> Result<EraState, PastStateError> {
        self.past_state(era, |library| library.import_state(exported))
    }

    fn past_state(
        &self,
        era: EraId,
        make: impl FnOnce(&dyn EraLibrary) -> Result<Box<dyn LibraryState>, CallError>,
    ) -> Result<EraState, PastStateError> {
        let failed = |reason: String| PastStateError { era: era.0, reason };
        let library = self
            .past
            .get(era)
            .ok_or_else(|| failed("it is not loaded".to_owned()))?;
        make(library)
            .map(EraState::Past)
            .map_err(|err| failed(err.to_string()))
    }

    /// `state` after `block`, which continues `tip` and may mint `deposits`. A block of the next
    /// era applies to the state migrated to it.
    pub(crate) fn apply(
        &self,
        state: &EraState,
        tip: Option<&Tip>,
        block: &EraBlock,
        deposits: &[Deposit],
        finally_absent_keys: &BTreeSet<SequencerKey>,
    ) -> Result<(EraState, Vec<TxEvents>), BlockIngestError> {
        block.validate_against_tip(tip)?;
        match (self.enter(state, block)?, block) {
            (EraState::Current(mut state), EraBlock::Current(block)) => {
                let events =
                    apply_judged_block_to_state(block, &mut state, Some(finally_absent_keys))?;
                Ok((EraState::Current(state), events))
            }
            (EraState::Past(mut state), EraBlock::Past(block)) => {
                let input = ApplyInput {
                    tip: tip.map(|tip| era_host::Tip {
                        block_id: tip.block_id,
                        hash: tip.hash.0,
                    }),
                    block: block.bytes().to_vec(),
                    deposits: deposits.to_vec(),
                    finally_absent_keys: Some(
                        finally_absent_keys
                            .iter()
                            .map(|key| key.to_bytes())
                            .collect(),
                    ),
                };
                state.apply_block(&input).map_err(
                    |CallError {
                         message,
                         is_retryable,
                     }| BlockIngestError::RefusedByPastEra {
                        era: block.era().0,
                        reason: message,
                        is_retryable,
                    },
                )?;
                Ok((EraState::Past(state), Vec::new()))
            }
            (state, block) => Err(out_of_order(&state, block)),
        }
    }

    /// A copy of `state` in the era of `block`: the state's own, or the one after it.
    ///
    /// TODO: check the switch's height once switches are scheduled. Until then the first block of
    /// the next era ends this one, whoever writes it and whenever.
    fn enter(&self, state: &EraState, block: &EraBlock) -> Result<EraState, BlockIngestError> {
        if state.is_in_era_of(block) {
            return Ok(state.clone());
        }
        let EraState::Past(from) = state else {
            return Err(out_of_order(state, block));
        };
        let failed = |reason: String| BlockIngestError::EraMigration {
            from_era: from.era().0,
            reason,
        };
        let export = || from.export().map_err(|err| failed(err.to_string()));
        match (self.past.after(from.era()), block) {
            (Some(next), EraBlock::Past(block)) if next.era() == block.era() => next
                .migrate_from_previous(&export()?)
                .map(EraState::Past)
                .map_err(|err| failed(err.to_string())),
            (None, EraBlock::Current(_)) => (self.migrate_to_current)(&export()?)
                .map(EraState::Current)
                .map_err(|err| failed(err.to_string())),
            _ => Err(out_of_order(state, block)),
        }
    }
}

impl Default for Eras {
    fn default() -> Self {
        Self::new(PastEras::default())
    }
}

/// The hash of the one transaction this node's era mints `deposit` with, `None` when nothing can.
pub(crate) fn mint_hash(deposit: &Deposit) -> Option<HashType> {
    let mint =
        sequencer_bridge::deposit_mint(deposit.op_id, deposit.amount, &deposit.metadata).ok()?;
    Some(LeeTransaction::Public(mint).hash())
}

fn out_of_order(state: &EraState, block: &EraBlock) -> BlockIngestError {
    BlockIngestError::EraOutOfOrder {
        state_era: state.era().0,
        block_era: block.era().0,
    }
}
