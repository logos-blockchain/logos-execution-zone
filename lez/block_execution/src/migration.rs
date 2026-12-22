//! The state an era starts from when the previous era ends.

use era_core::CURRENT_ERA;
use lee::V03State;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MigrationError {
    #[error("era {CURRENT_ERA} is the first era and has no previous one")]
    NoPreviousEra,
}

/// This era's state from the previous era's exported last state.
pub const fn state_from_previous_era(_previous: &[u8]) -> Result<V03State, MigrationError> {
    Err(MigrationError::NoPreviousEra)
}
