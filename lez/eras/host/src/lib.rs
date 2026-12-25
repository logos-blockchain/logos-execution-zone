//! Replays blocks of past eras through their libraries, which this crate's build script builds.
//!
//! [`PastEras::load`] opens the libraries. Each is an [`EraLibrary`], whichever ABI version it
//! speaks, and makes the [`LibraryState`]s its blocks apply to.

use std::{fmt, sync::Arc};

use era_core::EraId;
// The host's own types, which happen to equal ABI version 1's. Once a version changes one in a
// way another can't fill in, define that type here and convert to it in each version's
// adapter.
pub use era_core::abi::v1::{ApplyInput, BlockSummary, Deposit, StateSummary, Tip};
pub use load::{LoadError, PastEras};

mod abi_v1;
mod load;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
#[cfg(test)]
mod tests;

/// Where the build installed the libraries of past eras.
pub const BUILT_ERAS_DIR: &str = env!("BUILT_ERAS_DIR");

/// The rules of a past era.
pub trait EraLibrary: Send + Sync {
    fn era(&self) -> EraId;

    /// The state before genesis on the channel `channel_id`.
    fn open_pre_genesis(&self, channel_id: &[u8; 32]) -> Result<Box<dyn LibraryState>, CallError>;

    /// The state a [`LibraryState::export`] of this era holds.
    fn import_state(&self, exported: &[u8]) -> Result<Box<dyn LibraryState>, CallError>;

    /// The state this era starts from, given the [`LibraryState::export`] of the previous era's
    /// last state.
    fn migrate_from_previous(&self, exported: &[u8]) -> Result<Box<dyn LibraryState>, CallError>;

    /// Reads an encoded block of this era.
    fn read_block(&self, bytes: Vec<u8>) -> Result<PastBlock, CallError>;
}

/// A state of a past era, held by its library.
pub trait LibraryState: Send + Sync {
    fn era(&self) -> EraId;

    /// A copy that changes on its own.
    fn boxed_clone(&self) -> Box<dyn LibraryState>;

    fn summary(&self) -> Result<StateSummary, CallError>;

    /// Applies a block, leaving the state as it was on failure.
    fn apply_block(&mut self, input: &ApplyInput) -> Result<(), CallError>;

    /// The state's bytes, for [`EraLibrary::import_state`] of this era or
    /// [`EraLibrary::migrate_from_previous`] of the next one.
    fn export(&self) -> Result<Vec<u8>, CallError>;
}

impl Clone for Box<dyn LibraryState> {
    fn clone(&self) -> Self {
        self.boxed_clone()
    }
}

impl fmt::Debug for dyn LibraryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LibraryState of era {}", self.era())
    }
}

/// An encoded block of a past era its library has read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PastBlock {
    era: EraId,
    bytes: Arc<[u8]>,
    summary: BlockSummary,
}

impl PastBlock {
    #[must_use]
    pub const fn era(&self) -> EraId {
        self.era
    }

    /// The encoded block, era id first.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub const fn summary(&self) -> &BlockSummary {
        &self.summary
    }

    /// The tip once this block is applied.
    #[must_use]
    pub const fn tip(&self) -> Tip {
        Tip {
            block_id: self.summary.block_id,
            hash: self.summary.hash,
        }
    }
}

/// Why a library refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CallError {
    pub message: String,
    /// Whether the failure may be transient.
    pub is_retryable: bool,
}
