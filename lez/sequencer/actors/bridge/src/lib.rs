//! The bridge between L1 and the zone: the L1 deposits the sequencer mints, and the withdrawals
//! it publishes.
//!
//! The executor hands it the L1 events and the chain's moves, and takes the mints it proposes as
//! plain transactions.

pub use actor::BridgeActor;
pub use r#trait::BridgeActorTrait;

pub mod actor;
pub mod error;
mod mints;
#[cfg(feature = "mock")]
pub mod mock;
pub mod protocol;
pub mod storage;
pub mod r#trait;

pub type Result<T> = std::result::Result<T, error::Error>;
