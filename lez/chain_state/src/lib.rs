//! Storage-free chain-state core used by the LEZ sequencer:
//! the [`apply_block`] entry point plus [`BlockIngestError`], [`StallReason`],
//! [`Tip`], and [`AcceptOutcome`]. See [`ChainState`] for the two-tier model.

pub use block_execution::{
    BlockIngestError, Tip, apply, apply_block, apply_block_to_state, apply_judged_block_to_state,
    check_injected_deposits, classify, full_stake_releases, ingest_error, validate_against_tip,
};
pub use chain::{
    AcceptOutcome, ChainState, ChannelEntry, L1DepositRecord, L1Order, PublishRecord, note_key,
};
pub use consistency::{Anchor, AnchorConsistencyCheck, ChainConsistency, ChainMismatch};
pub use era::{EraBlock, EraState, Eras, PastStateError, StateInPastEra};
pub use era_host::Deposit;
pub use stall_reason::StallReason;

pub mod chain;
pub mod consistency;
pub mod era;
pub mod stall_reason;
pub mod timeout_node;
