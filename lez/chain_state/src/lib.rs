//! Storage-free chain-state core used by the LEZ sequencer:
//! the [`apply_block`] entry point plus [`BlockIngestError`], [`StallReason`],
//! [`Tip`], and [`AcceptOutcome`]. See [`ChainState`] for the two-tier model.

pub use apply::{
    AcceptOutcome, Tip, apply_block, apply_block_to_state, apply_judged_block_to_state,
    check_injected_deposits, validate_against_tip,
};
pub use chain::{ChainState, ChannelEntry, L1Order, NoteKey, PublishRecord, note_key};
pub use consistency::{Anchor, AnchorConsistencyCheck, ChainConsistency, ChainMismatch};
pub use ingest_error::BlockIngestError;
pub use mintable_deposits::{DepositFinality, L1Deposit};
pub use stall_reason::StallReason;

pub mod apply;
pub mod chain;
pub mod classify;
pub mod consistency;
pub mod full_stake_releases;
pub mod ingest_error;
pub mod mintable_deposits;
pub mod stall_reason;
pub mod timeout_node;
