//! Validating and applying an L2 block to state, with no storage and no Bedrock dependency.

pub use apply::{
    Tip, apply_block, apply_block_to_state, apply_judged_block_to_state, check_injected_deposits,
    validate_against_tip, validate_link,
};
pub use ingest_error::BlockIngestError;
pub use migration::{MigrationError, state_from_previous_era};

pub mod apply;
pub mod classify;
pub mod full_stake_releases;
pub mod ingest_error;
pub mod migration;
