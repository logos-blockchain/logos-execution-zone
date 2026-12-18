//! What the sequencer stores, and how it is brought up to date.

use sequencer_storage_actor::{MigrationStep, Schema};

/// Every type the sequencer stores.
pub const SCHEMA: Schema = Schema::merge(&[
    sequencer_core::storage::SCHEMA,
    sequencer_bedrock_actor::storage::SCHEMA,
    sequencer_slasher_actor::storage::SCHEMA,
    sequencer_bridge_actor::storage::SCHEMA,
]);

/// Every migration since the first release, oldest first.
///
/// Only ever add to its end. A step is named after the date and what it does, e.g.
/// `2026_12_10_deposit_slot`.
pub const MIGRATIONS: &[MigrationStep] = &[];
