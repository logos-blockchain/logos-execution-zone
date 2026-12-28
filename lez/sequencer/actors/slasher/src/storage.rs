//! What the slasher keeps in the store.

use sequencer_storage_actor::{Schema, StoredType, Stores};
use trait_set::trait_set;

pub use self::slash::{Approvals, SlashRecord, StakeSignature};

pub mod slash;

/// Every type the slasher stores.
pub const SCHEMA: Schema = Schema::new(&[StoredType::of::<SlashRecord>()]);

trait_set! {
    /// A storage actor keeping everything the slasher stores.
    pub trait SlasherStorage = Stores<SlashRecord>;
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_stored_type_has_a_layout_test() {
        sequencer_storage_actor::assert_every_layout_tested!(super::SCHEMA);
    }
}
