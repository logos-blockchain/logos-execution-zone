//! What the Bedrock actor keeps in the store.

use sequencer_storage_actor::{Schema, StoredType, Stores};
use trait_set::trait_set;

pub use self::{final_configs::FinalConfigs, zone_checkpoint::ZoneCheckpoint};

pub mod final_configs;
pub mod zone_checkpoint;

/// Every type the Bedrock actor stores.
pub const SCHEMA: Schema = Schema::new(&[
    StoredType::of::<ZoneCheckpoint>(),
    StoredType::of::<FinalConfigs>(),
]);

trait_set! {
    /// A storage actor keeping everything the Bedrock actor stores.
    pub trait BedrockStorage = Stores<ZoneCheckpoint> + Stores<FinalConfigs>;
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_stored_type_has_a_layout_test() {
        sequencer_storage_actor::assert_every_layout_tested!(super::SCHEMA);
    }
}
