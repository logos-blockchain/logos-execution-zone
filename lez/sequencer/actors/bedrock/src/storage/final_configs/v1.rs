use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

use crate::actor::finality::ConfigIndex;

/// The channel's final configs.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct FinalConfigs(pub(crate) ConfigIndex);

impl Storable for FinalConfigs {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "final_configs";
    const VERSION: u8 = 1;
}
