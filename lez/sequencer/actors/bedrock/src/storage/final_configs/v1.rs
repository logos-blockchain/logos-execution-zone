use std::{collections::BTreeMap, ops::Range};

use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

/// The channel's final configs, as zone-sdk reported them.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct FinalConfigs {
    pub covered: Range<u64>,
    pub config_keys: BTreeMap<u64, Vec<[u8; 32]>>,
}

impl Storable for FinalConfigs {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "final_configs";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::{assert_layout, assert_migrated_layout, encoding::SingletonKey};

    use super::FinalConfigs;
    use crate::storage::final_configs::DropV1;

    fn sample() -> FinalConfigs {
        FinalConfigs {
            covered: 1..9,
            config_keys: [(2, vec![[3; 32], [4; 32]]), (5, vec![[6; 32], [7; 32]])].into(),
        }
    }

    #[test]
    fn layout() {
        assert_layout!(SingletonKey => sample());
    }

    #[test]
    fn migrated_layout() {
        assert_migrated_layout!(DropV1, SingletonKey => sample());
    }
}
