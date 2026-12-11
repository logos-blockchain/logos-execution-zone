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

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::FinalConfigs;
    use crate::actor::finality::ConfigIndex;

    #[test]
    fn layout() {
        let mut configs = ConfigIndex::starting_at(1);
        configs.extend_final(
            [(2, vec![[3; 32], [4; 32]]), (5, vec![[6; 32], [7; 32]])],
            8,
        );

        assert_layout!(SingletonKey => FinalConfigs(configs));
    }
}
