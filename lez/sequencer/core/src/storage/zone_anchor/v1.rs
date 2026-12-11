use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

/// The last channel block read back and verified from Bedrock: the anchor for
/// the startup consistency check and the resume point for reconstruction.
///
/// `slot` is the raw L1 inscription slot; the caller converts to and from the
/// zone-sdk `Slot`, which does not derive borsh and so cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ZoneAnchorRecord {
    pub slot: u64,
    pub block_id: BlockId,
    pub hash: HashType,
}

impl Storable for ZoneAnchorRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "zone_anchor";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use common::HashType;
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::ZoneAnchorRecord;

    #[test]
    fn layout() {
        assert_layout!(
            SingletonKey => ZoneAnchorRecord {
                slot: 15,
                block_id: 16,
                hash: HashType([17; 32]),
            },
        );
    }
}
