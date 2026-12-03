use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable};

/// The id of the stored block holding a transaction with a given hash.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct BlockIdByTransactionRecord {
    pub block_id: BlockId,
}

impl Storable for BlockIdByTransactionRecord {
    type Key = HashType;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
    const DATA_NAME: &'static str = "block_id_by_transaction";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use common::HashType;
    use sequencer_storage_actor::assert_layout;

    use super::BlockIdByTransactionRecord;

    #[test]
    fn layout() {
        assert_layout!(HashType([6; 32]) => BlockIdByTransactionRecord { block_id: 7 });
    }
}
