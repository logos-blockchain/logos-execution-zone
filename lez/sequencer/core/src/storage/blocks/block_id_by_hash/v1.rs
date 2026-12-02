use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable};

/// The id of the stored block with a given hash.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct BlockIdByHashRecord {
    pub block_id: BlockId,
}

impl Storable for BlockIdByHashRecord {
    type Key = HashType;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
    const DATA_NAME: &'static str = "block_id_by_hash";
    const VERSION: u8 = 1;
}
