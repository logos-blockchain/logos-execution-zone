use borsh::{BorshDeserialize, BorshSerialize};
use common::block::Block;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::BigEndian};

/// A stored block.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct BlockRecord {
    pub block: Block,
}

impl Storable for BlockRecord {
    type Key = BigEndian<BlockId>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Appended;
    const DATA_NAME: &'static str = "block";
    const VERSION: u8 = 1;
}
