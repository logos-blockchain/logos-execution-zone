use borsh::{BorshDeserialize, BorshSerialize};
use common::transaction::TxEvents;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::BigEndian};

/// The events of the transactions of a stored block.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct BlockEventsRecord {
    pub events: Vec<TxEvents>,
}

impl Storable for BlockEventsRecord {
    type Key = BigEndian<BlockId>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeAppended;
    const DATA_NAME: &'static str = "block_events";
    const VERSION: u8 = 1;
}
