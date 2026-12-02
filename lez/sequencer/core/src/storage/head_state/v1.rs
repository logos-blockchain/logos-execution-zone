use borsh::{BorshDeserialize, BorshSerialize};
use lee::V03State;
use sequencer_storage_actor::{
    ColumnFamily, Storable,
    encoding::{BorshArc, SingletonKey},
};

/// The state after the last stored block.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct HeadStateRecord {
    pub state: BorshArc<V03State>,
}

impl Storable for HeadStateRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeRewritten;
    const DATA_NAME: &'static str = "head_state";
    const VERSION: u8 = 1;
}
