use borsh::{BorshDeserialize, BorshSerialize};
use common::block::BlockMeta;
use lee::V03State;
use sequencer_storage_actor::{
    ColumnFamily, Storable,
    encoding::{BorshArc, SingletonKey},
};

/// State and meta of the last L1-finalized block.
///
/// One record rather than two, so the pair can never disagree about which block
/// the state belongs to.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct FinalSnapshotRecord {
    pub state: BorshArc<V03State>,
    pub meta: BlockMeta,
}

impl Storable for FinalSnapshotRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeRewritten;
    const DATA_NAME: &'static str = "final_snapshot";
    const VERSION: u8 = 1;
}
