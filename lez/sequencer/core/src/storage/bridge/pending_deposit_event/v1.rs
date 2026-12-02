use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use sequencer_storage_actor::{ColumnFamily, Storable};

/// An L1 deposit event observed but not yet seen finalized.
///
/// Purely a liveness queue: whether to emit a mint is decided against chain
/// state, and the record is dropped once its mint finalizes.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PendingDepositEventRecord {
    pub deposit_op_id: HashType,
    pub source_tx_hash: HashType,
    pub amount: u64,
    pub metadata: Vec<u8>,
}

impl Storable for PendingDepositEventRecord {
    type Key = HashType;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::ShortLived;
    const DATA_NAME: &'static str = "pending_deposit_event";
    const VERSION: u8 = 1;
}
