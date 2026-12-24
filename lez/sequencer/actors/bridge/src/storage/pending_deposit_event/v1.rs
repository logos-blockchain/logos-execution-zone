use borsh::{BorshDeserialize, BorshSerialize};
use chain_state::L1Order;
use common::HashType;
use sequencer_bridge::DepositOpId;
use sequencer_storage_actor::{ColumnFamily, Storable};

/// An L1 deposit event observed but not yet seen finalized.
///
/// Purely a liveness queue: whether to emit a mint is decided against chain
/// state, and the record is dropped once its mint finalizes.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PendingDepositEventRecord {
    pub deposit_op_id: DepositOpId,
    pub source_tx_hash: HashType,
    pub amount: u64,
    pub metadata: Vec<u8>,
    /// Its position on final L1.
    pub at: L1Order,
}

impl Storable for PendingDepositEventRecord {
    type Key = DepositOpId;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::ShortLived;
    const DATA_NAME: &'static str = "pending_deposit_event";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use chain_state::L1Order;
    use common::HashType;
    use sequencer_storage_actor::assert_layout;

    use super::PendingDepositEventRecord;

    #[test]
    fn layout() {
        assert_layout!(
            [22; 32] => PendingDepositEventRecord {
                deposit_op_id: [23; 32],
                source_tx_hash: HashType([24; 32]),
                amount: 25,
                metadata: vec![26, 27],
                at: L1Order {
                    slot: 28,
                    index: 29,
                },
            },
        );
    }
}
