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

#[cfg(test)]
mod tests {
    use common::{HashType, transaction::TxEvents};
    use lee_core::program::{ProgramEvent, TransactionEvent};
    use sequencer_storage_actor::{assert_layout, encoding::BigEndian};

    use super::BlockEventsRecord;
    use crate::storage::samples::id;

    fn tx_events(tx_index: u32, seed: u8) -> TxEvents {
        let event = |event_seed: u8| TransactionEvent {
            account_id: id(event_seed),
            event: ProgramEvent {
                selector: [event_seed.wrapping_add(1); 8],
                data: vec![event_seed.wrapping_add(2), event_seed.wrapping_add(3)],
            },
        };
        TxEvents {
            tx_index,
            tx_hash: HashType([seed; 32]),
            events: vec![event(seed.wrapping_add(1)), event(seed.wrapping_add(5))],
        }
    }

    #[test]
    fn layout() {
        assert_layout!(
            BigEndian::new(&10) => BlockEventsRecord {
                events: vec![tx_events(11, 12), tx_events(13, 14)],
            },
        );
    }
}
