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
    pub state: FinalState,
    pub meta: BlockMeta,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum FinalState {
    Current(BorshArc<V03State>),
    Past {
        era: u32,
        /// What the era's library exports, and imports again.
        exported: Vec<u8>,
    },
}

impl Storable for FinalSnapshotRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeRewritten;
    const DATA_NAME: &'static str = "final_snapshot";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use common::block::BlockMeta;
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::{FinalSnapshotRecord, FinalState};
    use crate::storage::samples::{full_block, state};

    const _: fn(&FinalState) = |state| match state {
        FinalState::Current(_) | FinalState::Past { .. } => {}
    };

    #[test]
    fn layout() {
        assert_layout!(
            SingletonKey => FinalSnapshotRecord {
                state: FinalState::Current(state()),
                meta: BlockMeta::from(&full_block()),
            },
            SingletonKey => FinalSnapshotRecord {
                state: FinalState::Past {
                    era: 1,
                    exported: vec![2; 3],
                },
                meta: BlockMeta::from(&full_block()),
            },
        );
    }
}
