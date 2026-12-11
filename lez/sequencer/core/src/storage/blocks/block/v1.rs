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

#[cfg(test)]
mod tests {
    //! A `const _` match fails to build when its enum gains a variant, so the new variant gets a
    //! sample too.

    use common::{
        HashType,
        block::{BedrockStatus, Block, HashableBlockData},
    };
    use sequencer_storage_actor::{assert_layout, encoding::BigEndian};

    use super::BlockRecord;
    use crate::storage::samples::full_block;

    const _: fn(&BedrockStatus) = |status| match status {
        BedrockStatus::Pending | BedrockStatus::Safe | BedrockStatus::Finalized => {}
    };

    fn empty_block(block_id: u8, bedrock_status: BedrockStatus) -> Block {
        let mut block = HashableBlockData {
            block_id: block_id.into(),
            prev_block_hash: HashType([block_id; 32]),
            timestamp: block_id.into(),
            transactions: Vec::new(),
            receipts: Vec::new(),
        }
        .into_pending_block();
        block.bedrock_status = bedrock_status;
        block
    }

    #[test]
    fn layout() {
        assert_layout!(
            BigEndian::new(&1) => BlockRecord {
                block: full_block(),
            },
            BigEndian::new(&2) => BlockRecord {
                block: empty_block(2, BedrockStatus::Safe),
            },
            BigEndian::new(&3) => BlockRecord {
                block: empty_block(3, BedrockStatus::Finalized),
            },
        );
    }
}
