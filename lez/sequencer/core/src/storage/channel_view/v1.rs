use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

/// The unfinalized channel view the head is folded from, as
/// [`ChainState`](chain_state::ChainState) encodes it.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct ChannelViewRecord {
    pub bytes: Vec<u8>,
}

impl Storable for ChannelViewRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "channel_view";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::ChannelViewRecord;

    #[test]
    fn layout() {
        assert_layout!(
            SingletonKey => ChannelViewRecord {
                bytes: vec![18, 19],
            },
        );
    }
}
