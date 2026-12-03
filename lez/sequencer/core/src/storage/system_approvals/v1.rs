use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

/// The pending `system_upgrader` approvals, as
/// [`SystemApprovals`](crate::system_approvals::SystemApprovals) encodes them.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct SystemApprovalsRecord {
    pub bytes: Vec<u8>,
}

impl Storable for SystemApprovalsRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "system_approvals";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::SystemApprovalsRecord;

    #[test]
    fn layout() {
        assert_layout!(
            SingletonKey => SystemApprovalsRecord {
                bytes: vec![20, 21],
            },
        );
    }
}
