use borsh::{BorshDeserialize, BorshSerialize};
use chain_state::NoteKey;
use sequencer_storage_actor::{ColumnFamily, Storable};

/// Identity of one withdrawal: the id of the channel note it releases.
///
/// Shared by the intent recorded when the sequencer publishes a withdrawal and
/// the Bedrock event that later reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WithdrawalReconciliationKey {
    pub released_note_id: NoteKey,
}

impl AsRef<[u8]> for WithdrawalReconciliationKey {
    fn as_ref(&self) -> &[u8] {
        &self.released_note_id
    }
}

impl TryFrom<&[u8]> for WithdrawalReconciliationKey {
    type Error = std::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self {
            released_note_id: bytes.try_into()?,
        })
    }
}

/// An L2 withdraw intent this sequencer published, awaiting the Bedrock event
/// that reports it.
///
/// Carries no value: the key is the whole fact, and presence is the intent.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct PendingWithdrawalRecord;

impl Storable for PendingWithdrawalRecord {
    type Key = WithdrawalReconciliationKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::ShortLived;
    const DATA_NAME: &'static str = "pending_withdrawal";
    const VERSION: u8 = 1;
}

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::assert_layout;

    use super::{PendingWithdrawalRecord, WithdrawalReconciliationKey};

    #[test]
    fn layout() {
        assert_layout!(
            WithdrawalReconciliationKey {
                released_note_id: [28; 32],
            } => PendingWithdrawalRecord,
        );
    }
}
