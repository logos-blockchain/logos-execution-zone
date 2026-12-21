use borsh::{BorshDeserialize, BorshSerialize};
use lee::AccountId;
use lee_core::BlockId;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::BigEndian};

/// A stored block holding a transaction that affects a public account.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct AccountBlockRecord {
    pub account_id: AccountId,
    pub block_id: BlockId,
}

impl Storable for AccountBlockRecord {
    type Key = AccountBlockKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
    const DATA_NAME: &'static str = "account_block";
    const VERSION: u8 = 1;
}

/// Key of an [`AccountBlockRecord`]: the account, then the block id, so the blocks of one account
/// are kept together, lowest id first.
#[derive(Clone)]
pub struct AccountBlockKey {
    bytes: [u8; 32 + 8],
}

impl AccountBlockKey {
    #[must_use]
    pub fn new(account_id: AccountId, block_id: BlockId) -> Self {
        let mut bytes = [0; 32 + 8];
        bytes[..32].copy_from_slice(account_id.as_ref());
        bytes[32..].copy_from_slice(BigEndian::new(&block_id).as_ref());
        Self { bytes }
    }
}

impl AsRef<[u8]> for AccountBlockKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl TryFrom<&[u8]> for AccountBlockKey {
    type Error = std::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self {
            bytes: bytes.try_into()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use sequencer_storage_actor::assert_layout;

    use super::{AccountBlockKey, AccountBlockRecord};
    use crate::storage::samples::id;

    #[test]
    fn layout() {
        assert_layout!(
            AccountBlockKey::new(id(8), 9) => AccountBlockRecord {
                account_id: id(8),
                block_id: 9,
            },
        );
    }
}
