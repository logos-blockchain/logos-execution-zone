use std::io::{ErrorKind, Read, Write};

use borsh::{BorshDeserialize, BorshSerialize};
use era_core::{CURRENT_ERA, EraId, EraKind, era_kind};
use lee_core::BlockId;
pub use lee_core::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, digest::FixedOutput as _};

use crate::{HashType, transaction::LeeTransaction};
pub type BlockHash = HashType;

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
pub struct BlockMeta {
    pub id: BlockId,
    pub hash: BlockHash,
}

impl From<&Block> for BlockMeta {
    fn from(block: &Block) -> Self {
        Self {
            id: block.header.block_id,
            hash: block.header.hash,
        }
    }
}

#[derive(Debug, Clone)]
/// Our own hasher.
/// Currently it is SHA256 hasher wrapper. May change in a future.
pub struct OwnHasher;

impl OwnHasher {
    #[must_use]
    pub fn hash(data: &[u8]) -> HashType {
        let mut hasher = Sha256::new();

        hasher.update(data);
        HashType(<[u8; 32]>::from(hasher.finalize_fixed()))
    }
}

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
pub struct BlockHeader {
    pub block_id: BlockId,
    pub prev_block_hash: BlockHash,
    pub hash: BlockHash,
    pub timestamp: Timestamp,
}

/// The fee one transaction paid; all zeros for a fee-exempt one (genesis transactions and exempt
/// shapes). A charged one held a reserve of `fee_base + tip + refund`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize,
)]
pub struct FeeReceipt {
    /// Charged execution gas, including a private proof's verification.
    pub gas_exec: u64,
    /// Charged storage gas.
    pub gas_stor: u64,
    pub fee_base: u128,
    /// For an in-proof fee, also a surplus kept rather than refunded.
    pub tip: u128,
    pub refund: u128,
}

/// The outcome of one user transaction, as its settlement produced it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize,
)]
pub struct TransactionReceipt {
    /// `true`: applied; `false`: the action reverted, and its fee was still charged.
    pub success: bool,
    pub fee: FeeReceipt,
}

impl TransactionReceipt {
    /// A fee-exempt tx, such as system-injected ones.
    pub const EXEMPT: Self = Self {
        success: true,
        fee: FeeReceipt {
            gas_exec: 0,
            gas_stor: 0,
            fee_base: 0,
            tip: 0,
            refund: 0,
        },
    };
}

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
pub struct BlockBody {
    pub transactions: Vec<LeeTransaction>,
    /// One per user transaction, parallel to `transactions`; the trailing fee and clock
    /// transactions have none.
    pub receipts: Vec<TransactionReceipt>,
}

impl BlockBody {
    /// Whether the transaction at `position` reverted.
    #[must_use]
    pub fn is_reverted(&self, position: usize) -> bool {
        self.receipts
            .get(position)
            .is_some_and(|receipt| !receipt.success)
    }
}

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
pub enum BedrockStatus {
    Pending,
    Safe,
    Finalized,
}

/// A block of [`CURRENT_ERA`].
///
/// Encoded as the era id (4 bytes, little endian), then the fields. Every era's block encoding
/// starts the same way, so any node reads the era first and leaves a block of another era to
/// that era's code.
#[derive(Debug, Clone)]
pub struct Block {
    pub header: BlockHeader,
    pub body: BlockBody,
    pub bedrock_status: BedrockStatus,
}

/// Bytes that are not a block of [`CURRENT_ERA`].
#[derive(Debug, thiserror::Error)]
pub enum BlockDecodeError {
    #[error("block of past era {era}")]
    PastEra { era: EraId },
    #[error("block of era {era}, newer than this node's era {CURRENT_ERA}: upgrade the node")]
    NewerEra { era: EraId },
    #[error("block of era {era}, which this node does not know")]
    UnknownEra { era: EraId },
    #[error("malformed block")]
    Malformed(#[source] std::io::Error),
}

/// Decoding a block of an era other than [`CURRENT_ERA`].
#[derive(Debug, thiserror::Error)]
#[error("block of era {era}, not of era {CURRENT_ERA}")]
pub struct ForeignEra {
    pub era: EraId,
}

impl BorshSerialize for Block {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&CURRENT_ERA.to_le_bytes())?;
        self.header.serialize(writer)?;
        self.body.serialize(writer)?;
        self.bedrock_status.serialize(writer)
    }
}

impl BorshDeserialize for Block {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut era = [0_u8; EraId::ENCODED_LEN];
        reader.read_exact(&mut era)?;
        let era = EraId::from_le_bytes(era);
        if era != CURRENT_ERA {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ForeignEra { era },
            ));
        }
        Ok(Self {
            header: BlockHeader::deserialize_reader(reader)?,
            body: BlockBody::deserialize_reader(reader)?,
            bedrock_status: BedrockStatus::deserialize_reader(reader)?,
        })
    }
}

impl Block {
    /// The block an inscription carries, or why it carries none of [`CURRENT_ERA`].
    ///
    /// Allows to get a more structured error rather then using [`borsh::from_slice`] directly.
    pub fn from_inscription(bytes: &[u8]) -> Result<Self, BlockDecodeError> {
        let Some(era) = EraId::of_encoded_block(bytes) else {
            return Err(BlockDecodeError::Malformed(ErrorKind::UnexpectedEof.into()));
        };
        match era_kind(era) {
            EraKind::Current => borsh::from_slice(bytes).map_err(BlockDecodeError::Malformed),
            EraKind::Past(_) => Err(BlockDecodeError::PastEra { era }),
            EraKind::Newer => Err(BlockDecodeError::NewerEra { era }),
            EraKind::Unknown => Err(BlockDecodeError::UnknownEra { era }),
        }
    }

    /// Recomputes the hash from this block's contents, for integrity verification
    /// against the value stored in `header.hash`.
    #[must_use]
    pub fn recompute_hash(&self) -> BlockHash {
        HashableBlockData {
            block_id: self.header.block_id,
            prev_block_hash: self.header.prev_block_hash,
            timestamp: self.header.timestamp,
            transactions: self.body.transactions.clone(),
            receipts: self.body.receipts.clone(),
        }
        .compute_hash()
    }
}

impl Serialize for Block {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::borsh_base64::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Block {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::borsh_base64::deserialize(deserializer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HashableBlockData {
    pub block_id: BlockId,
    pub prev_block_hash: BlockHash,
    pub timestamp: Timestamp,
    pub transactions: Vec<LeeTransaction>,
    /// See [`BlockBody::receipts`].
    pub receipts: Vec<TransactionReceipt>,
}

impl HashableBlockData {
    /// Domain-separated hash of the block contents:
    /// `SHA256(PREFIX || borsh(self))`. The single source of truth for both
    /// producing and verifying a block hash.
    #[must_use]
    pub fn compute_hash(&self) -> BlockHash {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/Message/Block/\x00\x00\x00\x00\x00\x00\x00\x00";

        let data_bytes = borsh::to_vec(self).unwrap();
        let mut bytes = Vec::with_capacity(
            PREFIX
                .len()
                .checked_add(data_bytes.len())
                .expect("length overflow"),
        );
        bytes.extend_from_slice(PREFIX);
        bytes.extend_from_slice(&data_bytes);
        OwnHasher::hash(&bytes)
    }

    #[must_use]
    pub fn into_pending_block(self) -> Block {
        let hash = self.compute_hash();
        Block {
            header: BlockHeader {
                block_id: self.block_id,
                prev_block_hash: self.prev_block_hash,
                hash,
                timestamp: self.timestamp,
            },
            body: BlockBody {
                transactions: self.transactions,
                receipts: self.receipts,
            },
            bedrock_status: BedrockStatus::Pending,
        }
    }
}

impl From<Block> for HashableBlockData {
    fn from(value: Block) -> Self {
        Self {
            block_id: value.header.block_id,
            prev_block_hash: value.header.prev_block_hash,
            timestamp: value.header.timestamp,
            transactions: value.body.transactions,
            receipts: value.body.receipts,
        }
    }
}

#[cfg(test)]
mod tests {
    use era_core::{CURRENT_ERA, EraId};

    use super::{Block, BlockDecodeError, ForeignEra, TransactionReceipt};
    use crate::{HashType, block::HashableBlockData, test_utils};

    fn encoded_block() -> Vec<u8> {
        let transactions = vec![test_utils::produce_dummy_empty_transaction()];
        let block = test_utils::produce_dummy_block(1, Some(HashType([1; 32])), transactions);
        borsh::to_vec(&block).unwrap()
    }

    fn with_era(mut bytes: Vec<u8>, era: EraId) -> Vec<u8> {
        bytes[..EraId::ENCODED_LEN].copy_from_slice(&era.to_le_bytes());
        bytes
    }

    #[test]
    fn a_block_is_encoded_after_its_era() {
        let bytes = encoded_block();
        assert_eq!(EraId::of_encoded_block(&bytes), Some(CURRENT_ERA));

        let block = Block::from_inscription(&bytes).unwrap();
        assert_eq!(borsh::to_vec(&block).unwrap(), bytes);
    }

    #[test]
    fn a_block_of_another_era_does_not_decode() {
        let newer = EraId(CURRENT_ERA.0 + 1);
        let bytes = with_era(encoded_block(), newer);

        let err = borsh::from_slice::<Block>(&bytes).unwrap_err();
        let foreign = err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ForeignEra>())
            .unwrap();
        assert_eq!(foreign.era, newer);
    }

    #[test]
    fn an_inscription_of_a_newer_era_asks_for_an_upgrade() {
        let newer = EraId(CURRENT_ERA.0 + 1);
        let bytes = with_era(encoded_block(), newer);
        assert!(matches!(
            Block::from_inscription(&bytes),
            Err(BlockDecodeError::NewerEra { era }) if era == newer
        ));
    }

    #[test]
    fn an_inscription_too_short_for_an_era_is_malformed() {
        assert!(matches!(
            Block::from_inscription(&[0, 0]),
            Err(BlockDecodeError::Malformed(_))
        ));
    }

    #[test]
    fn a_truncated_inscription_of_the_current_era_is_malformed() {
        let mut bytes = encoded_block();
        bytes.truncate(bytes.len() - 1);
        assert!(matches!(
            Block::from_inscription(&bytes),
            Err(BlockDecodeError::Malformed(_))
        ));
    }

    #[test]
    fn encoding_roundtrip() {
        let transactions = vec![test_utils::produce_dummy_empty_transaction()];
        let block = test_utils::produce_dummy_block(1, Some(HashType([1; 32])), transactions);
        let hashable = HashableBlockData::from(block);
        let bytes = borsh::to_vec(&hashable).unwrap();
        let block_from_bytes = borsh::from_slice::<HashableBlockData>(&bytes).unwrap();
        assert_eq!(hashable, block_from_bytes);
    }

    #[test]
    fn recompute_hash_matches_header_for_well_formed_block() {
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 5,
            prev_block_hash: HashType([9_u8; 32]),
            timestamp: 42,
            transactions: vec![test_utils::produce_dummy_empty_transaction()],
        }
        .into_pending_block();
        assert_eq!(block.recompute_hash(), block.header.hash);
    }

    #[test]
    fn recompute_hash_covers_the_receipts() {
        let block = HashableBlockData {
            block_id: 5,
            prev_block_hash: HashType([9_u8; 32]),
            timestamp: 42,
            transactions: vec![test_utils::produce_dummy_empty_transaction()],
            receipts: Vec::new(),
        }
        .into_pending_block();

        let mut listed = block.clone();
        listed.body.receipts.push(TransactionReceipt {
            success: false,
            ..TransactionReceipt::EXEMPT
        });
        assert_ne!(listed.recompute_hash(), block.header.hash);
        assert!(listed.body.is_reverted(0));
        assert!(!block.body.is_reverted(0));
    }

    #[test]
    fn recompute_hash_detects_tampering() {
        let block = HashableBlockData {
            receipts: Vec::new(),
            block_id: 5,
            prev_block_hash: HashType([9_u8; 32]),
            timestamp: 42,
            transactions: vec![test_utils::produce_dummy_empty_transaction()],
        }
        .into_pending_block();

        let mut tampered = block;
        tampered.header.timestamp = 99; // header changed; stale hash no longer matches
        assert_ne!(tampered.recompute_hash(), tampered.header.hash);
    }
}
