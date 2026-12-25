use common::{HashType, block::TransactionReceipt};
use serde::{Deserialize, Serialize};

/// Why an L2 block from the channel could not be applied.
///
/// Persisted in `RocksDB` (as part of `chain_state::StallReason`), so every variant
/// must be `Clone + Serialize + Deserialize`.
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum BlockIngestError {
    #[error("Failed to deserialize L2 block: {0}")]
    /// Here we store the error string that is derived from [`borsh::from_slice`]'s [`Err`].
    Deserialize(String),
    #[error("Unexpected block id: expected {expected}, got {got}")]
    UnexpectedBlockId { expected: u64, got: u64 },
    #[error("Broken chain link: expected prev {expected_prev}, got {got_prev}")]
    BrokenChainLink {
        expected_prev: HashType,
        got_prev: HashType,
    },
    #[error("Block hash mismatch: computed {computed}, header {header}")]
    HashMismatch {
        computed: HashType,
        header: HashType,
    },
    #[error("Block has no transactions")]
    EmptyBlock,
    #[error("Last transaction must be the public clock invocation for the block timestamp")]
    InvalidClockTransaction,
    #[error("Second-to-last transaction must be the canonical public fee invocation")]
    InvalidFeeTransaction,
    #[error("Block reward target is not a spendable account: {reason}")]
    InvalidRewardTarget {
        /// Why the fee transaction's reward account is not allowed.
        reason: String,
    },
    #[error(
        "Transaction {tx_index} invokes system_upgrader outside the one slot before the fee \
         transaction"
    )]
    MisplacedSystemUpgraderTransaction {
        /// Index of the offending transaction within the block body.
        tx_index: u64,
    },
    #[error("The block activates system program {name}'s upgrade but does not apply it")]
    MissedSystemUpgrade {
        /// The system program whose upgrade is due.
        name: String,
    },
    #[error("Transaction {tx_index} failed fee classification: {reason}")]
    InvalidFeeClass {
        /// Index of the failing transaction within the block body.
        tx_index: u64,
        reason: String,
    },
    #[error("Transaction {tx_index} is a user public transaction that omits its required fee")]
    MissingFeeDeclaration {
        /// Index of the offending transaction within the block body.
        tx_index: u64,
    },
    #[error("Transaction {tx_index} exceeds a block gas cap: {reason}")]
    GasCapExceeded {
        /// Index of the transaction that breached the cap.
        tx_index: u64,
        reason: String,
    },
    #[error("Transaction {tx_index} modifies a restricted system account: {reason}")]
    RestrictedAccountModification {
        /// Index of the offending transaction within the block body.
        tx_index: u64,
        reason: String,
    },
    #[error("Genesis block must contain only public transactions")]
    NonPublicGenesisTransaction,
    #[error("Transaction {tx_index} is listed with receipt {listed:?}, but settled to {settled:?}")]
    ReceiptMismatch {
        tx_index: u64,
        /// `None` when the block lists fewer receipts than it has user transactions.
        listed: Option<Box<TransactionReceipt>>,
        /// `None` when the block lists more.
        settled: Option<Box<TransactionReceipt>>,
    },
    #[error("Transaction {tx_index} releases the whole stake of {key} before its removal is final")]
    UnfinalizedRelease {
        /// Index of the offending transaction within the block body.
        tx_index: u64,
        /// The released sequencer key, hex.
        key: String,
    },
    #[error("Transaction {tx_index} mints deposit {op_id}, which this node has not seen on L1")]
    UnbackedDeposit {
        /// Index of the offending transaction within the block body.
        tx_index: u64,
        /// The deposit's L1 op id, hex.
        op_id: String,
    },
    #[error("State transition failed at transaction {tx_index}: {reason}")]
    StateTransition {
        /// Index of the failing transaction within the block body.
        tx_index: u64,
        /// Reason string from `lee::Error` to `anyhow::Error` to `{:#}`.
        ///
        /// This is required because `lee::Error` is not `Clone + Serialize + Deserialize`, so we
        /// cannot store it directly.
        reason: String,
    },
    #[error("system_upgrader's registry in this node's state does not decode")]
    UndecodableSystemRegistry,
    #[error("A block from era {block_era} cannot follow a state from era {state_era}")]
    EraOutOfOrder { state_era: u32, block_era: u32 },
    #[error("The library of era {era} refused the block: {reason}")]
    RefusedByPastEra {
        era: u32,
        reason: String,
        /// Whether the library reports the failure as one that may be transient.
        is_retryable: bool,
    },
    #[error("The state from era {from_era} does not migrate to the next era: {reason}")]
    EraMigration { from_era: u32, reason: String },
}

impl From<common::system_upgrades::UndecodableRegistry> for BlockIngestError {
    fn from(_: common::system_upgrades::UndecodableRegistry) -> Self {
        Self::UndecodableSystemRegistry
    }
}

impl BlockIngestError {
    /// Whether the failure may be transient rather than a property of the block.
    ///
    /// FIXME: `StateTransition` is too coarse — its `reason` string mixes genuine
    /// state-transition rejections with host failures of the risc0 executor. Once it
    /// carries a structured cause, narrow this so only host failures retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::StateTransition { .. }
                | Self::RefusedByPastEra {
                    is_retryable: true,
                    ..
                }
        )
    }

    /// Whether the failure is the block's producer's doing, rather than this node's own state. No
    /// failure around a past era is held against a producer.
    #[must_use]
    pub const fn blames_producer(&self) -> bool {
        !matches!(
            self,
            Self::UndecodableSystemRegistry
                | Self::EraOutOfOrder { .. }
                | Self::RefusedByPastEra { .. }
                | Self::EraMigration { .. }
        )
    }

    /// Whether the block is invalid in itself, rather than out of place on the tip.
    #[must_use]
    pub const fn is_invalid_block(&self) -> bool {
        match self {
            Self::UnexpectedBlockId { .. }
            | Self::BrokenChainLink { .. }
            | Self::UndecodableSystemRegistry
            | Self::EraOutOfOrder { .. }
            | Self::EraMigration { .. } => false,
            Self::Deserialize(_)
            | Self::HashMismatch { .. }
            | Self::EmptyBlock
            | Self::InvalidClockTransaction
            | Self::InvalidFeeTransaction
            | Self::InvalidRewardTarget { .. }
            | Self::MisplacedSystemUpgraderTransaction { .. }
            | Self::MissedSystemUpgrade { .. }
            | Self::InvalidFeeClass { .. }
            | Self::MissingFeeDeclaration { .. }
            | Self::GasCapExceeded { .. }
            | Self::RestrictedAccountModification { .. }
            | Self::NonPublicGenesisTransaction
            | Self::ReceiptMismatch { .. }
            | Self::UnfinalizedRelease { .. }
            | Self::UnbackedDeposit { .. }
            | Self::StateTransition { .. }
            | Self::RefusedByPastEra { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_and_round_trips_externally_tagged() {
        let err = BlockIngestError::UnexpectedBlockId {
            expected: 5,
            got: 7,
        };
        let value = serde_json::to_value(&err).expect("serialize");
        assert_eq!(
            value,
            serde_json::json!({ "UnexpectedBlockId": { "expected": 5, "got": 7 } })
        );
        let back: BlockIngestError = serde_json::from_value(value).expect("deserialize");
        assert!(matches!(
            back,
            BlockIngestError::UnexpectedBlockId {
                expected: 5,
                got: 7
            }
        ));
    }
}
