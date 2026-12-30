//! Reexports of types used by sequencer rpc specification.

use std::{collections::BTreeMap, fmt::Display, str::FromStr};

use common::event_filter::{EventRangeError, Selector, resolve_event_block_range};
pub use common::{
    Finality, HashType, PageLimit,
    block::{Block, TransactionReceipt},
    transaction::{LeeTransaction, SubmittedTransaction},
};
pub use lee::{
    Account, AccountData, AccountId, Actor, EncryptedNote, ProgramId, Publication, PublicationsPage,
};
pub use lee_core::{
    BlockId, Commitment, CommitmentPosition, CommitmentSetDigest, MembershipProof, Nullifier,
    account::Nonce,
};
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay, hex::Hex, serde_as};

#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChannelId(#[serde_as(as = "Hex")] pub [u8; 32]);

/// The zone every signature binds to: sha256(channel id, genesis hash), so a chain recreated on a
/// channel is a new zone.
#[serde_as]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ZoneId(#[serde_as(as = "Hex")] pub [u8; 32]);

/// An account by the size of its actor states rather than their content, so the reply does not
/// grow with what programs wrote there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub nonce: Nonce,
    /// [`None`] if the native token actor state is not a canonical balance.
    pub balance: Option<u128>,
    /// Byte length of each actor state, by its program.
    pub actor_state_lens: BTreeMap<AccountId, u64>,
}

/// A place in an account's transactions, as `getTransactionsByAccount` handed it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransactionsCursor {
    pub entry: u64,
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransactionsPage {
    pub transactions: Vec<LeeTransaction>,
    /// What to ask the next page with; [`None`] once there is none.
    pub next_cursor: Option<AccountTransactionsCursor>,
}

/// The fee market priced off the head state: what a public transaction sizes
/// its `max_fee` against, and what a private transaction prices its in-proof
/// fee at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeStateQuote {
    /// The height of the quoted fee state, for staleness checks.
    pub height: u64,
    /// Execution base fee at `height`, per cycle.
    pub base_fee_exec: u64,
    /// Storage base fee at `height`, per byte.
    pub base_fee_stor: u64,
    /// Lowest possible execution base fee of the next block: the market stepped
    /// once at an empty block. The block being filled is not observable at
    /// query time, so the next-block figures are a band, not an estimate.
    pub next_base_fee_exec_floor: u64,
    /// Highest possible execution base fee of the next block: the market
    /// stepped once at a block filled to its caps.
    pub next_base_fee_exec_ceiling: u64,
    /// Lowest possible storage base fee of the next block.
    pub next_base_fee_stor_floor: u64,
    /// Highest possible storage base fee of the next block.
    pub next_base_fee_stor_ceiling: u64,
    /// Per-block execution gas cap; no transaction may declare more.
    pub max_gas_exec: u64,
    /// Per-block storage gas cap; no transaction may carry more bytes.
    pub max_gas_stor: u64,
}

/// What the sequencer is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum SequencerStatus {
    /// Replaying the channel's finalized history up to the last slot the Bedrock node has
    /// finalized.
    #[serde(rename_all = "camelCase")]
    Bootstrapping {
        /// The Bedrock slot bootstrapping completes at: the last one the node had finalized when
        /// following the channel started. [`None`] if it could not be read.
        target_slot: Option<u64>,
        /// The Bedrock slot the finalized history is replayed up to, [`None`] before the first
        /// update.
        replayed_up_to_slot: Option<u64>,
        /// Height of the chain replayed so far, [`None`] while it is empty.
        height: Option<BlockId>,
    },
    /// Following the channel and producing blocks on its turns.
    #[serde(rename_all = "camelCase")]
    Online { height: BlockId, is_our_turn: bool },
}

/// Request for events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetEventsFilter {
    pub from_block: Option<BlockId>,
    pub to_block: Option<BlockId>,
    pub tx_hash: Option<HashType>,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilterKinds {
    TxHash(HashType),
    // Inclusive.
    BlockRange {
        from_block: BlockId,
        to_block: BlockId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFilterPlan {
    pub event_filter_kind: EventFilterKinds,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum PlanError {
    #[error("Event range check failed: {0}")]
    RangeError(#[from] EventRangeError),
    #[error("Failed to resolve request type")]
    UnresolvableRequest,
}

impl GetEventsFilter {
    pub fn into_plan(self, tip: BlockId) -> Result<EventFilterPlan, PlanError> {
        let Self {
            from_block,
            to_block,
            tx_hash,
            program_account_id,
            selector,
        } = self;

        if tx_hash.is_some() && (from_block.is_some() || to_block.is_some()) {
            return Err(PlanError::UnresolvableRequest);
        }

        if tx_hash.is_none() && from_block.is_none() {
            return Err(PlanError::UnresolvableRequest);
        }

        if let Some(tx_hash) = tx_hash {
            Ok(EventFilterPlan {
                event_filter_kind: EventFilterKinds::TxHash(tx_hash),
                program_account_id,
                selector,
            })
        } else {
            let (from_block, to_block) = resolve_event_block_range(
                from_block.expect("Must be present after previous checks"),
                to_block,
                tip,
            )?;

            Ok(EventFilterPlan {
                event_filter_kind: EventFilterKinds::BlockRange {
                    from_block,
                    to_block,
                },
                program_account_id,
                selector,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_serialize_as_lowercase_hex() {
        let channel_id = ChannelId([0xab; 32]);
        let json = serde_json::to_string(&channel_id).unwrap();

        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_str::<ChannelId>(&json).unwrap(),
            channel_id
        );
    }

    #[test]
    fn status_is_tagged_by_state() {
        let status = SequencerStatus::Bootstrapping {
            target_slot: Some(7),
            replayed_up_to_slot: None,
            height: Some(3),
        };

        assert_eq!(
            serde_json::to_value(&status).unwrap(),
            serde_json::json!({
                "state": "bootstrapping",
                "targetSlot": 7,
                "replayedUpToSlot": null,
                "height": 3,
            })
        );
    }

    #[test]
    fn filter_plan_correct_unresolvability() {
        let filter_1 = GetEventsFilter {
            from_block: None,
            to_block: None,
            tx_hash: None,
            program_account_id: None,
            selector: None,
        };

        let filter_2 = GetEventsFilter {
            from_block: None,
            to_block: Some(5),
            tx_hash: None,
            program_account_id: None,
            selector: None,
        };

        let filter_3 = GetEventsFilter {
            from_block: Some(3),
            to_block: Some(5),
            tx_hash: Some(HashType([42; 32])),
            program_account_id: None,
            selector: None,
        };

        let filter_plan_1 = filter_1.into_plan(5);
        let filter_plan_2 = filter_2.into_plan(5);
        let filter_plan_3 = filter_3.into_plan(5);

        assert_eq!(filter_plan_1, Err(PlanError::UnresolvableRequest));
        assert_eq!(filter_plan_2, Err(PlanError::UnresolvableRequest));
        assert_eq!(filter_plan_3, Err(PlanError::UnresolvableRequest));
    }
}

/// A sequencer's Ed25519 public key, hex on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, SerializeDisplay, DeserializeFromStr)]
pub struct SequencerPublicKey(pub [u8; 32]);

impl Display for SequencerPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl FromStr for SequencerPublicKey {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self(bytes))
    }
}

/// Bytes, hex on the wire.
#[derive(Debug, Clone, PartialEq, Eq, SerializeDisplay, DeserializeFromStr)]
pub struct HexBytes(pub Vec<u8>);

impl Display for HexBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

impl FromStr for HexBytes {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode(s.trim()).map(Self)
    }
}

/// The `system_upgrader` changes a sequencer holds committee approvals of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProposalReport {
    /// Approvals the committee must reach for a `Schedule` or `Install`.
    pub threshold: u32,
    /// Approvals the committee must reach for a `Cancel`; `None` from a node that predates it.
    #[serde(default)]
    pub cancel_threshold: Option<u32>,
    pub proposals: Vec<SystemProposal>,
}

/// A proposed `system_upgrader` change and the approvals held of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProposal {
    /// SHA-256 of the proposal's bytes, as `approve_system_change` prints it.
    pub proposal_hash: HashType,
    /// The proposal, borsh-encoded.
    pub proposal: HexBytes,
    pub approvals: Vec<SystemProposalApproval>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProposalApproval {
    pub signer: SequencerPublicKey,
    pub valid_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFinalitySubscriptionFilter {
    pub after: Option<BlockId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionSubscriptionFilter {
    pub tx_hash: Option<HashType>,
    pub affects_account: Option<AccountId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSubscriptionFilter {
    pub tx_hash: Option<HashType>,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}
