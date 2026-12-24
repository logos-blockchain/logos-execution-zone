//! What the explorer renders, shared by the server and the browser.
//!
//! The chain's own types do not build for WASM, so these mirror the parts of them the pages show.

use std::{fmt::Display, str::FromStr};

use base58::{FromBase58 as _, ToBase58 as _};
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};

#[cfg(feature = "ssr")]
mod convert;

pub type Nonce = u128;
pub type BlockId = u64;
pub type Timestamp = u64;

#[derive(
    Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, SerializeDisplay, DeserializeFromStr,
)]
pub struct AccountId {
    pub value: [u8; 32],
}

impl Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value.to_base58())
    }
}

impl FromStr for AccountId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s
            .from_base58()
            .map_err(|err| format!("invalid base58: {err:?}"))?;
        let value = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_err| format!("invalid length: expected 32 bytes, got {}", bytes.len()))?;
        Ok(Self { value })
    }
}

#[derive(
    Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, SerializeDisplay, DeserializeFromStr,
)]
pub struct HashType(pub [u8; 32]);

impl Display for HashType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl FromStr for HashType {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self(bytes))
    }
}

/// An account's balance and nonce, with each program actor state by size rather than content.
///
/// `balance` is `None` exactly when the native-token actor state is encoded non-canonically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub nonce: Nonce,
    pub balance: Option<u128>,
    pub actor_states: Vec<ActorStateSummary>,
}

/// A place in an account's transactions, as the sequencer handed it out.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransactionsCursor {
    pub entry: u64,
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransactionsPage {
    pub transactions: Vec<Transaction>,
    /// `None` once there is no next page.
    pub next_cursor: Option<AccountTransactionsCursor>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorStateSummary {
    pub program_account_id: AccountId,
    pub len: u64,
}

/// Selects one of an account's program actor states.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub account_id: AccountId,
    pub program_account_id: AccountId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub body: BlockBody,
    pub bedrock_status: BedrockStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub block_id: BlockId,
    pub prev_block_hash: HashType,
    pub hash: HashType,
    pub timestamp: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockBody {
    pub transactions: Vec<Transaction>,
    /// One per user transaction, parallel to `transactions`; the trailing fee and clock
    /// transactions have none.
    pub receipts: Vec<TransactionReceipt>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BedrockStatus {
    Pending,
    Safe,
    Finalized,
}

/// See `common::block::FeeReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeReceipt {
    pub gas_exec: u64,
    pub gas_stor: u64,
    pub fee_base: u128,
    pub tip: u128,
    pub refund: u128,
}

/// See `common::block::TransactionReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionReceipt {
    /// `true`: applied; `false`: the action reverted, and its fee was still charged.
    pub success: bool,
    /// All zeros for a fee-exempt transaction.
    pub fee: FeeReceipt,
}

impl TransactionReceipt {
    #[must_use]
    pub const fn is_exempt(&self) -> bool {
        let FeeReceipt {
            gas_exec,
            gas_stor,
            fee_base,
            tip,
            refund,
        } = self.fee;
        gas_exec == 0 && gas_stor == 0 && fee_base == 0 && tip == 0 && refund == 0
    }

    /// What the payer paid: the base fee and the tip.
    #[must_use]
    pub const fn fee_paid(&self) -> u128 {
        self.fee.fee_base.saturating_add(self.fee.tip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transaction {
    Public(PublicTransaction),
    PrivacyPreserving(PrivacyPreservingTransaction),
}

impl Transaction {
    #[must_use]
    pub const fn hash(&self) -> &HashType {
        match self {
            Self::Public(tx) => &tx.hash,
            Self::PrivacyPreserving(tx) => &tx.hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTransaction {
    pub hash: HashType,
    pub message: PublicMessage,
    pub witness_set: WitnessSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPreservingTransaction {
    pub hash: HashType,
    pub message: PrivacyPreservingMessage,
    pub witness_set: WitnessSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMessage {
    pub public_context: PublicExecutionContext,
    pub root: RootCall,
    /// The fee declaration, or `None` for a fee-exempt (system) transaction.
    pub fee: Option<FeeDeclaration>,
    pub nonces: Vec<(AccountId, Nonce)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeDeclaration {
    pub payer: AccountId,
    pub gas_limit: u64,
    pub tip: u64,
    pub max_fee: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCall {
    pub to: Actor,
    pub message_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundaryStep {
    /// Carries the public actor the private execution called.
    PrivateToPublic(Actor),
    /// Carries the public actor that called into the private execution.
    PublicToPrivate(Actor),
    EndPrivateSubtree,
    EndPublicSubtree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Authority {
    None,
    Signer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredActor {
    pub actor: Actor,
    pub authority: Authority,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicExecutionContext {
    pub actors: Vec<DeclaredActor>,
    pub authorized_accounts: Vec<AccountId>,
}

/// What a proof commits about its in-proof fee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenFee {
    pub refund_to: Option<AccountId>,
    pub tip: u64,
    /// Whether the proof commits the payer's transition for when the public part fails.
    pub has_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPreservingMessage {
    pub public_context: PublicExecutionContext,
    pub boundary: Vec<BoundaryStep>,
    pub nonces: Vec<(AccountId, Nonce)>,
    pub private_action_count: usize,
    pub block_validity_window: ValidityWindow,
    pub timestamp_validity_window: ValidityWindow,
    /// The fee transfer's refund target and fallback, when the proof runs one.
    pub proven_fee: Option<ProvenFee>,
    /// The fee declaration, paid by a public signer instead of inside the proof.
    pub fee: Option<FeeDeclaration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSet {
    pub entries: Vec<WitnessEntry>,
    /// Size of the proof, which a public transaction lacks.
    pub proof_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessEntry {
    pub auth_data: Vec<u8>,
    pub next: SigningKeyState,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyState {
    pub key_type: KeyType,
    pub key_commitment: [u8; 32],
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Schnorr,
    Wots,
    /// A type byte this explorer does not know.
    Unknown(u8),
}

/// How far the explorer's sequencer has followed the channel.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncStatus {
    /// Replaying the channel's finalized history, up to the Bedrock slot `target_slot`.
    Syncing {
        height: Option<BlockId>,
        replayed_up_to_slot: Option<u64>,
        target_slot: Option<u64>,
    },
    /// Following the channel as it grows.
    Synced { height: BlockId },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidityWindow(pub (Option<BlockId>, Option<BlockId>));

impl Display for ValidityWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            (Some(start), Some(end)) => write!(f, "[{start}, {end})"),
            (Some(start), None) => write!(f, "[{start}, \u{221e})"),
            (None, Some(end)) => write!(f, "(-\u{221e}, {end})"),
            (None, None) => write!(f, "(-\u{221e}, \u{221e})"),
        }
    }
}
