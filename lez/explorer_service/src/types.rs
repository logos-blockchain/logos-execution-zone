//! What the explorer renders, shared by the server and the browser.
//!
//! The chain's own types do not build for WASM, so these mirror the parts of them the pages show.

use std::{fmt::Display, str::FromStr};

use base58::{FromBase58 as _, ToBase58 as _};
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};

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
    #[expect(clippy::same_name_method, reason = "This is handy")]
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

#[cfg(feature = "ssr")]
mod convert {
    use std::collections::BTreeMap;

    use lee_core::execution_state;

    use super::{
        AccountId, AccountSummary, Actor, ActorStateSummary, Authority, BedrockStatus, Block,
        BlockBody, BlockHeader, BoundaryStep, DeclaredActor, FeeDeclaration, FeeReceipt, HashType,
        KeyType, Nonce, PrivacyPreservingMessage, PrivacyPreservingTransaction, ProvenFee,
        PublicExecutionContext, PublicMessage, PublicTransaction, RootCall, SigningKeyState,
        Transaction, TransactionReceipt, ValidityWindow, WitnessEntry, WitnessSet,
    };

    impl From<lee_core::account::AccountId> for AccountId {
        fn from(value: lee_core::account::AccountId) -> Self {
            Self {
                value: value.into_value(),
            }
        }
    }

    impl From<AccountId> for lee_core::account::AccountId {
        fn from(value: AccountId) -> Self {
            Self::new(value.value)
        }
    }

    impl From<common::HashType> for HashType {
        fn from(value: common::HashType) -> Self {
            Self(value.0)
        }
    }

    impl From<HashType> for common::HashType {
        fn from(value: HashType) -> Self {
            Self(value.0)
        }
    }

    impl From<lee_core::account::Account> for AccountSummary {
        fn from(account: lee_core::account::Account) -> Self {
            Self {
                nonce: account.nonce.0,
                balance: account.data.native_balance().ok(),
                actor_states: account
                    .data
                    .actor_states
                    .iter()
                    .map(|(program, data)| ActorStateSummary {
                        program_account_id: (*program).into(),
                        len: u64::try_from(data.len()).unwrap_or(u64::MAX),
                    })
                    .collect(),
            }
        }
    }

    impl From<lee_core::account::Actor> for Actor {
        fn from(value: lee_core::account::Actor) -> Self {
            let lee_core::account::Actor {
                account_id,
                program_account_id,
            } = value;
            Self {
                account_id: account_id.into(),
                program_account_id: program_account_id.into(),
            }
        }
    }

    impl From<common::block::Block> for Block {
        fn from(value: common::block::Block) -> Self {
            let common::block::Block {
                header:
                    common::block::BlockHeader {
                        block_id,
                        prev_block_hash,
                        hash,
                        timestamp,
                    },
                body:
                    common::block::BlockBody {
                        transactions,
                        receipts,
                    },
                bedrock_status,
            } = value;
            Self {
                header: BlockHeader {
                    block_id,
                    prev_block_hash: prev_block_hash.into(),
                    hash: hash.into(),
                    timestamp,
                },
                body: BlockBody {
                    transactions: transactions.into_iter().map(Into::into).collect(),
                    receipts: receipts.into_iter().map(Into::into).collect(),
                },
                bedrock_status: match bedrock_status {
                    common::block::BedrockStatus::Pending => BedrockStatus::Pending,
                    common::block::BedrockStatus::Safe => BedrockStatus::Safe,
                    common::block::BedrockStatus::Finalized => BedrockStatus::Finalized,
                },
            }
        }
    }

    impl From<common::block::TransactionReceipt> for TransactionReceipt {
        fn from(value: common::block::TransactionReceipt) -> Self {
            let common::block::TransactionReceipt {
                success,
                fee:
                    common::block::FeeReceipt {
                        gas_exec,
                        gas_stor,
                        fee_base,
                        tip,
                        refund,
                    },
            } = value;
            Self {
                success,
                fee: FeeReceipt {
                    gas_exec,
                    gas_stor,
                    fee_base,
                    tip,
                    refund,
                },
            }
        }
    }

    impl From<common::transaction::LeeTransaction> for Transaction {
        fn from(value: common::transaction::LeeTransaction) -> Self {
            match value {
                common::transaction::LeeTransaction::Public(tx) => Self::Public(tx.into()),
                common::transaction::LeeTransaction::PrivacyPreserving(tx) => {
                    Self::PrivacyPreserving(tx.into())
                }
            }
        }
    }

    impl From<lee::PublicTransaction> for PublicTransaction {
        fn from(value: lee::PublicTransaction) -> Self {
            let hash = HashType(value.hash());
            let lee::PublicTransaction {
                message:
                    lee::TransactionMessage {
                        public_context,
                        execution: lee::public_transaction::PublicExecution { root },
                        nonces,
                        fee,
                        admission_evidence: _,
                    },
                witness_set,
            } = value;
            Self {
                hash,
                message: PublicMessage {
                    public_context: public_context.into(),
                    root: RootCall {
                        to: root.to.into(),
                        message_len: root.message.len(),
                    },
                    fee: fee.map(Into::into),
                    nonces: nonce_entries(nonces),
                },
                witness_set: WitnessSet {
                    entries: witness_set
                        .into_raw_parts()
                        .into_iter()
                        .map(Into::into)
                        .collect(),
                    proof_len: 0,
                },
            }
        }
    }

    impl From<lee::PrivacyPreservingTransaction> for PrivacyPreservingTransaction {
        fn from(value: lee::PrivacyPreservingTransaction) -> Self {
            let hash = HashType(value.hash());
            let lee::PrivacyPreservingTransaction {
                message:
                    lee::TransactionMessage {
                        public_context,
                        execution:
                            lee_core::ProvenExecution {
                                boundary,
                                async_messages: _,
                                recovery_bindings: _,
                                public_root: _,
                                private_actions,
                                validity,
                                program_image_claims: _,
                                proven_fee,
                            },
                        nonces,
                        fee,
                        admission_evidence: _,
                    },
                witness_set,
            } = value;
            let (entries, proof) = witness_set.into_raw_parts();
            Self {
                hash,
                message: PrivacyPreservingMessage {
                    public_context: public_context.into(),
                    boundary: boundary.into_iter().map(Into::into).collect(),
                    nonces: nonce_entries(nonces),
                    private_action_count: private_actions.len(),
                    block_validity_window: validity.blocks.into(),
                    timestamp_validity_window: validity.timestamps.into(),
                    proven_fee: proven_fee.map(|proven_fee| ProvenFee {
                        refund_to: proven_fee.refund_to.map(Into::into),
                        tip: proven_fee.tip,
                        has_fallback: proven_fee.fallback.is_some(),
                    }),
                    fee: fee.map(Into::into),
                },
                witness_set: WitnessSet {
                    entries: entries.into_iter().map(Into::into).collect(),
                    proof_len: proof.into_inner().len(),
                },
            }
        }
    }

    impl From<execution_state::PublicExecutionContext> for PublicExecutionContext {
        fn from(value: execution_state::PublicExecutionContext) -> Self {
            Self {
                actors: value
                    .actors
                    .into_iter()
                    .map(|(actor, authority)| DeclaredActor {
                        actor: actor.into(),
                        authority: match authority {
                            execution_state::Authority::None => Authority::None,
                            execution_state::Authority::Signer => Authority::Signer,
                        },
                    })
                    .collect(),
                authorized_accounts: value
                    .authorized_accounts
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            }
        }
    }

    impl From<execution_state::BoundaryStep> for BoundaryStep {
        fn from(value: execution_state::BoundaryStep) -> Self {
            match value {
                execution_state::BoundaryStep::PrivateToPublic(delivery) => {
                    Self::PrivateToPublic(delivery.envelope.to.into())
                }
                execution_state::BoundaryStep::PublicToPrivate(delivery) => {
                    Self::PublicToPrivate(delivery.envelope.from.into())
                }
                execution_state::BoundaryStep::EndPrivateSubtree => Self::EndPrivateSubtree,
                execution_state::BoundaryStep::EndPublicSubtree => Self::EndPublicSubtree,
            }
        }
    }

    impl From<lee::FeeDeclaration> for FeeDeclaration {
        fn from(value: lee::FeeDeclaration) -> Self {
            let lee::FeeDeclaration {
                payer,
                gas_limit,
                tip,
                max_fee,
            } = value;
            Self {
                payer: payer.into(),
                gas_limit,
                tip,
                max_fee,
            }
        }
    }

    impl From<lee::public_transaction::WitnessEntry> for WitnessEntry {
        fn from(value: lee::public_transaction::WitnessEntry) -> Self {
            let lee::public_transaction::WitnessEntry { auth_data, next } = value;
            let lee_core::signing_key::SigningKeyState {
                key_type,
                key_commitment,
            } = next;
            Self {
                auth_data,
                next: SigningKeyState {
                    key_type: match key_type {
                        lee_core::signing_key::KeyType::Schnorr => KeyType::Schnorr,
                    },
                    key_commitment,
                },
            }
        }
    }

    impl From<lee_core::program::ValidityWindow<u64>> for ValidityWindow {
        fn from(value: lee_core::program::ValidityWindow<u64>) -> Self {
            Self((value.start(), value.end()))
        }
    }

    fn nonce_entries(
        nonces: BTreeMap<lee::AccountId, lee_core::account::Nonce>,
    ) -> Vec<(AccountId, Nonce)> {
        nonces
            .into_iter()
            .map(|(account_id, nonce)| (account_id.into(), nonce.0))
            .collect()
    }
}
