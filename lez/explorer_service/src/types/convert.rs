//! Conversions from the chain's types, on the server.

use std::collections::BTreeMap;

use lee_core::execution_state;

use super::{
    AccountId, AccountSummary, AccountTransactionsCursor, AccountTransactionsPage, Actor,
    ActorStateSummary, Authority, BedrockStatus, Block, BlockBody, BlockHeader, BoundaryStep,
    DeclaredActor, FeeDeclaration, FeeReceipt, HashType, KeyType, Nonce, PrivacyPreservingMessage,
    PrivacyPreservingTransaction, ProvenFee, PublicExecutionContext, PublicMessage,
    PublicTransaction, RootCall, SigningKeyState, Transaction, TransactionReceipt, ValidityWindow,
    WitnessEntry, WitnessSet,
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

impl From<sequencer_service_protocol::AccountSummary> for AccountSummary {
    fn from(summary: sequencer_service_protocol::AccountSummary) -> Self {
        Self {
            nonce: summary.nonce.0,
            balance: summary.balance,
            actor_states: summary
                .actor_state_lens
                .into_iter()
                .map(|(program, len)| ActorStateSummary {
                    program_account_id: program.into(),
                    len,
                })
                .collect(),
        }
    }
}

impl From<AccountTransactionsCursor> for sequencer_service_protocol::AccountTransactionsCursor {
    fn from(cursor: AccountTransactionsCursor) -> Self {
        Self {
            entry: cursor.entry,
            tx: cursor.tx,
        }
    }
}

impl From<sequencer_service_protocol::AccountTransactionsPage> for AccountTransactionsPage {
    fn from(page: sequencer_service_protocol::AccountTransactionsPage) -> Self {
        Self {
            transactions: page.transactions.into_iter().map(Into::into).collect(),
            next_cursor: page.next_cursor.map(|cursor| AccountTransactionsCursor {
                entry: cursor.entry,
                tx: cursor.tx,
            }),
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
                key_type: match lee::signature::KeyType::try_from(key_type) {
                    Ok(lee::signature::KeyType::Schnorr) => KeyType::Schnorr,
                    Ok(lee::signature::KeyType::Wots) => KeyType::Wots,
                    Err(_) => KeyType::Unknown(key_type),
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
