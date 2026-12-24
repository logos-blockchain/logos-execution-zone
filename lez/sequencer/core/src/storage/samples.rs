//! Samples shared by the layout tests. They fill every list, set every optional value and cover
//! every enum variant. A `const _` match fails to build when its enum gains a variant, so the new
//! variant gets a sample too.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use common::{
    HashType,
    block::{Block, FeeReceipt, HashableBlockData, TransactionReceipt},
    transaction::LeeTransaction,
};
use lee::{
    FeeDeclaration, PrivacyPreservingTransaction, PublicAccountEvidence, PublicTransaction,
    TransactionMessage, V03State,
    privacy_preserving_transaction::circuit::Proof,
    public_transaction::{PublicExecution, WitnessEntry},
    signature::KeyType,
};
use lee_core::{
    Commitment, EncryptedNote, EphemeralPublicKey, FeeFallback, Nullifier, PrivateAction,
    ProgramImageClaim, ProvenExecution, ProvenFee, RecoveryBinding, RootCall, SealedMessage,
    account::{Account, AccountData, AccountId, Actor, ActorState, Nonce},
    encryption::Ciphertext,
    execution_state::{Authority, Boundary, BoundaryStep, Delivery, PublicExecutionContext},
    program::{MessageEnvelope, PdaSeed, Publication, ValidityWindow, ValidityWindows},
    signing_key::SigningKeyState,
};
use sequencer_storage_actor::encoding::BorshArc;

const _: fn(&LeeTransaction) = |transaction| match transaction {
    LeeTransaction::Public(_) | LeeTransaction::PrivacyPreserving(_) => {}
};

const _: fn(&BoundaryStep) = |step| match step {
    BoundaryStep::PrivateToPublic(_)
    | BoundaryStep::PublicToPrivate(_)
    | BoundaryStep::EndPrivateSubtree
    | BoundaryStep::EndPublicSubtree => {}
};

const _: fn(&Publication) = |publication| match publication {
    Publication::Clear(_) | Publication::Sealed(_) => {}
};

const _: fn(&ProgramImageClaim) = |claim| match claim {
    ProgramImageClaim::Disclosed { .. } | ProgramImageClaim::Undisclosed { .. } => {}
};

const _: fn(&Authority) = |authority| match authority {
    Authority::None | Authority::Signer => {}
};

const _: fn(&PublicAccountEvidence) = |evidence| match evidence {
    PublicAccountEvidence::Key(_) | PublicAccountEvidence::Pda { .. } => {}
};

const _: fn(&KeyType) = |key_type| match key_type {
    KeyType::Schnorr | KeyType::Wots => {}
};

pub(super) fn id(seed: u8) -> AccountId {
    AccountId::new([seed; 32])
}

fn actor(seed: u8) -> Actor {
    Actor {
        account_id: id(seed),
        program_account_id: id(seed.wrapping_add(1)),
    }
}

fn account(seed: u8) -> Account {
    Account {
        nonce: Nonce(seed.into()),
        data: AccountData {
            actor_states: BTreeMap::from([
                (id(seed.wrapping_add(1)), ActorState::from(vec![seed])),
                (
                    id(seed.wrapping_add(2)),
                    ActorState::from(vec![seed.wrapping_add(2)]),
                ),
            ]),
        },
    }
}

fn commitment(seed: u8) -> Commitment {
    Commitment::from_byte_array([seed; 32])
}

fn nullifier(seed: u8) -> Nullifier {
    Nullifier::from_byte_array([seed; 32])
}

fn ciphertext(seed: u8) -> Ciphertext {
    Ciphertext::from_inner(vec![seed, seed.wrapping_add(1)])
}

fn note(seed: u8) -> EncryptedNote {
    EncryptedNote {
        ciphertext: ciphertext(seed),
        epk: EphemeralPublicKey(vec![seed.wrapping_add(2), seed.wrapping_add(3)]),
    }
}

fn envelope(seed: u8) -> MessageEnvelope<Actor> {
    MessageEnvelope {
        from: actor(seed),
        to: actor(seed.wrapping_add(2)),
        message: vec![seed.wrapping_add(4)],
    }
}

fn sealed(seed: u8) -> SealedMessage {
    SealedMessage {
        commitment: commitment(seed),
        note: note(seed.wrapping_add(1)),
    }
}

fn binding(seed: u8) -> RecoveryBinding {
    RecoveryBinding {
        address: id(seed),
        note: note(seed.wrapping_add(1)),
    }
}

fn key_state(key_type: KeyType, seed: u8) -> SigningKeyState {
    SigningKeyState {
        key_type: key_type.into(),
        key_commitment: [seed; 32],
    }
}

fn delivery(seed: u8) -> Delivery<Actor> {
    Delivery {
        envelope: envelope(seed),
        grants: BTreeSet::from([actor(seed.wrapping_add(5)), actor(seed.wrapping_add(7))]),
        pda_seeds: BTreeSet::from([
            PdaSeed::new([seed.wrapping_add(9); 32]),
            PdaSeed::new([seed.wrapping_add(10); 32]),
        ]),
    }
}

fn boundary(seed: u8) -> Boundary {
    vec![
        BoundaryStep::PrivateToPublic(delivery(seed)),
        BoundaryStep::PublicToPrivate(delivery(seed.wrapping_add(11))),
        BoundaryStep::EndPrivateSubtree,
        BoundaryStep::EndPublicSubtree,
    ]
}

fn message<E>(seed: u8, execution: E) -> TransactionMessage<E> {
    TransactionMessage {
        public_context: PublicExecutionContext {
            actors: BTreeMap::from([
                (actor(seed), Authority::None),
                (actor(seed.wrapping_add(2)), Authority::Signer),
            ]),
            authorized_accounts: BTreeSet::from([
                id(seed.wrapping_add(4)),
                id(seed.wrapping_add(5)),
            ]),
            promotions: BTreeSet::from([u64::from(seed), u64::from(seed.wrapping_add(1))]),
            private_signers: BTreeSet::from([
                actor(seed.wrapping_add(6)),
                actor(seed.wrapping_add(8)),
            ]),
        },
        execution,
        nonces: BTreeMap::from([
            (id(seed.wrapping_add(10)), Nonce(1)),
            (id(seed.wrapping_add(11)), Nonce(2)),
        ]),
        fee: Some(FeeDeclaration {
            payer: id(seed.wrapping_add(12)),
            gas_limit: 3,
            tip: 4,
            max_fee: 5,
        }),
        admission_evidence: vec![
            PublicAccountEvidence::Key(key_state(KeyType::Schnorr, seed.wrapping_add(13))),
            PublicAccountEvidence::Pda {
                program: id(seed.wrapping_add(14)),
                seed: PdaSeed::new([seed.wrapping_add(15); 32]),
            },
        ],
    }
}

fn witness_entries(seed: u8) -> Vec<WitnessEntry> {
    vec![
        WitnessEntry {
            auth_data: vec![seed],
            next: key_state(KeyType::Schnorr, seed.wrapping_add(1)),
        },
        WitnessEntry {
            auth_data: vec![seed.wrapping_add(2)],
            next: key_state(KeyType::Wots, seed.wrapping_add(3)),
        },
    ]
}

fn root_call(seed: u8) -> RootCall {
    RootCall {
        to: actor(seed),
        message: vec![seed.wrapping_add(2), seed.wrapping_add(3)],
    }
}

fn public_transaction(seed: u8) -> LeeTransaction {
    LeeTransaction::Public(PublicTransaction::new(
        message(
            seed,
            PublicExecution {
                root: root_call(seed.wrapping_add(16)),
            },
        ),
        lee::public_transaction::WitnessSet::from_raw_parts(witness_entries(seed.wrapping_add(20))),
    ))
}

fn private_action(seed: u8) -> PrivateAction {
    PrivateAction {
        nullifier: nullifier(seed),
        root: [seed.wrapping_add(1); 32],
        commitment: commitment(seed.wrapping_add(2)),
        encrypted_post_state: note(seed.wrapping_add(3)),
    }
}

fn private_transaction(seed: u8) -> LeeTransaction {
    let execution = ProvenExecution {
        boundary: boundary(seed),
        async_messages: vec![
            Publication::Clear(envelope(seed.wrapping_add(30))),
            Publication::Sealed(sealed(seed.wrapping_add(35))),
        ],
        recovery_bindings: vec![
            binding(seed.wrapping_add(40)),
            binding(seed.wrapping_add(45)),
        ],
        public_root: Some(root_call(seed.wrapping_add(50))),
        private_actions: vec![
            private_action(seed.wrapping_add(55)),
            private_action(seed.wrapping_add(60)),
        ],
        validity: ValidityWindows {
            blocks: ValidityWindow::try_from(10..20).expect("a valid window"),
            timestamps: ValidityWindow::try_from(30..40).expect("a valid window"),
        },
        program_image_claims: vec![
            ProgramImageClaim::Disclosed {
                account_id: id(seed.wrapping_add(65)),
                image_id: [1, 2, 3, 4, 5, 6, 7, 8],
            },
            ProgramImageClaim::Undisclosed {
                root: [seed.wrapping_add(66); 32],
            },
        ],
        proven_fee: Some(ProvenFee {
            refund_to: Some(id(seed.wrapping_add(67))),
            tip: 9,
            fallback: Some(FeeFallback {
                nullifier: nullifier(seed.wrapping_add(68)),
                root: [seed.wrapping_add(69); 32],
                commitment: commitment(seed.wrapping_add(70)),
                ciphertext: ciphertext(seed.wrapping_add(71)),
                boundary: boundary(seed.wrapping_add(72)),
            }),
        }),
    };
    LeeTransaction::PrivacyPreserving(PrivacyPreservingTransaction::new(
        message(seed.wrapping_add(90), execution),
        lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
            witness_entries(seed.wrapping_add(110)),
            Proof::from_inner(vec![seed.wrapping_add(114), seed.wrapping_add(115)]),
        ),
    ))
}

fn receipt(success: bool, seed: u8) -> TransactionReceipt {
    TransactionReceipt {
        success,
        fee: FeeReceipt {
            gas_exec: seed.into(),
            gas_stor: seed.wrapping_add(1).into(),
            fee_base: seed.wrapping_add(2).into(),
            tip: seed.wrapping_add(3).into(),
            refund: seed.wrapping_add(4).into(),
        },
    }
}

/// A block with both kinds of transactions, which settled with a different result.
pub(super) fn full_block() -> Block {
    HashableBlockData {
        block_id: 1,
        prev_block_hash: HashType([1; 32]),
        timestamp: 2,
        transactions: vec![public_transaction(3), private_transaction(30)],
        receipts: vec![receipt(true, 150), receipt(false, 155)],
    }
    .into_pending_block()
}

pub(super) fn state() -> BorshArc<V03State> {
    BorshArc(Arc::new(
        V03State::new()
            .with_public_accounts([(id(1), account(2)), (id(5), account(6))])
            .with_private_accounts([
                (commitment(9), nullifier(10)),
                (commitment(11), nullifier(12)),
            ])
            .with_publications([
                Publication::Clear(envelope(13)),
                Publication::Sealed(sealed(18)),
            ])
            .with_recovery_bindings([binding(21), binding(26)])
            .with_zone([31; 32]),
    ))
}
