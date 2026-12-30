//! Finding 20261229T034200-6ee3b4/2.
//!
//! Spec, "Replay attacks on privacy-preserving transactions": "Replay attacks are not possible for
//! privacy-preserving transactions. ... A transaction that reverts still spends its fee payer's
//! nullifier (through its fee fallback) or advances its public signers' nonces." and Charging:
//! "Public payer: ... If the message declares a fee (`fee`), the diff keeps only the signers' nonce
//! increments and key rotations. In both cases the signers' nonces still advance."
//!
//! `from_privacy_preserving_transaction_metered` takes the public-payer revert whenever
//! `message.fee.is_some()`, without checking that the declared payer is among the signers (lee's
//! own `is_fee_authorized` is never called on this path). With no signers, the revert diff is
//! empty: no nullifier is spent and no nonce advances, so the identical transaction validates and
//! reverts again on the post-state, as often as it is submitted.
//!
//! The proof is a dev-mode fake receipt (RISC0_DEV_MODE=1); a production verifier needs a real
//! succinct receipt over the same journal, which this container cannot produce.

use std::collections::BTreeMap;

use lee::{
    AccountId, FeeDeclaration, PrivacyPreservingTransaction, PRIVACY_PRESERVING_CIRCUIT_ID,
    Publication, V03State, ValidatedStateDiff,
    privacy_preserving_transaction::{Message, WitnessSet, circuit::Proof},
};
use lee_core::{
    Commitment, Nullifier, PrivateAction, ProvenExecution,
    account::{Account, Actor},
    program::MessageEnvelope,
};
use risc0_zkvm::{FakeReceipt, InnerReceipt, MaybePruned, ReceiptClaim, sha::Digestible as _};

fn fake_proof(message: &Message) -> Proof {
    let journal = lee_core::to_borsh_frame(&(&message.public_context, &message.execution));
    let claim = ReceiptClaim::ok(PRIVACY_PRESERVING_CIRCUIT_ID, journal);
    let inner = InnerReceipt::Fake(FakeReceipt::new(MaybePruned::<ReceiptClaim>::Pruned(
        claim.digest(),
    )));
    Proof::from_inner(borsh::to_vec(&inner).expect("receipt encodes"))
}

#[test]
fn a_reverted_fee_declared_transaction_without_signers_replays() {
    // The gate command sets this too; the fake receipt verifies only in dev mode.
    // SAFETY: this test binary runs this single test; nothing else reads the environment.
    unsafe { std::env::set_var("RISC0_DEV_MODE", "1") };
    let mut state = V03State::new();
    let old = Commitment::new(&AccountId::new([1; 32]), &Account::default());
    let nullifier = Nullifier::for_account_update(&old, &[11; 32]);
    let commitment = Commitment::new(&AccountId::new([2; 32]), &Account::default());
    let unbound = Actor::new(AccountId::new([9; 32]), AccountId::new([8; 32]));

    let execution = ProvenExecution {
        private_actions: vec![PrivateAction {
            nullifier,
            root: state.commitment_root(),
            commitment,
            encrypted_post_state: lee::EncryptedNote::default(),
        }],
        // A clear message to an address with no recovery binding: a chargeable failure at step 9.
        async_messages: vec![Publication::Clear(MessageEnvelope {
            from: unbound,
            to: unbound,
            message: vec![1],
        })],
        ..ProvenExecution::default()
    };
    let message = Message {
        execution,
        nonces: BTreeMap::new(),
        fee: Some(FeeDeclaration::new(AccountId::new([3; 32]), 1_000, 0, 10_000)),
        ..Message::default()
    };
    let proof = fake_proof(&message);
    let tx = PrivacyPreservingTransaction::new(message, WitnessSet::from_raw_parts(vec![], proof));

    let (diff, charge) =
        ValidatedStateDiff::from_privacy_preserving_transaction_metered(&tx, &state, 1, 0, 1_000_000)
            .expect("first inclusion reverts and is charged");
    println!("first inclusion: {charge:?}");
    assert!(charge.revert.is_some(), "the first inclusion reverts");
    state.apply_state_diff(diff).expect("the revert diff applies");

    let replay =
        ValidatedStateDiff::from_privacy_preserving_transaction_metered(&tx, &state, 2, 0, 1_000_000);
    println!("replay: {:?}", replay.as_ref().map(|(_, charge)| charge).map_err(ToString::to_string));
    assert!(
        replay.is_err(),
        "spec: a reverted transaction spends its payer's nullifier or advances its signers' \
         nonces, so it cannot be replayed; the same transaction was accepted again"
    );
}
