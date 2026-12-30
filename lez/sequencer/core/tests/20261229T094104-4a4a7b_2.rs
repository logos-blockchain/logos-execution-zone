//! Proof for finding 20261229T094104-4a4a7b/2.
//!
//! Spec (lez-specs v0.4, Transaction submission, step 6): "An identical re-send of a pending
//! transaction is accepted without being queued again."
//!
//! The executor's `Transaction` handler (lez/sequencer/actors/executor/src/actor.rs) skips the
//! mempool push only when `SequencerCore::admit` returns `Admission::Duplicate`, and `admit`
//! takes that verdict from `PendingIndex::check`, which can only say `Duplicate` for a
//! transaction that claims at least one signer slot. A private-payer privacy-preserving
//! transaction has no public signers, so its identical re-send is `New` again and is pushed to
//! the mempool a second time (and published to peers a second time).

use common::transaction::LeeTransaction;
use lee::privacy_preserving_transaction::{
    Message as PrivateMessage, PrivacyPreservingTransaction, WitnessSet as PrivateWitnessSet,
    circuit::Proof,
};
use sequencer_core::pending::{Admission, PendingIndex};

/// A privacy-preserving transaction paid in-proof by a private payer: no public signers.
fn private_payer_tx() -> LeeTransaction {
    LeeTransaction::PrivacyPreserving(PrivacyPreservingTransaction::new(
        PrivateMessage::default(),
        PrivateWitnessSet::from_raw_parts(vec![], Proof::from_inner(vec![1, 2, 3])),
    ))
}

#[test]
fn an_identical_resend_of_a_pending_signerless_transaction_is_not_queued_again() {
    let mut pending = PendingIndex::new(16);
    let tx = private_payer_tx();

    // First submission: admitted as new, pushed to the mempool, recorded.
    assert_eq!(pending.check(&tx), Ok(Admission::New));
    pending.insert(&tx);

    // Identical re-send while the first is pending.
    let resend = private_payer_tx();
    assert_eq!(resend.hash(), tx.hash(), "fixture: byte-identical re-send");
    let verdict = pending.check(&resend);
    println!("re-send of a pending signer-less tx -> {verdict:?}");
    assert_eq!(
        verdict,
        Ok(Admission::Duplicate),
        "spec step 6: an identical re-send of a pending transaction is accepted without being \
         queued again, but admission calls it New, so the executor pushes it to the mempool again"
    );
}
