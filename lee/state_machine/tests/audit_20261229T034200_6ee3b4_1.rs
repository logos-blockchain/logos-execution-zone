//! Finding 20261229T034200-6ee3b4/1.
//!
//! Spec, privacy-preserving acceptance criteria: "A privacy-preserving transaction is checked in
//! this order: ... 2. No duplicates: no nullifier, commitment or recovery-binding address appears
//! twice in the transaction. ... 4. Validity windows ...". A transaction with a duplicated
//! recovery-binding address must therefore be refused at step 2, before its validity window is
//! looked at. The code checks duplicate binding addresses only inside the step-5 freshness check,
//! so the same transaction is refused as `OutOfValidityWindow` (a "not yet / no longer" refusal)
//! instead of as a malformed duplicate.

use lee::{
    AccountId, EncryptedNote, PrivacyPreservingTransaction, RecoveryBinding, V03State, ValidatedStateDiff,
    error::LeeError,
    privacy_preserving_transaction::{Message, WitnessSet, circuit::Proof},
};
use lee_core::{ProvenExecution, program::ValidityWindows};

#[test]
fn duplicate_recovery_binding_address_is_refused_at_step_2_before_the_validity_window() {
    let address = AccountId::new([7; 32]);
    let binding = RecoveryBinding {
        address,
        note: EncryptedNote::default(),
    };
    let execution = ProvenExecution {
        recovery_bindings: vec![binding.clone(), binding],
        // Valid only for blocks [0, 1): block 5 is outside it.
        validity: ValidityWindows {
            blocks: (..1_u64).into(),
            timestamps: lee_core::program::ValidityWindow::new_unbounded(),
        },
        ..ProvenExecution::default()
    };
    let message = Message {
        execution,
        ..Message::default()
    };
    let tx = PrivacyPreservingTransaction::new(
        message,
        WitnessSet::from_raw_parts(vec![], Proof::from_inner(vec![])),
    );

    let result = ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &V03State::new(), 5, 0);
    let err = result.err().expect("the transaction is refused");
    println!("refused with: {err:?}");
    assert!(
        matches!(&err, LeeError::InvalidInput(msg) if msg.contains("recovery binding")),
        "step 2 (duplicate recovery-binding address) must refuse before step 4 (validity window); \
         got {err:?}"
    );
}
