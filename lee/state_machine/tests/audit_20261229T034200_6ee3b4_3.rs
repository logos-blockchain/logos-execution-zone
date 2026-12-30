// 20261229T034200-6ee3b4/3
#![cfg(feature = "test-signer")]
use lee::{
    AccountId, Authority, FeeDeclaration, PrivacyPreservingTransaction, V03State,
    ValidatedStateDiff,
    privacy_preserving_transaction::{
        Message,
        circuit::{ProgramCatalog, execute_and_prove_with_cross_messages},
    },
    test_utils::{TestSigner, privacy_witness_for},
};
use lee_core::{
    DummyInput, DummyOutput, ProvingInput, RootCall, SenderPresentation,
    account::{Account, Actor, Nonce},
    execution_state::{PublicExecutionContext, TransactionEntry},
};

#[test]
fn unknown_root_must_reject_even_when_receiver_is_unadmitted() {
    let mut state = V03State::new();
    let payer = TestSigner::new(6);
    let id = payer.account_id();
    let to = Actor::new(AccountId::new([9; 32]), AccountId::new([8; 32]));
    assert!(state.get_program_image_id(to.program_account_id).is_none());
    let input = ProvingInput {
        root: TransactionEntry::Sync(RootCall {
            to,
            message: vec![],
        }),
        public_context: PublicExecutionContext::new([(to, Authority::None)], [id]),
        dummy_inputs: vec![DummyInput {
            nullifier_seed: [5; 32],
            commitment_root: state.commitment_root(),
            output: DummyOutput::default(),
        }],
        claims: vec![],
        fee: None,
        private_witnesses: vec![],
        ciphertext_padding: None,
        recoveries: vec![],
        private_promotions: Default::default(),
    };
    let (output, proof) = execute_and_prove_with_cross_messages(
        input,
        vec![vec![]],
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        |_| Ok(vec![]),
    )
    .unwrap();
    assert_eq!(output.execution.public_root.as_ref().unwrap().to, to);
    let mut message = Message::from_circuit_output([(id, Nonce(0))].into(), output);
    message.fee = Some(FeeDeclaration::new(id, 1000, 0, 10000));
    let witness = privacy_witness_for(&message, proof, &[&payer]);
    let tx = PrivacyPreservingTransaction::new(message, witness);
    let validate = |s: &V03State| {
        ValidatedStateDiff::from_privacy_preserving_transaction_metered(&tx, s, 1, 0, 1000000)
    };
    let admitted = state
        .clone()
        .with_public_accounts([(to.account_id, Account::default())]);
    assert!(matches!(
        validate(&admitted),
        Err(lee::error::LeeError::UnknownProgram { at_root: true })
    ));
    if let Ok((diff, charge)) = validate(&state) {
        state.apply_state_diff(diff).unwrap();
        panic!(
            "unknown public root must reject, got {charge:?}, payer nonce {:?}",
            state.get_account_by_id(id).nonce
        );
    }
}
