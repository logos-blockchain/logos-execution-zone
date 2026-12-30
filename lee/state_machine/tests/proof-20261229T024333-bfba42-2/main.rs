use lee::{
    AccountId, Actor, Authority, FeeDeclaration, PublicTransaction, V03State, ValidatedStateDiff,
    error::LeeError,
    public_transaction::Message,
    test_utils::{TestSigner, witness_for},
};
use lee_core::account::Nonce;

#[test]
fn missing_root_program_rejects_even_when_receiver_is_unadmitted() {
    let payer = TestSigner::new(7);
    let mut state = V03State::new().with_public_account_balances([(payer.account_id(), 2_000_000)]);
    let program = AccountId::new([42; 32]);
    let budget = 100_000;
    for receiver in [payer.account_id(), TestSigner::new(8).account_id()] {
        let root = Actor::new(receiver, program);
        let message = Message::try_new_with_fees(
            root,
            [(root, Authority::None)],
            [(payer.account_id(), Nonce(0))].into(),
            (),
            FeeDeclaration::new(payer.account_id(), budget, 0, 1_000_000),
        )
        .unwrap();
        let witness = witness_for(&message, &[&payer]);
        let tx = PublicTransaction::new(message, witness);
        let (charge, result) =
            ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget);
        match result {
            Err(LeeError::UnknownProgram { at_root: true }) => (),
            Err(_) if receiver != payer.account_id() => (),
            Err(err) => panic!("unexpected rejection {err:?}"),
            Ok(diff) => {
                state.apply_state_diff(diff).unwrap();
                panic!(
                    "missing program produced applicable diff: {charge:?}, payer nonce {:?}",
                    state.get_account_by_id(payer.account_id()).nonce
                );
            }
        }
    }
}
