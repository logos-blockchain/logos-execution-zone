// 20261228T235256-4092ac/3
use chain_state::{Tip, apply_block};
use common::{
    test_utils::produce_dummy_block,
    transaction::{FeePayee, LeeTransaction, fee_invocation},
};
use testnet_initial_state::initial_state;

#[test]
fn a_bound_payee_needs_a_binding_even_on_an_empty_block() {
    let mut state = initial_state();
    let genesis = produce_dummy_block(1, None, vec![]);
    apply_block(None, &genesis, &mut state).unwrap();
    let tip = Tip::from(&genesis);
    let mut block = produce_dummy_block(2, Some(tip.hash), vec![]);
    apply_block(Some(&tip), &block, &mut state.clone()).unwrap();
    let missing = lee::AccountId::new([0x56; 32]);
    assert!(state.get_account_by_id_ref(missing).is_none());
    assert!(state.recovery_binding(missing).is_none());
    assert!(FeePayee::for_producer(&state, missing).is_none());
    block.body.transactions[0] = LeeTransaction::Public(fee_invocation(
        fee_core::BlockFeeSummary::default(),
        0,
        FeePayee::Bound(missing),
    ));
    block.header.hash = block.recompute_hash();
    assert!(
        apply_block(Some(&tip), &block, &mut state).is_err(),
        "accepted a Bound fee tail for an absent account with no recovery binding"
    );
}
