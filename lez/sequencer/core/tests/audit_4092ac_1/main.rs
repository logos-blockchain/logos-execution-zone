//! Finding 20261228T235256-4092ac/1.
//!
//! Spec (Block acceptance criteria): "The sequencer and the indexer apply the same rules
//! (`chain_state::apply_block`)" and "Restricted accounts: Outside the genesis block, no user
//! transaction modifies a system account in a way only system transactions may".
//!
//! The builder (`sequencer_core::apply_mempool_transaction`, `TransactionOrigin::Sequencer`)
//! applies a drained bridge deposit with `transition_from_public_transaction`, skipping the
//! restricted-account guard the follower's `settle_transaction` runs on the same transaction.
//! The deposit's recipient comes from L1 deposit metadata, so an L1 depositor naming the fee
//! escrow makes the sequencer build a block that every follower, its own follow path included,
//! rejects.

use chain_state::apply::{Tip, apply_block};
use common::{test_utils::produce_dummy_block, transaction::LeeTransaction};
use lee::{AccountId, PublicAccountEvidence};
use sequencer_bridge::{Credited, deposit_tx};
use testnet_initial_state::initial_state;

fn deposit_to(evidence: &PublicAccountEvidence, op: u8) -> lee::PublicTransaction {
    deposit_tx([op; 32], &Credited::Public(evidence), 1_000).expect("deposit builds")
}

#[test]
fn a_deposit_the_builder_includes_is_a_block_the_follower_rejects() {
    let mut state = initial_state();
    let genesis = produce_dummy_block(1, None, vec![]);
    apply_block(None, &genesis, &mut state).expect("genesis applies");
    let tip = Tip::from(&genesis);

    // Control: a deposit to an ordinary account applies on both paths.
    let ordinary = PublicAccountEvidence::Pda {
        program: AccountId::new([0x42; 32]),
        seed: fee_core::fee_escrow_seed(),
    };
    let control = produce_dummy_block(
        2,
        Some(genesis.header.hash),
        vec![LeeTransaction::Public(deposit_to(&ordinary, 0xAA))],
    );
    apply_block(Some(&tip), &control, &mut state.clone()).expect("control deposit block applies");

    // An L1 deposit whose recipient evidence names the fee escrow (a fee-program PDA).
    let escrow = PublicAccountEvidence::Pda {
        program: programs::fee_account_id(),
        seed: fee_core::fee_escrow_seed(),
    };
    assert_eq!(
        escrow.account_id(),
        Some(system_accounts::fee_escrow_account_id())
    );
    let deposit = deposit_to(&escrow, 0xAB);

    // The builder's Sequencer-origin path (sequencer/core/src/lib.rs:1191): a direct transition.
    let mut builder_state = state.clone();
    builder_state
        .transition_from_public_transaction(&deposit, 2, 200)
        .expect("the builder includes the deposit");

    // The block the builder publishes: the deposit with an exempt receipt, then the tails.
    let block = produce_dummy_block(
        2,
        Some(genesis.header.hash),
        vec![LeeTransaction::Public(deposit)],
    );
    let result = apply_block(Some(&tip), &block, &mut state.clone());
    assert!(
        result.is_ok(),
        "the builder and the follower must apply the same rules, but the follower rejects the \
         builder's block: {:?}",
        result.err()
    );
}
