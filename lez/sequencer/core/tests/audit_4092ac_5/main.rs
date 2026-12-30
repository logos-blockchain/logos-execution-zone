// 20261228T235256-4092ac/5
//
// Spec (Block acceptance criteria): "Integrity: `header.hash` equals the recomputed block hash."
// `ChainState::apply_final_block` answers `AlreadyApplied` for any finalized block whose header
// carries the final tip's id and hash, before recomputing the hash. `on_channel_update` then
// treats that block's body as irreversible and drops the pending record of every deposit it
// names.
use chain_state::{AcceptOutcome, BlockIngestError, ChainState};
use common::{HashType, test_utils::produce_dummy_block, transaction::LeeTransaction};
use lee::{AccountId, PublicAccountEvidence};
use logos_blockchain_zone_sdk::core::mantle::ops::channel::MsgId;
use sequencer_bridge::{Credited, deposit_tx};
use sequencer_core::extract_bridge_deposit_id;

#[test]
fn copied_tip_header_cannot_finalize_an_unrelated_deposit() {
    let mut chain = ChainState::new(testnet_initial_state::initial_state());
    let tip = produce_dummy_block(1, None, vec![]);
    let first = MsgId::from([1; 32]);
    let absent = Default::default();
    assert!(matches!(
        chain.apply_finalized(first, MsgId::root(), Some(&tip), &absent),
        Some(AcceptOutcome::Applied(_))
    ));
    let evidence = PublicAccountEvidence::Pda {
        program: AccountId::new([0x42; 32]),
        seed: fee_core::fee_escrow_seed(),
    };
    let op = [0xaa; 32];
    let deposit = deposit_tx(op, &Credited::Public(&evidence), 1000).unwrap();
    let mut changed = produce_dummy_block(1, None, vec![LeeTransaction::Public(deposit)]);
    changed.header = tip.header.clone();
    assert_ne!(changed.recompute_hash(), changed.header.hash);
    let outcome = chain.apply_finalized(MsgId::from([2; 32]), first, Some(&changed), &absent);
    // on_channel_update treats AlreadyApplied bodies as irreversible.
    let ids: Vec<_> = changed
        .body
        .transactions
        .iter()
        .filter_map(extract_bridge_deposit_id)
        .collect();
    assert_eq!(ids, vec![HashType(op)]);
    let seen = match &outcome {
        Some(AcceptOutcome::Applied(_)) => "Applied".to_owned(),
        Some(AcceptOutcome::AlreadyApplied) => "AlreadyApplied".to_owned(),
        Some(AcceptOutcome::Parked(err)) => format!("Parked({err})"),
        Some(AcceptOutcome::RetryableFailure(err)) => format!("RetryableFailure({err})"),
        None => "None".to_owned(),
    };
    assert!(
        matches!(
            outcome,
            Some(AcceptOutcome::Parked(BlockIngestError::HashMismatch { .. }))
        ),
        "a block failing the integrity check was classified as {seen}, so its body's mint ids \
         {ids:?} are settled as final"
    );
}
