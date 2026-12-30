use chain_state::{AcceptOutcome, ChainState};
use common::test_utils::{produce_dummy_block, producer_seed};
use logos_blockchain_zone_sdk::core::mantle::ops::channel::MsgId;
use std::collections::BTreeSet;
use testnet_initial_state::initial_state;

fn msg(n: u8) -> MsgId {
    MsgId::from([n; 32])
}

#[test]
fn replay_of_finalized_batch_preserves_skips() {
    let mut chain = ChainState::new(initial_state().with_public_accounts([producer_seed()]));
    let b1 = produce_dummy_block(1, None, vec![]);
    let b2 = produce_dummy_block(2, Some(b1.header.hash), vec![]);
    let b3 = produce_dummy_block(3, Some(b2.header.hash), vec![]);
    let keys = BTreeSet::new();
    assert!(matches!(
        chain.apply_finalized(msg(1), MsgId::root(), Some(&b1), &keys),
        Some(AcceptOutcome::Applied(_))
    ));
    // Inscription order differs from L2 order. The first entry must be skipped.
    let deliver = |state: &mut ChainState| {
        let first = state.apply_finalized(msg(2), msg(1), Some(&b3), &keys);
        state.apply_finalized(msg(3), msg(2), Some(&b2), &keys);
        first
    };
    assert!(matches!(
        deliver(&mut chain),
        Some(AcceptOutcome::Parked(_))
    ));
    assert_eq!(chain.final_tip().unwrap().block_id, 2);
    assert_eq!(chain.final_msg(), msg(3));
    chain.take_newly_final();
    deliver(&mut chain);
    assert_eq!(chain.final_msg(), msg(3));
    assert_eq!(
        chain.final_tip().unwrap().block_id,
        2,
        "replaying the identical finalized batch committed a previously skipped block"
    );
    assert!(chain.take_newly_final().is_empty());
}
