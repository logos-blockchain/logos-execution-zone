//! Proof for finding 20261229T103018-9b783c/2.
//!
//! Spec (Bridge deposits): "The sequencer mints a deposit in one of two ways": after Bedrock
//! finalizes it (`FinalizedOp::Deposit`), or before finality in a block *pinned* on its notes,
//! "so the bundle lands only on an L1 branch where those notes exist".
//!
//! A peer block that mints a `Deposit` for an op id this node has never seen on L1 (neither
//! finalized nor observed pending), published unpinned, is adopted by the follow path and
//! credits its recipient: the follower checks the deposit by shape only.
#![allow(clippy::all, clippy::pedantic, clippy::nursery, clippy::restriction)]

#[path = "../support_20261229T103018_9b783c/mod.rs"]
mod support;

use common::transaction::LeeTransaction;
use sequencer_bedrock_actor::{
    mock::mock_msg_of,
    protocol::{ChannelUpdate, ViewChange},
};
use sequencer_bridge::Credited;

#[tokio::test]
async fn a_follower_refuses_a_block_minting_a_deposit_no_l1_event_backs() {
    let mut h = support::start().await;
    let state = h.sequencer.with_state(Clone::clone).await;

    // Recipient: a fresh key the forger controls; amount: anything the custody holds.
    let forger = lee::test_utils::TestSigner::from(
        &testnet_initial_state::initial_pub_accounts_private_keys()[1].secret,
    );
    let evidence = forger.evidence();
    let recipient = evidence.account_id().unwrap();
    let before = state
        .get_account_by_id(recipient)
        .data
        .native_balance()
        .unwrap_or(0);
    let amount: u64 = 1_000_000_000;
    // An op id no Bedrock deposit carries: this node was never told of it.
    let forged_op_id = [0xEE_u8; 32];
    let forged = LeeTransaction::Public(
        sequencer_bridge::deposit_tx(forged_op_id, &Credited::Public(&evidence), amount).unwrap(),
    );

    let producer = support::bootstrap_stake_account_id(&h.config);
    let block = support::settled_peer_block(
        &state,
        h.genesis.header.block_id + 1,
        h.genesis.header.hash,
        vec![forged],
        producer,
    );
    h.sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![support::entry_of(&block, mock_msg_of(&h.genesis))]),
            ..support::empty_update()
        })
        .await;

    let height = h.sequencer.chain_height().await;
    let after = h
        .sequencer
        .with_state(|s| s.get_account_by_id(recipient).data.native_balance().unwrap_or(0))
        .await;
    println!("chain height {height}, recipient balance {before} -> {after}");
    assert_eq!(
        after, before,
        "the follower adopted block {} (height now {height}) minting {amount} under op id {} \
         that no L1 deposit carries, crediting {recipient}",
        block.header.block_id,
        hex::encode(forged_op_id)
    );
}
