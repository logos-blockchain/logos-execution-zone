//! Proof for finding 20261229T103018-9b783c/3.
//!
//! Spec (Bridge deposits): "A deposit whose metadata does not decode, or whose evidence names no
//! account, is skipped with a warning and never minted." and "Its pending record is removed once
//! the block containing it finalizes."
//!
//! A finalized deposit with undecodable metadata is still persisted as a pending record. No block
//! ever contains it, so nothing ever removes it: it is re-read, re-decoded and re-warned on every
//! production turn for the life of the store, even after every block built since has finalized.
#![allow(clippy::all, clippy::pedantic, clippy::nursery, clippy::restriction)]

#[path = "../support_20261229T103018_9b783c/mod.rs"]
mod support;

use logos_blockchain_zone_sdk::{
    core::{
        events::DepositRecreatedNotes,
        mantle::{TxHash, ledger::Inputs, ops::channel::{ChannelId, deposit::Metadata}},
    },
    sequencer::DepositInfo,
};
use sequencer_bedrock_actor::{mock::mock_msg_of, protocol::ChannelUpdate};
use sequencer_storage_actor::protocol::{GetBlock, GetPendingDepositEvents};

#[tokio::test]
async fn a_skipped_deposit_leaves_no_pending_record_once_the_chain_finalizes() {
    let mut h = support::start().await;
    let op_id = [0x33_u8; 32];
    h.sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![DepositInfo {
                op_id,
                tx_hash: TxHash::from([9; 32]),
                channel_id: ChannelId::from([0; 32]),
                inputs: Inputs::empty(),
                amount: 5,
                // Not a Borsh `DepositMetadata`: tag 7 is no `DepositRecipient`.
                metadata: Metadata::new_unchecked(vec![7, 7, 7]),
                notes: DepositRecreatedNotes::default(),
            }],
            ..support::empty_update()
        })
        .await;

    // Two turns, then finalize every block they built.
    let mut parent = mock_msg_of(&h.genesis);
    let mut finalized = Vec::new();
    for _ in 0..2 {
        let block_id = h.sequencer.run_production_turn().await.expect("turn runs");
        let block = h
            .storage
            .ask(GetBlock { block_id })
            .await
            .unwrap()
            .expect("stored");
        let entry = support::entry_of(&block, parent);
        parent = entry.msg;
        finalized.push(entry);
    }
    h.sequencer
        .on_channel_update(&ChannelUpdate {
            finalized,
            ..support::empty_update()
        })
        .await;

    let pending = h.storage.ask(GetPendingDepositEvents).await.unwrap();
    println!("pending records after finality: {}", pending.len());
    assert!(
        pending.is_empty(),
        "the never-mintable deposit {} is still pending after every block built since finalized: \
         {} record(s) re-drained every turn",
        hex::encode(op_id),
        pending.len()
    );
}
