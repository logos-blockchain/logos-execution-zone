//! Proof for finding 20261229T100753-54d204/1.
//!
//! Spec, Finality: "Each Bedrock channel update is applied in order ... *for orphaned blocks*
//! (blocks that left the head without finalizing), the sequencer returns their transactions,
//! other than the clock and fee invocations, bridge deposits and the system upgrader's `Apply`,
//! to the back of the mempool ... so a later turn re-includes them."
//!
//! The follow path (`SequencerCore::on_channel_update`) does this; the restart path
//! (`BootstrappingState::on_channel_update`) applies the same view change but never returns the
//! orphaned blocks' transactions, so a reorg seen while a restarted node bootstraps loses them.
//!
//! Compiled as a child of `actor::tests` (declared there with `#[path]`), so it reuses the
//! executor's mock storage and Bedrock helpers.

use std::collections::BTreeSet;

use anyhow::Result;
use common::{block::Block, transaction::LeeTransaction};
use kameo::actor::{ActorRef, Spawn as _};
use sequencer_bedrock_actor::{
    mock::{CannedChannel, MockBedrockActor, SharedChannel, mock_msg_of},
    protocol::{ChannelEntry, ChannelEvent, ChannelEventKind, ChannelUpdate, MsgId, Slot, ViewChange},
};
use sequencer_core::config::SequencerConfig;
use sequencer_storage_actor::mock::{MockStorageActor, SharedStore};
use testnet_initial_state::{initial_pub_accounts_private_keys, initial_public_user_accounts};
use tokio::test;

use super::{feed, finalized_at, finalized_updates, ready, sequencer_config, spawn_bedrock_pool, spawn_executor};
use crate::{
    ExecutorActor,
    protocol::{GetLastBlockId, GetZoneId, ProduceBlock, Transaction, TransactionOrigin},
};

type Executor = ExecutorActor<MockStorageActor, MockBedrockActor>;

async fn start(
    config: &SequencerConfig,
    store: &SharedStore,
    channel: &SharedChannel,
) -> Result<ActorRef<Executor>> {
    let channel = channel.clone();
    Box::pin(spawn_executor(
        config.clone(),
        MockStorageActor::spawn(store.mock()),
        spawn_bedrock_pool(move |_channel_id| channel.mock()),
    ))
    .await
}

fn empty_channel_update() -> ChannelUpdate {
    ChannelUpdate {
        lib_slot: Slot::from(0),
        finalized_config: MsgId::root(),
        view: ViewChange::Extension(Vec::new()),
        finalized: Vec::new(),
        deposits: Vec::new(),
        pending_deposits: Vec::new(),
        withdrawals: Vec::new(),
        undecodable: Vec::new(),
        finalized_signers: Vec::new(),
    }
}

fn entry(block: &Block, parent: &Block) -> ChannelEntry {
    ChannelEntry {
        msg: mock_msg_of(block),
        parent: mock_msg_of(parent),
        block: Some(block.clone()),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
    }
}

async fn transfer(executor: &ActorRef<Executor>, nonce: u128, amount: u128) -> Result<LeeTransaction> {
    Ok(common::test_utils::create_transaction_native_token_transfer_in(
        &executor.ask(GetZoneId).await?,
        initial_public_user_accounts()[0].account_id,
        nonce,
        initial_public_user_accounts()[1].account_id,
        amount,
        &lee::test_utils::TestSigner::from(&initial_pub_accounts_private_keys()[0].secret),
    ))
}

#[test]
async fn a_block_orphaned_while_bootstrapping_returns_its_transactions_to_the_mempool() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    // First run: produce block 2 carrying a user transfer, then stop before it finalizes.
    let tx = {
        let executor = start(&config, &store, &channel).await?;
        let tx = transfer(&executor, 0, 10).await?;
        executor
            .ask(Transaction {
                transaction: tx.clone(),
                origin: TransactionOrigin::User,
            })
            .await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
        tx
    };
    let [genesis, block2] =
        <[Block; 2]>::try_from(store.blocks()).expect("genesis and block 2 are stored");
    assert!(
        block2.body.transactions.iter().any(|t| t.hash() == tx.hash()),
        "block 2 carries the user transfer"
    );

    // Restart. The L1 reorged while the node was down: block 2 is orphaned for an empty 2'.
    let block2_prime =
        common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    channel.serve(CannedChannel {
        tip: Some(mock_msg_of(&block2_prime)),
        ..CannedChannel::empty()
    });
    let executor = start(&config, &store, &channel).await?;

    // The restarted node is bootstrapping: genesis finalizes, then the reorg arrives, then Ready.
    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 0)]),
    )
    .await?;
    executor
        .ask(ChannelEvent {
            channel_id,
            event: ChannelEventKind::Update(Box::new(ChannelUpdate {
                view: ViewChange::Conflict {
                    canonical: vec![entry(&block2_prime, &genesis)],
                    orphaned: vec![entry(&block2, &genesis)],
                },
                ..empty_channel_update()
            })),
        })
        .await?;
    executor.ask(ready(channel_id)).await?;
    assert_eq!(executor.ask(GetLastBlockId).await?, 2, "the head is on 2'");
    assert_eq!(
        store.lock().blocks[&2].header.hash,
        block2_prime.header.hash,
        "block 2' replaced the orphaned block 2"
    );

    // The next turn must re-include the orphaned block's user transaction.
    executor.ask(ProduceBlock).await?;
    let block3 = store.blocks().pop().expect("a block is stored");
    assert_eq!(block3.header.block_id, 3, "the turn produced block 3");
    assert!(
        block3.body.transactions.iter().any(|t| t.hash() == tx.hash()),
        "spec Finality: an orphaned block's transactions return to the mempool so a later turn \
         re-includes them; the transfer orphaned while bootstrapping is missing from block 3"
    );
    Ok(())
}
