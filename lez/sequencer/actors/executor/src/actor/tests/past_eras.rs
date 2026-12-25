//! Bootstrapping from a channel that starts in a past era: the current one, replayed through its
//! library.

use std::collections::BTreeSet;

use anyhow::Result;
use borsh::BorshDeserialize as _;
use chain_state::{EraBlock, Eras};
use common::{
    HashType, block::Block, test_utils::produce_dummy_block, transaction::LeeTransaction,
};
use era_host::test_utils::{current_era_as_past, read_as_past};
use kameo::actor::{ActorRef, Spawn as _};
use lee::V03State;
use sequencer_bedrock_actor::{
    mock::{CannedChannel, mock_msg_of},
    protocol::{
        ChannelEntry, ChannelEventKind, ChannelId, ChannelUpdate, Ed25519Key, MsgId, Slot,
        ViewChange,
    },
};
use sequencer_core::{
    config::SequencerConfig,
    storage::{FinalState, bridge::PendingDepositEventRecord},
};
use sequencer_storage_actor::mock::{MockStorageActor, SharedStore};
use tokio::test;

use super::{
    Finalized, MockExecutor, channel_event, executor_args, finalized_at, finalized_updates,
    junk_at, ready,
    reconstruction::slash_recorded,
    sequencer_config, spawn_bedrock_pool,
    stored_chain::{
        genesis, stored_blocks, stored_final_snapshot, stored_head_state, stored_pending_deposits,
    },
};
use crate::{
    ExecutorActor,
    protocol::{ExecutorStatus, GetStatus},
};

const SLOT: u64 = 10;

/// Genesis, a block on it and one on that.
fn blocks() -> [Block; 3] {
    let genesis = genesis();
    let second = produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let third = produce_dummy_block(3, Some(second.header.hash), vec![]);
    [genesis, second, third]
}

/// `block` finalized as one of the past era.
fn finalized_in_past(block: &Block) -> Finalized {
    Finalized {
        block: Some(read_as_past(borsh::to_vec(block).unwrap()).into()),
        ..finalized_at(block, SLOT)
    }
}

/// Starts an executor over `store` that knows the past era, on a channel whose tip is `tip`.
async fn start(
    config: &SequencerConfig,
    store: &SharedStore,
    tip: &Block,
) -> Result<ActorRef<MockExecutor>> {
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(SLOT)),
        tip: Some(mock_msg_of(tip)),
        ..CannedChannel::absent()
    };
    start_on(config, store, channel).await
}

/// Starts an executor over `store` that knows the past era, on `channel`.
async fn start_on(
    config: &SequencerConfig,
    store: &SharedStore,
    channel: CannedChannel,
) -> Result<ActorRef<MockExecutor>> {
    let channel = channel.share();
    let mut args = Box::pin(executor_args(
        config.clone(),
        MockStorageActor::spawn(store.mock()),
        spawn_bedrock_pool(move |_channel_id| channel.mock()),
    ))
    .await;
    args.eras = Eras::with_migration(current_era_as_past().clone(), |exported| {
        Ok(V03State::try_from_slice(exported).expect("this era exports its state"))
    });
    let executor = ExecutorActor::spawn(args);
    executor
        .wait_for_startup_with_result(|res| {
            res.map_err(|err| anyhow::anyhow!("Executor failed to start: {err:?}"))
        })
        .await?;
    Ok(executor)
}

/// Reports `history` finalized.
async fn finalize(
    executor: &ActorRef<MockExecutor>,
    channel_id: ChannelId,
    history: impl IntoIterator<Item = Finalized>,
) -> Result<()> {
    for update in finalized_updates(channel_id, history) {
        executor.ask(update).await?;
    }
    Ok(())
}

/// `block`, unfinalized, on top of `parent`.
fn unfinalized(block: EraBlock, parent: MsgId) -> ChannelEntry {
    ChannelEntry {
        msg: MsgId::from(block.hash().0),
        parent,
        block: Some(block),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
        final_index: None,
        pinned_notes: BTreeSet::new(),
    }
}

/// Reports `view`, with nothing finalized.
async fn change_view(
    executor: &ActorRef<MockExecutor>,
    channel_id: ChannelId,
    view: ViewChange,
) -> Result<()> {
    let update = ChannelUpdate {
        lib_slot: Slot::from(SLOT),
        finalized_config: MsgId::root(),
        view,
        finalized: Vec::new(),
        deposits: Vec::new(),
        pending_deposits: Vec::new(),
        withdrawals: Vec::new(),
        undecodable: Vec::new(),
        finalized_signers: Vec::new(),
    };
    executor
        .ask(channel_event(
            channel_id,
            ChannelEventKind::Update(Box::new(update)),
        ))
        .await?;
    Ok(())
}

async fn stop(executor: ActorRef<MockExecutor>) -> Result<()> {
    executor.stop_gracefully().await?;
    executor.wait_for_shutdown().await;
    Ok(())
}

async fn assert_bootstrapping_at(executor: &ActorRef<MockExecutor>, expected: u64) -> Result<()> {
    let status = executor.ask(GetStatus).await?;
    assert!(
        matches!(status, ExecutorStatus::Bootstrapping { height, .. } if height == Some(expected)),
        "{status:?}"
    );
    Ok(())
}

async fn assert_online_at(executor: &ActorRef<MockExecutor>, expected: u64) -> Result<()> {
    let status = executor.ask(GetStatus).await?;
    assert!(
        matches!(status, ExecutorStatus::Online { height, .. } if height == expected),
        "{status:?}"
    );
    Ok(())
}

/// The stored final state is `block`'s, of the past era.
fn assert_past_final_at(store: &SharedStore, block: &Block) {
    let (state, meta) = stored_final_snapshot(&store.values()).expect("a final state is stored");
    assert!(matches!(state, FinalState::Past { .. }));
    assert_eq!(meta.hash, block.header.hash);
}

fn stored_ids(store: &SharedStore) -> Vec<u64> {
    stored_blocks(&store.values())
        .iter()
        .map(|block| block.header.block_id)
        .collect()
}

#[test]
async fn a_node_goes_online_once_a_block_of_this_era_is_final() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;

    let past = [finalized_in_past(&genesis), finalized_in_past(&second)];
    finalize(&executor, channel_id, past).await?;
    executor.ask(ready(channel_id)).await?;
    assert_bootstrapping_at(&executor, 2).await?;
    assert_past_final_at(&store, &second);
    assert!(stored_ids(&store).is_empty(), "the view alone holds them");

    let adopted = unfinalized(third.clone().into(), mock_msg_of(&second));
    change_view(&executor, channel_id, ViewChange::Extension(vec![adopted])).await?;
    assert_bootstrapping_at(&executor, 3).await?;

    finalize(&executor, channel_id, [finalized_at(&third, SLOT)]).await?;
    assert_online_at(&executor, 3).await?;
    assert_eq!(stored_ids(&store), [3]);
    Ok(())
}

#[test]
async fn a_node_restarts_in_this_era() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;
    let history = [
        finalized_in_past(&genesis),
        finalized_in_past(&second),
        finalized_at(&third, SLOT),
    ];
    finalize(&executor, channel_id, history).await?;
    stop(executor).await?;

    let restarted = start(&config, &store, &third).await?;
    restarted.ask(ready(channel_id)).await?;

    assert_online_at(&restarted, 3).await
}

#[test]
async fn a_restart_in_a_past_era_continues_from_the_stored_state() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;
    let past = [finalized_in_past(&genesis), finalized_in_past(&second)];
    finalize(&executor, channel_id, past).await?;
    stop(executor).await?;

    let restarted = start(&config, &store, &third).await?;
    assert_bootstrapping_at(&restarted, 2).await?;
    finalize(&restarted, channel_id, [finalized_at(&third, SLOT)]).await?;
    restarted.ask(ready(channel_id)).await?;

    assert_online_at(&restarted, 3).await
}

/// Nothing is final yet, so only the view says which era the chain starts in.
#[test]
async fn unfinalized_blocks_of_a_past_era_survive_a_restart() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;
    executor.ask(ready(channel_id)).await?;
    let past = |block: &Block| read_as_past(borsh::to_vec(block).unwrap()).into();
    let view = vec![
        unfinalized(past(&genesis), MsgId::root()),
        unfinalized(past(&second), mock_msg_of(&genesis)),
        unfinalized(third.clone().into(), mock_msg_of(&second)),
    ];
    change_view(&executor, channel_id, ViewChange::Extension(view)).await?;
    assert_bootstrapping_at(&executor, 3).await?;
    let head_state = stored_head_state(&store.values()).expect("the head is in this era");
    stop(executor).await?;

    let restarted = start(&config, &store, &third).await?;

    assert_bootstrapping_at(&restarted, 3).await?;
    assert!(stored_final_snapshot(&store.values()).is_none());
    assert!(stored_head_state(&store.values()) == Some(head_state));
    Ok(())
}

/// A head state left over from this era would not match the chain a restart rebuilds.
#[test]
async fn a_head_taken_back_to_a_past_era_leaves_no_head_state() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;
    let past = [finalized_in_past(&genesis), finalized_in_past(&second)];
    finalize(&executor, channel_id, past).await?;
    let adopted = unfinalized(third.clone().into(), mock_msg_of(&second));
    change_view(
        &executor,
        channel_id,
        ViewChange::Extension(vec![adopted.clone()]),
    )
    .await?;
    assert_eq!(stored_ids(&store), [3]);
    assert!(stored_head_state(&store.values()).is_some());

    let conflict = ViewChange::Conflict {
        orphaned: vec![adopted],
        canonical: Vec::new(),
    };
    change_view(&executor, channel_id, conflict).await?;

    assert!(stored_ids(&store).is_empty());
    assert!(stored_head_state(&store.values()).is_none());
    stop(executor).await?;
    let restarted = start(&config, &store, &third).await?;
    assert_bootstrapping_at(&restarted, 2).await
}

/// A crash before the checkpoint makes the channel report the last block and its deposit again.
#[test]
async fn a_past_era_mint_reported_again_settles_its_deposit() -> Result<()> {
    let deposit = PendingDepositEventRecord {
        deposit_op_id: HashType([0x1a; 32]),
        source_tx_hash: HashType([0; 32]),
        amount: 400,
        metadata: borsh::to_vec(&bridge_core::DepositMetadata {
            recipient: bridge_core::DepositRecipient::Identified(lee::PublicAccountEvidence::Key(
                lee::signature::initial_key(
                    &testnet_initial_state::initial_pub_accounts_private_keys()[0].secret,
                ),
            )),
        })?,
    };
    let mint =
        sequencer_bridge::deposit_mint(deposit.deposit_op_id.0, deposit.amount, &deposit.metadata)?;
    let genesis = genesis();
    let minting = produce_dummy_block(
        2,
        Some(genesis.header.hash),
        vec![LeeTransaction::Public(mint)],
    );
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let record_deposit =
        |store: &SharedStore| store.values().store(&deposit.deposit_op_id, &deposit);
    let store = SharedStore::default();
    record_deposit(&store)?;
    let executor = start(&config, &store, &minting).await?;
    let past = [finalized_in_past(&genesis), finalized_in_past(&minting)];
    finalize(&executor, channel_id, past).await?;
    assert_past_final_at(&store, &minting);
    assert!(stored_pending_deposits(&store.values()).is_empty());
    stop(executor).await?;

    record_deposit(&store)?;
    let restarted = start(&config, &store, &minting).await?;
    finalize(&restarted, channel_id, [finalized_in_past(&minting)]).await?;

    assert!(stored_pending_deposits(&store.values()).is_empty());
    Ok(())
}

#[test]
async fn a_store_in_a_past_era_does_not_start_on_a_missing_channel() -> Result<()> {
    let [genesis, _, _] = blocks();
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let executor = start(&config, &store, &genesis).await?;
    let past = [finalized_in_past(&genesis)];
    finalize(&executor, config.bedrock_config.channel_id, past).await?;
    stop(executor).await?;

    let err = start_on(&config, &store, CannedChannel::absent())
        .await
        .expect_err("the channel is gone");

    assert!(
        err.to_string().contains("StoreAndChannelDivergence"),
        "{err}"
    );
    Ok(())
}

/// Junk is an offence in this era only: the past era judged its own.
#[test]
async fn an_offence_of_a_past_era_is_not_reported() -> Result<()> {
    let [genesis, second, third] = blocks();
    let offender = Ed25519Key::from_bytes(&[3; 32]).public_key();
    let junk = |seed| junk_at(MsgId::from([seed; 32]), b"not a block", SLOT).signed(offender);
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &third).await?;

    let history = [
        finalized_in_past(&genesis),
        junk(0xAA),
        finalized_in_past(&second),
        finalized_at(&third, SLOT),
    ];
    finalize(&executor, channel_id, history).await?;
    assert!(
        !slash_recorded(&store),
        "the past era's junk is not reported"
    );

    let mut updates = finalized_updates(channel_id, [finalized_at(&third, SLOT), junk(0xBB)]);
    executor
        .ask(updates.pop().expect("the junk has an update"))
        .await?;
    assert!(slash_recorded(&store), "this era's junk is reported");
    Ok(())
}
