//! Bootstrapping from a channel that starts in a past era: the current one, replayed through its
//! library.

use std::collections::BTreeSet;

use anyhow::Result;
use borsh::BorshDeserialize as _;
use chain_state::Eras;
use common::{block::Block, test_utils::produce_dummy_block};
use era_host::test_utils::{current_era_as_past, read_as_past};
use kameo::actor::{ActorRef, Spawn as _};
use lee::V03State;
use sequencer_bedrock_actor::{
    mock::{CannedChannel, mock_msg_of},
    protocol::{
        ChannelEntry, ChannelEventHandled, ChannelEventKind, ChannelId, ChannelUpdate, Ed25519Key,
        MsgId, Slot, ViewChange,
    },
};
use sequencer_core::config::SequencerConfig;
use sequencer_storage_actor::mock::{MockStorageActor, SharedStore};
use tokio::test;

use super::{
    Finalized, MockExecutor, channel_event, executor_args, finalized_at, finalized_updates,
    junk_at, ready,
    reconstruction::slash_recorded,
    sequencer_config, spawn_bedrock_pool,
    stored_chain::{genesis, stored_blocks, stored_final_snapshot, stored_view},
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
    }
    .share();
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

/// Reports `history` finalized, returning how the executor handled the last entry.
async fn finalize(
    executor: &ActorRef<MockExecutor>,
    channel_id: ChannelId,
    history: impl IntoIterator<Item = Finalized>,
) -> Result<ChannelEventHandled> {
    let mut handled = None;
    for update in finalized_updates(channel_id, history) {
        handled = Some(executor.ask(update).await?);
    }
    Ok(handled.expect("the history holds an entry"))
}

/// Reports `block` unfinalized, on top of the block before it.
async fn adopt(
    executor: &ActorRef<MockExecutor>,
    channel_id: ChannelId,
    block: chain_state::EraBlock,
    parent: MsgId,
) -> Result<ChannelEventHandled> {
    let entry = ChannelEntry {
        msg: MsgId::from(block.hash().0),
        parent,
        block: Some(block),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
        final_index: None,
        pinned_notes: BTreeSet::new(),
    };
    let update = ChannelUpdate {
        lib_slot: Slot::from(SLOT),
        finalized_config: MsgId::root(),
        view: ViewChange::Extension(vec![entry]),
        finalized: Vec::new(),
        deposits: Vec::new(),
        pending_deposits: Vec::new(),
        withdrawals: Vec::new(),
        undecodable: Vec::new(),
        finalized_signers: Vec::new(),
    };
    Ok(executor
        .ask(channel_event(
            channel_id,
            ChannelEventKind::Update(Box::new(update)),
        ))
        .await?)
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

fn assert_nothing_stored(store: &SharedStore) {
    let values = store.values();
    assert!(stored_blocks(&values).is_empty());
    assert!(stored_final_snapshot(&values).is_none());
    assert!(stored_view(store).is_none());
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
    let replayed = finalize(&executor, channel_id, past).await?;
    assert_eq!(replayed, ChannelEventHandled::NotStored);
    executor.ask(ready(channel_id)).await?;
    assert_bootstrapping_at(&executor, 2).await?;

    let adopted = adopt(
        &executor,
        channel_id,
        third.clone().into(),
        mock_msg_of(&second),
    )
    .await?;
    assert_eq!(adopted, ChannelEventHandled::NotStored);
    assert_bootstrapping_at(&executor, 3).await?;
    assert_nothing_stored(&store);

    let handled = finalize(&executor, channel_id, [finalized_at(&third, SLOT)]).await?;
    assert_eq!(handled, ChannelEventHandled::Stored);
    assert_online_at(&executor, 3).await?;
    assert_eq!(stored_ids(&store), [3], "past-era blocks are not stored");
    Ok(())
}

#[test]
async fn a_node_restarts_in_this_era_without_the_past_one() -> Result<()> {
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
    executor.stop_gracefully().await?;
    executor.wait_for_shutdown().await;

    let restarted = start(&config, &store, &third).await?;
    restarted.ask(ready(channel_id)).await?;

    assert_online_at(&restarted, 3).await
}

/// Nothing of a past era is stored, so the channel is read from its start again.
#[test]
async fn a_restart_in_a_past_era_replays_it_again() -> Result<()> {
    let [genesis, second, third] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let past = [finalized_in_past(&genesis), finalized_in_past(&second)];
    let executor = start(&config, &store, &third).await?;
    finalize(&executor, channel_id, past.clone()).await?;
    executor.stop_gracefully().await?;
    executor.wait_for_shutdown().await;

    let restarted = start(&config, &store, &third).await?;
    let history = past.into_iter().chain([finalized_at(&third, SLOT)]);
    finalize(&restarted, channel_id, history).await?;
    restarted.ask(ready(channel_id)).await?;

    assert_online_at(&restarted, 3).await
}

/// The first block can reach the node before it is final.
#[test]
async fn an_unfinalized_genesis_of_a_past_era_starts_the_chain_there() -> Result<()> {
    let [genesis, second, _] = blocks();
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let store = SharedStore::default();
    let executor = start(&config, &store, &second).await?;
    executor.ask(ready(channel_id)).await?;

    let past = |block: &Block| read_as_past(borsh::to_vec(block).unwrap()).into();
    let handled = adopt(&executor, channel_id, past(&genesis), MsgId::root()).await?;
    assert_eq!(handled, ChannelEventHandled::NotStored);
    adopt(&executor, channel_id, past(&second), mock_msg_of(&genesis)).await?;

    assert_bootstrapping_at(&executor, 2).await?;
    assert_nothing_stored(&store);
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
