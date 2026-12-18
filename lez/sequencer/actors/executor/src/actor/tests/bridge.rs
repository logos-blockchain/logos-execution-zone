//! What the executor tells and asks the bridge, against a mocked bridge.

use kameo::error::HookError;
use logos_blockchain_zone_sdk::core::mantle::{
    Note,
    ledger::{NoteId, Utxo},
};
use sequencer_bedrock_actor::{error::Error as BedrockError, protocol::ZkPublicKey};
use sequencer_bridge_actor::{
    error::Error as BridgeError,
    mock::MockBridgeActor,
    protocol::{Candidate, FinalDeposits, Pins},
};
use sequencer_storage_actor::mock::StoredValues;
use tokio::test;

use super::{
    reconstruction::deposit_tx,
    startup::empty_channel_update,
    stored_chain::{stored_final_snapshot, stored_head_state},
    *,
};
use crate::error::Error;

type Executor = ExecutorActor<
    MockStorageActor,
    MockBedrockActor,
    SlasherActor<MockStorageActor>,
    MockBridgeActor,
>;

/// Spawns an executor over `storage`, against a Bedrock pool of `bedrock` and against
/// `bridge_ref`, without waiting for it to start.
async fn spawn_against(
    config: SequencerConfig,
    storage: MockStorageActor,
    bedrock: impl Fn(&ChannelId) -> MockBedrockActor + Send + Sync + 'static,
    bridge_ref: ActorRef<MockBridgeActor>,
) -> ActorRef<Executor> {
    let channel_signer_ref = spawn_channel_signer(&config, &channel_signing_key(&config));
    let args = Box::pin(executor_args_with(
        config,
        MockStorageActor::spawn(storage),
        spawn_bedrock_pool(bedrock),
        channel_signer_ref,
        bridge_ref,
    ))
    .await;
    ExecutorActor::spawn(args)
}

/// [`spawn_against`] on [`empty_genesis`], waiting until the executor has started.
async fn start_on_genesis(bridge: MockBridgeActor) -> Result<(ActorRef<Executor>, TempDir)> {
    let (config, home) = sequencer_config();
    let executor = spawn_against(
        config,
        prepare_mock_storage_with_empty_genesis(),
        prepare_mock_bedrock_on_genesis,
        MockBridgeActor::spawn(bridge),
    )
    .await;
    started(&executor).await?;
    Ok((executor, home))
}

async fn started(executor: &ActorRef<Executor>) -> Result<()> {
    executor
        .wait_for_startup_with_result(|res| {
            res.map_err(|err| anyhow::anyhow!("Executor failed to start: {err:?}"))
        })
        .await
}

/// A staked node on [`empty_genesis`], whose Bedrock prepares no pin and publishes every block,
/// releasing `released_notes`.
async fn start_producing(
    bridge: MockBridgeActor,
    released_notes: Vec<NoteId>,
) -> Result<(
    ActorRef<Executor>,
    ActorRef<MockBridgeActor>,
    StoredValues,
    TempDir,
)> {
    start_producing_with(move |_values| bridge, released_notes).await
}

/// [`start_producing`] against the bridge `make_bridge` builds over the node's stored values.
async fn start_producing_with(
    make_bridge: impl FnOnce(&StoredValues) -> MockBridgeActor,
    released_notes: Vec<NoteId>,
) -> Result<(
    ActorRef<Executor>,
    ActorRef<MockBridgeActor>,
    StoredValues,
    TempDir,
)> {
    let (config, home, sequencer_key) = staked_sequencer_config();
    let storage = prepare_mock_storage_with_stake(stake_entries(sequencer_key));
    let values = storage.values().clone();
    let bridge_ref = MockBridgeActor::spawn(make_bridge(&values));
    let executor = spawn_against(
        config,
        storage,
        move |channel_id| {
            let mut mock_bedrock = prepare_mock_bedrock_on_genesis(channel_id);
            mock_bedrock
                .expect_handle_get_accredited_keys()
                .returning(|_msg, _ctx| Ok(None));
            mock_bedrock
                .expect_handle_prepare_pin()
                .returning(|_msg, _ctx| {
                    Err(BedrockError::NodeRequestFailed(anyhow::anyhow!(
                        "no funds for the pin"
                    )))
                });
            let released_notes = released_notes.clone();
            mock_bedrock
                .expect_handle_publish_block()
                .returning(move |msg, _ctx| {
                    Ok(PublishOutcome {
                        this_msg: MsgId::from(msg.block.header.hash.0),
                        parent: msg.parent.unwrap_or_else(MsgId::root),
                        released_notes: released_notes.clone(),
                        pinned_notes: Vec::new(),
                    })
                });
            mock_bedrock
        },
        bridge_ref.clone(),
    )
    .await;
    started(&executor).await?;
    Ok((executor, bridge_ref, values, home))
}

fn note(byte: u8) -> NoteId {
    Utxo::new(
        [byte; 32],
        0,
        Note::new(1, ZkPublicKey::from(num_bigint::BigUint::from(1_u8))),
    )
    .id()
}

fn bridge_failure() -> BridgeError {
    BridgeError::StorageRequestFailed(SendError::ActorStopped)
}

/// Every value `receiver` holds so far.
fn received<T>(receiver: &mut mpsc::UnboundedReceiver<T>) -> Vec<T> {
    std::iter::from_fn(|| receiver.try_recv().ok()).collect()
}

/// An update that carries nothing new.
fn empty_update() -> ChannelEvent {
    let (config, _home) = sequencer_config();
    channel_event(
        config.bedrock_config.channel_id,
        ChannelEventKind::Update(Box::new(empty_channel_update())),
    )
}

/// Waits until `bridge_ref` has handled every message sent to it before.
async fn handled_so_far(bridge_ref: &ActorRef<MockBridgeActor>) -> Result<()> {
    bridge_ref
        .ask(FinalDeposits {
            final_state: lee::V03State::new(),
        })
        .await?;
    Ok(())
}

#[test]
async fn the_executor_does_not_start_without_the_final_deposits() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let bridge_ref = MockBridgeActor::spawn(MockBridgeActor::default().with_no_deposits());
    bridge_ref.stop_gracefully().await?;
    bridge_ref.wait_for_shutdown().await;

    let executor = spawn_against(
        config,
        prepare_mock_storage_with_empty_genesis(),
        prepare_mock_bedrock_on_genesis,
        bridge_ref,
    )
    .await;

    let failed = executor
        .wait_for_startup_with_result(|res| {
            matches!(res, Err(HookError::Error(Error::BridgeRequestFailed(_))))
        })
        .await;
    assert!(failed, "the startup has to fail on the bridge request");
    Ok(())
}

#[test]
async fn a_failed_chain_report_leaves_the_executor_running() -> Result<()> {
    let _res = logging::try_init();

    let mut bridge = MockBridgeActor::default();
    bridge
        .expect_handle_chain_moved()
        .returning(|_msg, _ctx| Err(bridge_failure()));
    let (executor, _home) = start_on_genesis(bridge.with_no_deposits()).await?;

    executor.ask(empty_update()).await?;

    assert!(executor.is_alive());
    Ok(())
}

#[test]
async fn a_failed_l1_events_request_stops_the_executor() -> Result<()> {
    let _res = logging::try_init();

    let mut bridge = MockBridgeActor::default();
    bridge
        .expect_handle_l1_events()
        .returning(|_msg, _ctx| Err(bridge_failure()));
    let (executor, _home) = start_on_genesis(bridge.with_no_deposits()).await?;

    let res = executor.ask(empty_update()).await;

    assert!(res.is_err(), "the update must not be handled");
    timeout(Duration::from_secs(5), executor.wait_for_shutdown()).await?;
    Ok(())
}

#[test]
async fn a_failed_pin_tells_the_bridge_the_notes_the_block_pinned() -> Result<()> {
    let _res = logging::try_init();

    let pinned = vec![note(1), note(2)];
    let recipient = testnet_initial_state::initial_pub_accounts_private_keys()[1].account_id;
    let mint = deposit_tx([0x1b; 32], recipient, 400);
    let (pin_failures_tx, mut pin_failures) = mpsc::unbounded_channel();
    let mut bridge = MockBridgeActor::default();
    bridge.expect_handle_propose_txs().returning({
        let pinned = pinned.clone();
        move |msg, _ctx| match msg.pins {
            Pins::Allowed => vec![Candidate {
                tx: mint.clone(),
                pin: pinned.clone(),
            }],
            Pins::None => Vec::new(),
        }
    });
    bridge
        .expect_handle_pin_failed()
        .returning(move |msg, _ctx| {
            pin_failures_tx
                .send(msg.notes)
                .expect("the test still listens");
        });
    let (executor, bridge_ref, _values, _home) =
        start_producing(bridge.with_no_deposits(), Vec::new()).await?;

    executor.ask(protocol::ProduceBlock).await?;
    handled_so_far(&bridge_ref).await?;

    assert_eq!(received(&mut pin_failures), vec![pinned]);
    Ok(())
}

#[test]
async fn a_published_block_tells_the_bridge_the_notes_it_releases() -> Result<()> {
    let _res = logging::try_init();

    let released = vec![note(1), note(2)];
    let (publishes_tx, mut publishes) = mpsc::unbounded_channel();
    let mut bridge = MockBridgeActor::default();
    bridge
        .expect_handle_published()
        .returning(move |msg, _ctx| {
            publishes_tx
                .send(msg.released_notes)
                .expect("the test still listens");
        });
    let (executor, bridge_ref, _values, _home) =
        start_producing(bridge.with_no_deposits(), released.clone()).await?;

    executor.ask(protocol::ProduceBlock).await?;
    handled_so_far(&bridge_ref).await?;

    assert_eq!(received(&mut publishes), vec![released]);
    Ok(())
}

#[test]
async fn a_published_block_releasing_no_notes_tells_the_bridge_nothing() -> Result<()> {
    let _res = logging::try_init();

    let (publishes_tx, mut publishes) = mpsc::unbounded_channel();
    let mut bridge = MockBridgeActor::default();
    bridge
        .expect_handle_published()
        .returning(move |msg, _ctx| {
            publishes_tx
                .send(msg.released_notes)
                .expect("the test still listens");
        });
    let (executor, bridge_ref, values, _home) =
        start_producing(bridge.with_no_deposits(), Vec::new()).await?;

    executor.ask(protocol::ProduceBlock).await?;
    handled_so_far(&bridge_ref).await?;

    assert!(
        stored_chain::stored_block(&values, 2).is_some(),
        "the turn has to publish a block"
    );
    assert!(received(&mut publishes).is_empty());
    Ok(())
}

#[test]
async fn the_bridge_learns_the_final_and_the_head_state() -> Result<()> {
    let _res = logging::try_init();

    let (moves_tx, mut moves) = mpsc::unbounded_channel();
    let mut bridge = MockBridgeActor::default();
    bridge
        .expect_handle_chain_moved()
        .returning(move |msg, _ctx| {
            moves_tx
                .send((msg.final_state, msg.head_state))
                .expect("the test still listens");
            Ok(std::collections::HashSet::new())
        });
    let (executor, bridge_ref, values, _home) =
        start_producing(bridge.with_no_deposits(), Vec::new()).await?;
    executor.ask(protocol::ProduceBlock).await?;

    executor.ask(empty_update()).await?;
    handled_so_far(&bridge_ref).await?;

    let (final_state, _meta) =
        stored_final_snapshot(&values).expect("the final snapshot is stored");
    let head_state = stored_head_state(&values).expect("the head state is stored");
    assert!(
        final_state != head_state,
        "the produced block moves only the head"
    );
    assert!(
        received(&mut moves) == vec![(final_state, head_state)],
        "the bridge has to learn the stored final and head states"
    );
    Ok(())
}

#[test]
async fn the_bridge_learns_a_finalization_once_it_is_stored() -> Result<()> {
    let _res = logging::try_init();

    let (moves_tx, mut moves) = mpsc::unbounded_channel();
    let (executor, bridge_ref, values, _home) = start_producing_with(
        |values| {
            let values = values.clone();
            let mut bridge = MockBridgeActor::default();
            bridge
                .expect_handle_chain_moved()
                .returning(move |msg, _ctx| {
                    let stored = stored_final_snapshot(&values).map(|(state, _meta)| state);
                    moves_tx
                        .send(stored == Some(msg.final_state))
                        .expect("the test still listens");
                    Ok(std::collections::HashSet::new())
                });
            bridge.with_no_deposits()
        },
        Vec::new(),
    )
    .await?;
    executor.ask(protocol::ProduceBlock).await?;
    let genesis = stored_chain::stored_block(&values, 1).expect("genesis is stored");
    let block2 = stored_chain::stored_block(&values, 2).expect("block 2 is stored");

    let (config, _config_home) = sequencer_config();
    executor
        .ask(channel_event(
            config.bedrock_config.channel_id,
            ChannelEventKind::Update(Box::new(ChannelUpdate {
                finalized: vec![ChannelEntry {
                    msg: MsgId::from(block2.header.hash.0),
                    parent: MsgId::from(genesis.header.hash.0),
                    block: Some(block2),
                    finally_absent_keys: BTreeSet::new(),
                    final_slot: None,
                    final_index: None,
                    pinned_notes: BTreeSet::new(),
                }],
                ..empty_channel_update()
            })),
        ))
        .await?;
    handled_so_far(&bridge_ref).await?;

    assert_eq!(
        stored_final_snapshot(&values).map(|(_state, meta)| meta.id),
        Some(2),
        "block 2 has to finalize"
    );
    assert_eq!(
        received(&mut moves),
        vec![true],
        "the bridge has to learn the final state once it is stored"
    );
    Ok(())
}
