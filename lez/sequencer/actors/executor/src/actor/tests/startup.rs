//! Starting the executor: creating the channel, and restarting over a store it already holds.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use common::{Finality, block::Block, transaction::LeeTransaction};
use kameo::{
    actor::{ActorRef, Spawn as _},
    error::HookError,
};
use lee_core::BlockId;
use logos_blockchain_zone_sdk::core::{
    events::DepositRecreatedNotes,
    mantle::{TxHash, ledger::Inputs, ops::channel::deposit::Metadata},
};
use sequencer_bedrock_actor::{
    mock::{CannedChannel, MockBedrockActor, RemovalEvidence, SharedChannel, mock_msg_of},
    protocol::{
        ChannelEntry, ChannelEvent, ChannelEventKind, ChannelId, ChannelUpdate, DepositInfo,
        Ed25519Key, Ed25519PublicKey, FollowStart, L1Order, MsgId, PendingBlock, PublishOutcome,
        Slot, ViewChange,
    },
};
use sequencer_core::{config::SequencerConfig, storage::blocks::BlockEventsRecord};
use sequencer_slasher_actor::SlasherActor;
use sequencer_storage_actor::{
    encoding::BigEndian,
    mock::{MockStorageActor, SharedStore},
};
use testnet_initial_state::{initial_pub_accounts_private_keys, initial_public_user_accounts};
use tokio::test;

use super::{
    channel_event, executor_args, feed, finalized_at, finalized_updates, ready, sequencer_config,
    spawn_bedrock_pool, spawn_executor,
    stored_chain::{
        block_at, genesis, store_block, store_head_state, stored_anchor, stored_block,
        stored_blocks, stored_final_snapshot, stored_head_state, stored_pending_deposits,
        stored_tip,
    },
};
use crate::{
    ExecutorActor,
    error::Error,
    protocol::{
        ExecutorStatus, GetAccountBalance, GetLastBlockId, GetLastFinalizedBlockId, GetStatus,
        GetZoneId, ProduceBlock, Transaction, TransactionOrigin,
    },
};

type Executor = ExecutorActor<MockStorageActor, MockBedrockActor, SlasherActor<MockStorageActor>>;

/// Starts an executor over `store`, against a Bedrock serving `channel`.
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

/// Replays `blocks` as the channel's finalized history, all at slot 0, and reports it read up to
/// the node's LIB.
async fn replay(
    config: &SequencerConfig,
    executor: &ActorRef<Executor>,
    blocks: &[Block],
) -> Result<()> {
    let channel_id = config.bedrock_config.channel_id;
    feed(
        executor,
        finalized_updates(
            channel_id,
            blocks.iter().map(|block| finalized_at(block, 0)),
        ),
    )
    .await?;
    executor.ask(ready(channel_id)).await?;
    Ok(())
}

/// A follow update carrying nothing, to fill in the fields a test does not
/// exercise via `..empty_channel_update()`.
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

/// `block` as the channel entry its publish on `parent` leaves.
fn entry(block: &Block, parent: &Block) -> ChannelEntry {
    ChannelEntry {
        msg: mock_msg_of(block),
        parent: mock_msg_of(parent),
        block: Some(block.clone()),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
        final_index: None,
        pinned_notes: std::collections::BTreeSet::new(),
    }
}

/// A finalized L1 deposit identified by `op_id`.
fn deposit(op_id: [u8; 32]) -> DepositInfo {
    DepositInfo {
        tx_hash: TxHash::from(op_id),
        op_id,
        channel_id: [0; 32].into(),
        inputs: Inputs::empty(),
        notes: DepositRecreatedNotes::default(),
        amount: 5,
        metadata: Metadata::new_unchecked(
            borsh::to_vec(&bridge_core::DepositMetadata {
                recipient: bridge_core::DepositRecipient::Identified(
                    lee::PublicAccountEvidence::Key(lee::signature::initial_key(
                        &testnet_initial_state::initial_pub_accounts_private_keys()[0].secret,
                    )),
                ),
            })
            .expect("deposit metadata encodes"),
        ),
    }
}

/// A transfer signed for the zone `executor` serves.
async fn transfer(
    executor: &ActorRef<Executor>,
    nonce: u128,
    amount: u128,
) -> Result<LeeTransaction> {
    Ok(
        common::test_utils::create_transaction_native_token_transfer_in(
            &executor.ask(GetZoneId).await?,
            initial_public_user_accounts()[0].account_id,
            nonce,
            initial_public_user_accounts()[1].account_id,
            amount,
            &lee::test_utils::TestSigner::from(&initial_pub_accounts_private_keys()[0].secret),
        ),
    )
}

fn assert_carries(block: &Block, user_txs: &[LeeTransaction]) {
    assert_eq!(
        &block.body.transactions[..user_txs.len()],
        user_txs,
        "user transactions differ"
    );
}

fn stored_ids(store: &SharedStore) -> Vec<BlockId> {
    stored_blocks(&store.values())
        .iter()
        .map(|block| block.header.block_id)
        .collect()
}

fn own_key(config: &SequencerConfig) -> Ed25519PublicKey {
    sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .expect("the node's key loads")
    .public_key()
}

fn pending(
    block: Option<&Block>,
    msg: MsgId,
    parent: MsgId,
    signer: Option<Ed25519PublicKey>,
) -> PendingBlock {
    PendingBlock {
        block: block.cloned(),
        outcome: PublishOutcome {
            this_msg: msg,
            parent,
            released_notes: Vec::new(),
            pinned_notes: Vec::new(),
        },
        signer,
    }
}

#[test]
async fn a_fresh_start_creates_the_channel_on_genesis() -> Result<()> {
    let (config, _home) = sequencer_config();
    let accounts = initial_public_user_accounts();
    let store = SharedStore::default();
    let executor = start(&config, &store, &CannedChannel::absent().share()).await?;

    assert_eq!(executor.ask(GetLastBlockId).await?, Some(1));
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[0].account_id,
                finality: None,
            })
            .await?,
        accounts[0].balance
    );
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[1].account_id,
                finality: None,
            })
            .await?,
        accounts[1].balance
    );
    assert_eq!(stored_ids(&store), [1], "genesis is stored");
    Ok(())
}

#[test]
async fn creating_a_channel_needs_a_genesis_config() {
    let (config, _home) = sequencer_config();
    let config = SequencerConfig {
        genesis: None,
        ..config
    };
    let channel_id = config.bedrock_config.channel_id;
    let channel = CannedChannel::absent().share();

    let executor = ExecutorActor::spawn(
        Box::pin(executor_args(
            config,
            MockStorageActor::spawn(SharedStore::default().mock()),
            spawn_bedrock_pool(move |_channel_id| channel.mock()),
        ))
        .await,
    );

    let missing_genesis = executor
        .wait_for_startup_with_result(|res| {
            matches!(
                res,
                Err(HookError::Error(Error::MissingGenesisConfig(id))) if id == &channel_id
            )
        })
        .await;
    assert!(
        missing_genesis,
        "a node without a genesis config created the channel"
    );
}

#[test]
async fn an_empty_store_does_not_create_a_channel_that_is_only_configured() {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;

    let executor = ExecutorActor::spawn(
        Box::pin(executor_args(
            config,
            MockStorageActor::spawn(SharedStore::default().mock()),
            spawn_bedrock_pool(|_channel_id| {
                // Any creation attempt is an unexpected call, failing the start with a panic.
                let mut bedrock = MockBedrockActor::default();
                bedrock
                    .expect_handle_follow_channel()
                    .returning(|_msg, _ctx| {
                        Ok(FollowStart {
                            finalized_config: MsgId::root(),
                            lib_slot: None,
                        })
                    });
                bedrock
                    .expect_handle_get_channel_tip_slot()
                    .returning(|_msg, _ctx| Ok(Some(Slot::from(5))));
                bedrock
                    .expect_handle_get_channel_tip_message_id()
                    .returning(|_msg, _ctx| Ok(Some(MsgId::root())));
                bedrock
            }),
        ))
        .await,
    );

    let without_blocks = executor
        .wait_for_startup_with_result(|res| {
            matches!(
                res,
                Err(HookError::Error(Error::ChannelWithoutBlocks(id))) if id == &channel_id
            )
        })
        .await;
    assert!(
        without_blocks,
        "a node with an empty store tried to create a channel that is already configured"
    );
}

#[test]
async fn a_start_over_a_stored_genesis_bootstraps_from_the_channel() -> Result<()> {
    let (config, _home) = sequencer_config();
    let bootstrap_sequencer_key = sequencer_stake_core::SequencerKey::new(
        sequencer_core::load_or_create_signing_key(
            &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
        )
        .unwrap()
        .public_key()
        .to_bytes(),
    )
    .unwrap();
    let (genesis, genesis_state, genesis_events) = sequencer_genesis::genesis_block_and_state(
        &config.genesis_spec(Some(bootstrap_sequencer_key)).unwrap(),
    );
    let store = SharedStore::default();
    let values = store.values();
    store_block(&values, genesis.clone());
    store_head_state(&values, genesis_state);
    values.store(
        &BigEndian::new(&genesis.header.block_id),
        &BlockEventsRecord {
            events: genesis_events,
        },
    )?;

    let channel = CannedChannel {
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::empty()
    }
    .share();
    let executor = start(&config, &store, &channel).await?;
    let channel_id = config.bedrock_config.channel_id;
    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 0)]),
    )
    .await?;
    executor.ask(ready(channel_id)).await?;

    assert_eq!(executor.ask(GetLastBlockId).await?, Some(1));
    Ok(())
}

/// The channel tip at startup can be orphaned and never finalize, so bootstrapping completes once
/// the finalized history is read up to the node's LIB, even with no message there.
#[test]
async fn bootstrapping_completes_once_ready_without_reaching_the_tip() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let orphaned = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(50)),
        tip: Some(mock_msg_of(&orphaned)),
        ..CannedChannel::absent()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 10)]),
    )
    .await?;
    let bootstrapping = executor.ask(GetStatus).await?;
    assert!(
        matches!(bootstrapping, ExecutorStatus::Bootstrapping { .. }),
        "{bootstrapping:?}"
    );

    executor.ask(ready(channel_id)).await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 1, .. }),
        "{online:?}"
    );
    assert_eq!(channel.lock().publisher_inits, 1);
    Ok(())
}

/// An unfinalized channel entry for `block` on top of `parent`.
fn view_entry(block: &Block, parent: MsgId) -> ChannelEntry {
    ChannelEntry {
        msg: mock_msg_of(block),
        parent,
        block: Some(block.clone()),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
        final_index: None,
        pinned_notes: std::collections::BTreeSet::new(),
    }
}

/// The last finalized block in the store.
fn final_height(store: &SharedStore) -> Option<BlockId> {
    stored_final_snapshot(&store.values()).map(|(_, meta)| meta.id)
}

/// The stored unfinalized entries, oldest first.
fn stored_view(store: &SharedStore) -> Vec<MsgId> {
    let mut chain = chain_state::ChainState::new(sequencer_genesis::build_initial_state([0; 32]));
    if let Some(view) = super::stored_chain::stored_view(store) {
        chain.restore_view(&view).expect("the stored view decodes");
    }
    chain.view().iter().map(|entry| entry.msg).collect()
}

/// A channel update carrying only `view`.
fn view_update(channel_id: ChannelId, view: ViewChange) -> ChannelEvent {
    ChannelEvent {
        channel_id,
        event: ChannelEventKind::Update(Box::new(ChannelUpdate {
            view,
            ..empty_channel_update()
        })),
    }
}

/// A node holding no block goes online on an unfinalized genesis, as the creator does. zone-sdk
/// sends the unfinalized blocks in the first update after `Ready`.
#[test]
async fn an_empty_chain_goes_online_on_an_unfinalized_genesis() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    executor.ask(ready(channel_id)).await?;
    let bootstrapping = executor.ask(GetStatus).await?;
    assert!(
        matches!(bootstrapping, ExecutorStatus::Bootstrapping { .. }),
        "{bootstrapping:?}"
    );

    executor
        .ask(view_update(
            channel_id,
            ViewChange::Extension(vec![
                view_entry(&genesis, MsgId::root()),
                view_entry(&second, mock_msg_of(&genesis)),
            ]),
        ))
        .await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 2, .. }),
        "{online:?}"
    );
    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
    assert_eq!(channel.lock().publisher_inits, 1);

    // Finalizing the genesis later keeps the head where it is.
    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 6)]),
    )
    .await?;
    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
    Ok(())
}

/// A restart goes online at `Ready` on its stored unfinalized blocks, which zone-sdk does not
/// send again.
#[test]
async fn a_restart_goes_online_on_stored_unfinalized_blocks() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    {
        let executor = start(&config, &store, &channel).await?;
        feed(
            &executor,
            [
                ready(channel_id),
                view_update(
                    channel_id,
                    ViewChange::Extension(vec![
                        view_entry(&genesis, MsgId::root()),
                        view_entry(&second, mock_msg_of(&genesis)),
                    ]),
                ),
            ],
        )
        .await?;
        assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
    }

    let executor = start(&config, &store, &channel).await?;
    executor.ask(ready(channel_id)).await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 2, .. }),
        "{online:?}"
    );
    Ok(())
}

/// A conflict replaces unfinalized entries holding no block, and the node goes online on the new
/// branch.
#[test]
async fn a_conflict_while_waiting_replaces_the_unfinalized_entries() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let blockless = ChannelEntry {
        msg: MsgId::from([7; 32]),
        block: None,
        ..view_entry(&genesis, MsgId::root())
    };
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::absent()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    feed(
        &executor,
        [
            ready(channel_id),
            view_update(channel_id, ViewChange::Extension(vec![blockless.clone()])),
        ],
    )
    .await?;
    let waiting = executor.ask(GetStatus).await?;
    assert!(
        matches!(waiting, ExecutorStatus::Bootstrapping { .. }),
        "{waiting:?}"
    );

    executor
        .ask(view_update(
            channel_id,
            ViewChange::Conflict {
                canonical: vec![view_entry(&genesis, MsgId::root())],
                orphaned: vec![blockless],
            },
        ))
        .await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 1, .. }),
        "{online:?}"
    );
    Ok(())
}

/// An update that finalizes the genesis keeps the new blocks above it unfinalized.
#[test]
async fn finalizing_the_genesis_keeps_the_blocks_above_it_unfinalized() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    executor.ask(ready(channel_id)).await?;
    executor
        .ask(ChannelEvent {
            channel_id,
            event: ChannelEventKind::Update(Box::new(ChannelUpdate {
                lib_slot: Slot::from(4),
                view: ViewChange::Extension(vec![view_entry(&second, mock_msg_of(&genesis))]),
                finalized: vec![ChannelEntry {
                    final_slot: Some(4),
                    final_index: Some(0),
                    pinned_notes: std::collections::BTreeSet::new(),
                    ..view_entry(&genesis, MsgId::root())
                }],
                ..empty_channel_update()
            })),
        })
        .await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 2, .. }),
        "{online:?}"
    );
    assert_eq!(
        stored_ids(&store),
        [1, 2],
        "finalized and unfinalized blocks are stored"
    );
    assert_eq!(final_height(&store), Some(1));
    assert_eq!(stored_view(&store), [mock_msg_of(&second)]);
    Ok(())
}

/// History holding a full stake release that is misplaced whatever L1 shows is read on past it,
/// though the node lacks the evidence for a verdict.
#[test]
async fn a_misplaced_release_in_the_history_needs_no_evidence() -> Result<()> {
    let (config, _home) = sequencer_config();
    let genesis = genesis();
    let stake_config = lee::Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    let key = Ed25519Key::from_bytes(&[0x46; 32]).public_key().to_bytes();
    let message = lee::public_transaction::Message::try_new(
        stake_config,
        [(stake_config, lee::Authority::None)],
        BTreeMap::new(),
        sequencer_stake_core::Message::FinalizeUnstake {
            sequencer_key: sequencer_stake_core::SequencerKey::new(key).unwrap(),
        },
    )?;
    let witness_set = lee::public_transaction::WitnessSet::from_raw_parts(vec![]);
    let release = LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set));
    let misplaced =
        common::test_utils::produce_dummy_block(2, Some(common::HashType([9; 32])), vec![release]);
    assert!(!chain_state::full_stake_releases::finalize_unstake_keys(&misplaced).is_empty());
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip: Some(mock_msg_of(&second)),
        removal_evidence: RemovalEvidence::Missing,
        ..CannedChannel::empty()
    }
    .share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        replay(&config, &executor, &[genesis, misplaced, second]),
    )
    .await
    .expect("no evidence should be waited for")?;

    assert_eq!(final_height(&store), Some(2));
    assert_eq!(channel.removal_reads(), 0);
    Ok(())
}

/// Tip and finalized block id are different.
#[test]
async fn finalized_non_finalized_id_correctness() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    executor.ask(ready(channel_id)).await?;
    executor
        .ask(ChannelEvent {
            channel_id,
            event: ChannelEventKind::Update(Box::new(ChannelUpdate {
                lib_slot: Slot::from(4),
                view: ViewChange::Extension(vec![view_entry(&second, mock_msg_of(&genesis))]),
                finalized: vec![ChannelEntry {
                    final_slot: Some(4),
                    ..view_entry(&genesis, MsgId::root())
                }],
                ..empty_channel_update()
            })),
        })
        .await?;

    let last_block_id = executor.ask(GetLastBlockId).await?;

    assert_eq!(last_block_id, Some(2));

    let last_fin_block_id = executor.ask(GetLastFinalizedBlockId).await?;

    assert_eq!(last_fin_block_id, Some(1));
    Ok(())
}

/// Tip and finalized states are different.
#[test]
async fn finalized_non_finalized_state_correctness() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();
    let accounts = initial_public_user_accounts();

    // Produce block 2 (a user transfer), then stop before it finalizes.
    let _tx = {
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
    let [genesis, _] = <[Block; 2]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and block 2 are stored");

    // Only genesis is on the channel, so block 2 must come back as *head*, not
    // final.
    channel.serve(CannedChannel {
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::empty()
    });
    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;

    let last_block_id = executor.ask(GetLastBlockId).await?;

    assert_eq!(last_block_id, Some(2));

    let last_fin_block_id = executor.ask(GetLastFinalizedBlockId).await?;

    assert_eq!(last_fin_block_id, Some(1));

    assert!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[0].account_id,
                finality: None,
            })
            .await?
            < accounts[0].balance - 10
    );
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[0].account_id,
                finality: Some(Finality::Final),
            })
            .await?,
        accounts[0].balance
    );
    Ok(())
}

/// A node restarted over an unfinalized genesis that finalized while it was down replays it
/// from the finalized history before `Ready`, keeping the block above it unfinalized.
#[test]
async fn a_stored_unfinalized_genesis_finalizes_on_restart() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    {
        let executor = start(&config, &store, &channel).await?;
        feed(
            &executor,
            [
                ready(channel_id),
                view_update(
                    channel_id,
                    ViewChange::Extension(vec![
                        view_entry(&genesis, MsgId::root()),
                        view_entry(&second, mock_msg_of(&genesis)),
                    ]),
                ),
            ],
        )
        .await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
    }
    assert_eq!(final_height(&store), None);
    let head_state = stored_head_state(&store.values());

    let executor = start(&config, &store, &channel).await?;
    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 4)]),
    )
    .await?;
    assert_eq!(stored_ids(&store), [1, 2]);
    assert_eq!(final_height(&store), Some(1));
    assert_eq!(stored_view(&store), [mock_msg_of(&second)]);
    assert!(
        stored_head_state(&store.values()) == head_state,
        "finalizing the genesis does not change the head state"
    );
    assert_eq!(
        stored_anchor(&store).map(|anchor| anchor.block_id),
        Some(1),
        "the anchor moves to the finalized genesis"
    );

    executor.ask(ready(channel_id)).await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 2, .. }),
        "{online:?}"
    );
    Ok(())
}

/// An unfinalized first block that does not apply as genesis leaves the node waiting, and is
/// fatal once it finalizes, as a finalized one always was.
#[test]
async fn an_unfinalized_genesis_that_does_not_apply_is_fatal_once_final() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let orphan = block_at(6, genesis().header.hash, 0);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&orphan)),
        ..CannedChannel::absent()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    feed(
        &executor,
        [
            ready(channel_id),
            view_update(
                channel_id,
                ViewChange::Extension(vec![view_entry(&orphan, MsgId::root())]),
            ),
        ],
    )
    .await?;
    let waiting = executor.ask(GetStatus).await?;
    assert!(
        matches!(waiting, ExecutorStatus::Bootstrapping { .. }),
        "{waiting:?}"
    );

    let finalized = ChannelEvent {
        channel_id,
        event: ChannelEventKind::Update(Box::new(ChannelUpdate {
            lib_slot: Slot::from(6),
            finalized: vec![ChannelEntry {
                final_slot: Some(6),
                final_index: Some(0),
                pinned_notes: std::collections::BTreeSet::new(),
                ..view_entry(&orphan, MsgId::root())
            }],
            ..empty_channel_update()
        })),
    };
    let err = executor
        .ask(finalized)
        .await
        .expect_err("a first finalized block that does not apply is fatal");
    assert!(
        format!("{err:?}").contains("Failed to reconstruct block 6"),
        "{err:?}"
    );
    Ok(())
}

/// A node holding a finalized block goes online at `Ready`, before any unfinalized block arrives.
#[test]
async fn a_chain_with_finalized_blocks_goes_online_at_ready() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let second = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&second)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 4)]),
    )
    .await?;
    assert_eq!(stored_view(&store), [], "nothing is unfinalized");
    executor.ask(ready(channel_id)).await?;
    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 1, .. }),
        "{online:?}"
    );
    assert_eq!(channel.lock().publisher_inits, 1);
    assert_eq!(stored_ids(&store), [1]);

    executor
        .ask(view_update(
            channel_id,
            ViewChange::Extension(vec![view_entry(&second, mock_msg_of(&genesis))]),
        ))
        .await?;
    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
    assert_eq!(channel.lock().publisher_inits, 1);
    Ok(())
}

/// Unfinalized entries without a block give no genesis, so the node waits for one to appear.
#[test]
async fn unfinalized_entries_without_blocks_keep_the_node_waiting() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(5)),
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::absent()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    feed(
        &executor,
        [
            ready(channel_id),
            view_update(
                channel_id,
                ViewChange::Extension(vec![ChannelEntry {
                    block: None,
                    ..view_entry(&genesis, MsgId::root())
                }]),
            ),
            view_update(channel_id, ViewChange::Extension(Vec::new())),
        ],
    )
    .await?;
    let bootstrapping = executor.ask(GetStatus).await?;
    assert!(
        matches!(bootstrapping, ExecutorStatus::Bootstrapping { .. }),
        "{bootstrapping:?}"
    );
    Ok(())
}

/// Bootstrapping records the finalized deposits the replayed updates carry.
#[test]
async fn bootstrapping_records_replayed_deposits() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let channel = CannedChannel {
        tip_slot: Some(Slot::from(10)),
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::absent()
    }
    .share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    for mut update in finalized_updates(channel_id, [finalized_at(&genesis, 10)]) {
        if let ChannelEventKind::Update(channel_update) = &mut update.event {
            channel_update
                .deposits
                .push((L1Order { slot: 0, index: 0 }, deposit([1; 32])));
        }
        executor.ask(update).await?;
    }
    assert!(matches!(
        executor.ask(GetStatus).await?,
        ExecutorStatus::Bootstrapping { .. }
    ));

    let recorded: Vec<[u8; 32]> = stored_pending_deposits(&store.values())
        .iter()
        .map(|record| record.deposit_op_id.0)
        .collect();
    assert_eq!(recorded, [[1; 32]]);
    Ok(())
}

#[test]
async fn a_restart_restores_the_state_from_storage() -> Result<()> {
    let (config, _home) = sequencer_config();
    let accounts = initial_public_user_accounts();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();
    let balance_to_move = 13;

    // A block moving `balance_to_move` from account 0 to account 1 is stored before the restart.
    let zone = {
        let executor = start(&config, &store, &channel).await?;
        let zone = executor.ask(GetZoneId).await?;
        let tx = transfer(&executor, 0, balance_to_move).await?;
        executor
            .ask(Transaction {
                transaction: tx.clone(),
                origin: TransactionOrigin::User,
            })
            .await?;
        executor.ask(ProduceBlock).await?;
        assert_carries(stored_blocks(&store.values()).last().unwrap(), &[tx]);
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
        zone
    };

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, &stored_blocks(&store.values())).await?;
    assert_eq!(executor.ask(GetZoneId).await?, zone);
    assert_ne!(&zone, config.bedrock_config.channel_id.as_ref());

    // The recipient gained exactly the transfer; the sender also paid a real fee.
    assert!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[0].account_id,
                finality: None,
            })
            .await?
            < accounts[0].balance - balance_to_move
    );
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: accounts[1].account_id,
                finality: None,
            })
            .await?,
        accounts[1].balance + balance_to_move
    );
    Ok(())
}

#[test]
async fn a_block_produced_after_a_restart_chains_on_the_stored_tip() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    {
        let executor = start(&config, &store, &channel).await?;
        executor
            .ask(Transaction {
                transaction: transfer(&executor, 0, 100).await?,
                origin: TransactionOrigin::User,
            })
            .await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
    }
    let expected_prev_meta = stored_tip(&store.values()).expect("block 2 is stored");

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, &stored_blocks(&store.values())).await?;

    let tx = transfer(&executor, 1, 50).await?;
    executor
        .ask(Transaction {
            transaction: tx.clone(),
            origin: TransactionOrigin::User,
        })
        .await?;
    executor.ask(ProduceBlock).await?;

    let new_block = stored_blocks(&store.values())
        .pop()
        .expect("block 3 is stored");
    assert_eq!(new_block.header.block_id, 3);
    assert_eq!(
        new_block.header.prev_block_hash, expected_prev_meta.hash,
        "the new block must chain on the stored tip"
    );
    assert_carries(&new_block, &[tx]);
    Ok(())
}

/// A stop after a publish but before its block is stored leaves zone-sdk holding the block as
/// pending, refusing any other block on its parent. A restart must recover the block so production
/// chains on it.
#[test]
async fn a_restart_recovers_a_published_block_the_store_lost() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();
    let recipient = initial_public_user_accounts()[1].clone();
    let balance_to_move = 10;

    let store_before_publish = {
        let executor = start(&config, &store, &channel).await?;
        let store_before_publish = store.lock().clone();
        executor
            .ask(Transaction {
                transaction: transfer(&executor, 0, balance_to_move).await?,
                origin: TransactionOrigin::User,
            })
            .await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
        store_before_publish
    };
    let [genesis, block2] = <[Block; 2]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and block 2 are stored");
    *store.lock() = store_before_publish;
    channel.lock().pending_blocks = vec![pending(
        Some(&block2),
        mock_msg_of(&block2),
        mock_msg_of(&genesis),
        Some(own_key(&config)),
    )];

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;
    assert_eq!(stored_ids(&store), [1, 2], "block 2 must be recovered");
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: recipient.account_id,
                finality: None,
            })
            .await?,
        recipient.balance + balance_to_move,
        "the recovered block's transfer must apply"
    );

    executor.ask(ProduceBlock).await?;
    let block3 = stored_blocks(&store.values())
        .pop()
        .expect("block 3 is stored");
    assert_eq!(block3.header.block_id, 3);
    assert_eq!(
        block3.header.prev_block_hash, block2.header.hash,
        "block 3 must chain on the recovered block"
    );
    Ok(())
}

#[test]
async fn a_restart_recovers_pending_blocks_handed_child_first() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    let store_before_publish = {
        let executor = start(&config, &store, &channel).await?;
        let store_before_publish = store.lock().clone();
        executor.ask(ProduceBlock).await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
        store_before_publish
    };
    let [genesis, block2, block3] = <[Block; 3]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and blocks 2 and 3 are stored");
    *store.lock() = store_before_publish;
    let key = Some(own_key(&config));
    channel.lock().pending_blocks = vec![
        pending(
            Some(&block3),
            mock_msg_of(&block3),
            mock_msg_of(&block2),
            key,
        ),
        pending(
            Some(&block2),
            mock_msg_of(&block2),
            mock_msg_of(&genesis),
            key,
        ),
    ];

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;
    assert_eq!(
        stored_ids(&store),
        [1, 2, 3],
        "blocks 2 and 3 must be recovered"
    );

    executor.ask(ProduceBlock).await?;
    let block4 = stored_blocks(&store.values())
        .pop()
        .expect("block 4 is stored");
    assert_eq!(block4.header.block_id, 4);
    assert_eq!(block4.header.prev_block_hash, block3.header.hash);
    Ok(())
}

#[test]
async fn a_restart_walks_through_foreign_entries() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    let store_before_publish = {
        let executor = start(&config, &store, &channel).await?;
        let store_before_publish = store.lock().clone();
        executor.ask(ProduceBlock).await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
        store_before_publish
    };
    let [genesis, block2, block3] = <[Block; 3]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and blocks 2 and 3 are stored");
    *store.lock() = store_before_publish;
    let peer = Some(Ed25519Key::from_bytes(&[9; 32]).public_key());
    let missed_turn = MsgId::from([7; 32]);
    channel.lock().pending_blocks = vec![
        pending(
            Some(&block3),
            mock_msg_of(&block3),
            mock_msg_of(&block2),
            Some(own_key(&config)),
        ),
        pending(None, missed_turn, mock_msg_of(&genesis), peer),
        pending(Some(&block2), mock_msg_of(&block2), missed_turn, peer),
    ];

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;
    assert_eq!(
        stored_ids(&store),
        [1, 2, 3],
        "blocks 2 and 3 must be recovered"
    );

    executor.ask(ProduceBlock).await?;
    let block4 = stored_blocks(&store.values())
        .pop()
        .expect("block 4 is stored");
    assert_eq!(block4.header.block_id, 4);
    assert_eq!(block4.header.prev_block_hash, block3.header.hash);
    Ok(())
}

#[test]
async fn a_restart_keeps_a_pending_block_the_store_holds() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    {
        let executor = start(&config, &store, &channel).await?;
        executor.ask(ProduceBlock).await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
    }
    let [genesis, block2] = <[Block; 2]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and block 2 are stored");
    channel.lock().pending_blocks = vec![pending(
        Some(&block2),
        mock_msg_of(&block2),
        mock_msg_of(&genesis),
        Some(own_key(&config)),
    )];

    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;
    executor.ask(ProduceBlock).await?;

    assert_eq!(stored_ids(&store), [1, 2, 3]);
    assert_eq!(
        stored_block(&store.values(), 3)
            .expect("block 3 is stored")
            .header
            .prev_block_hash,
        block2.header.hash,
        "block 3 must chain on the pending block"
    );
    Ok(())
}

/// A pin on an entry we published ourselves at startup must still produce,
/// even while the channel read is too old to show it.
#[test]
async fn the_pin_the_genesis_publish_leaves_survives_a_lagging_channel_read() -> Result<()> {
    let (config, _home) = sequencer_config();
    // No channel yet, so startup creates it with our genesis.
    let channel = CannedChannel::absent().share();
    let store = SharedStore::default();
    let executor = start(&config, &store, &channel).await?;

    // The read does not show our genesis yet.
    channel.serve(CannedChannel {
        tip: Some(mock_msg_of(&stored_blocks(&store.values())[0])),
        stale_tip_read: Some(MsgId::from([42_u8; 32])),
        ..CannedChannel::absent()
    });
    executor.ask(ProduceBlock).await?;

    assert_eq!(
        stored_ids(&store),
        [1, 2],
        "the first turn must produce, pinned on what the genesis publish left"
    );
    Ok(())
}

#[test]
async fn a_restart_restores_the_head_tier_and_recovers_from_an_orphan() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    // Produce block 2 (a user transfer), then stop before it finalizes.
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
    let [genesis, block2] = <[Block; 2]>::try_from(stored_blocks(&store.values()))
        .expect("genesis and block 2 are stored");

    // Only genesis is on the channel, so block 2 must come back as *head*, not
    // final — the L1 can still orphan it.
    channel.serve(CannedChannel {
        tip: Some(mock_msg_of(&genesis)),
        ..CannedChannel::empty()
    });
    let executor = start(&config, &store, &channel).await?;
    replay(&config, &executor, std::slice::from_ref(&genesis)).await?;
    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));

    // The L1 orphans block 2 and adopts a competing empty block 2'.
    let block2_prime =
        common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let block2_prime_msg = mock_msg_of(&block2_prime);
    channel.serve(CannedChannel {
        tip: Some(block2_prime_msg),
        ..CannedChannel::empty()
    });
    executor
        .ask(ChannelEvent {
            channel_id: config.bedrock_config.channel_id,
            event: ChannelEventKind::Update(Box::new(ChannelUpdate {
                view: ViewChange::Conflict {
                    canonical: vec![entry(&block2_prime, &genesis)],
                    orphaned: vec![entry(&block2, &genesis)],
                },
                ..empty_channel_update()
            })),
        })
        .await?;

    // The head reorged onto 2': transfer reverted, store overwritten, and the
    // orphaned user tx returned to the mempool.
    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
    assert_eq!(
        executor
            .ask(GetAccountBalance {
                account_id: initial_public_user_accounts()[0].account_id,
                finality: None,
            })
            .await?,
        initial_public_user_accounts()[0].balance,
        "the orphaned transfer must be reverted"
    );
    assert_eq!(
        stored_block(&store.values(), 2)
            .expect("block 2 is stored")
            .header
            .hash,
        block2_prime.header.hash,
        "block 2' replaces block 2 in the store"
    );
    executor.ask(ProduceBlock).await?;
    let block3 = stored_blocks(&store.values())
        .pop()
        .expect("block 3 is stored");
    assert_eq!(block3.header.prev_block_hash, block2_prime.header.hash);
    assert_carries(&block3, &[tx]);

    Ok(())
}

#[test]
async fn a_restart_reanchors_on_the_persisted_final_snapshot() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel::absent().share();

    // Produce block 2 and follow its finalization, which persists the final
    // snapshot; then stop.
    {
        let executor = start(&config, &store, &channel).await?;
        executor
            .ask(Transaction {
                transaction: transfer(&executor, 0, 10).await?,
                origin: TransactionOrigin::User,
            })
            .await?;
        executor.ask(ProduceBlock).await?;
        let block2 = stored_blocks(&store.values())
            .pop()
            .expect("block 2 is stored");
        executor
            .ask(ChannelEvent {
                channel_id: config.bedrock_config.channel_id,
                event: ChannelEventKind::Update(Box::new(ChannelUpdate {
                    finalized: vec![entry(&block2, &stored_blocks(&store.values())[0])],
                    ..empty_channel_update()
                })),
            })
            .await?;
        executor.stop_gracefully().await?;
        executor.wait_for_shutdown().await;
    }
    assert_eq!(
        stored_final_snapshot(&store.values()).map(|(_, meta)| meta.id),
        Some(2),
        "block 2's finalization is persisted"
    );

    // Restart: the final tier re-anchors on the snapshot, so block 2 is final
    // and an orphan report can no longer revert it.
    let executor = start(&config, &store, &channel).await?;
    let blocks = stored_blocks(&store.values());
    replay(&config, &executor, &blocks).await?;
    executor
        .ask(channel_event(
            config.bedrock_config.channel_id,
            ChannelEventKind::Update(Box::new(ChannelUpdate {
                view: ViewChange::Conflict {
                    canonical: Vec::new(),
                    orphaned: vec![entry(&blocks[1], &blocks[0])],
                },
                ..empty_channel_update()
            })),
        ))
        .await?;

    assert_eq!(executor.ask(GetLastBlockId).await?, Some(2));
    assert_eq!(
        stored_block(&store.values(), 2)
            .expect("block 2 is stored")
            .header
            .hash,
        blocks[1].header.hash,
        "a finalized block stays stored"
    );
    Ok(())
}

/// The scheduler ticks from startup on, so a turn while bootstrapping is skipped rather than
/// stopping the actor.
#[test]
async fn a_production_turn_while_bootstrapping_does_not_stop_the_actor() -> Result<()> {
    let (config, _home) = sequencer_config();
    let store = SharedStore::default();
    let channel = CannedChannel {
        tip: Some(MsgId::from([7_u8; 32])),
        ..CannedChannel::empty()
    }
    .share();
    let executor = start(&config, &store, &channel).await?;

    executor.ask(ProduceBlock).await?;

    assert!(executor.is_alive(), "the actor must survive the turn");
    assert!(stored_ids(&store).is_empty(), "nothing is produced");
    Ok(())
}

/// A node that is not ready yet fails the first channel read, which must not fail the start.
#[test]
async fn a_failed_channel_read_at_startup_is_retried() -> Result<()> {
    let (config, _home) = sequencer_config();
    let genesis = genesis();
    let channel = CannedChannel {
        tip: Some(mock_msg_of(&genesis)),
        failed_tip_slot_reads: 1,
        ..CannedChannel::empty()
    }
    .share();

    let executor = start(&config, &SharedStore::default(), &channel).await?;

    let status = executor.ask(GetStatus).await?;
    assert!(
        matches!(status, ExecutorStatus::Bootstrapping { .. }),
        "{status:?}"
    );
    assert_eq!(channel.lock().failed_tip_slot_reads, 0);
    Ok(())
}

/// A bootstrapping executor reports the slot it replays up to and the one it completes at, and
/// goes on to report itself online.
#[test]
async fn the_status_follows_bootstrapping_to_online() -> Result<()> {
    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let genesis = genesis();
    let channel = CannedChannel {
        tip: Some(mock_msg_of(&genesis)),
        lib_slot: Some(Slot::from(5)),
        ..CannedChannel::empty()
    }
    .share();
    let executor = start(&config, &SharedStore::default(), &channel).await?;

    let bootstrapping = executor.ask(GetStatus).await?;
    assert!(
        matches!(
            bootstrapping,
            ExecutorStatus::Bootstrapping {
                target: Some(target),
                replayed_up_to: None,
                height: None,
            } if target == Slot::from(5)
        ),
        "{bootstrapping:?}"
    );

    feed(
        &executor,
        finalized_updates(channel_id, [finalized_at(&genesis, 0)]),
    )
    .await?;
    let catching = executor.ask(GetStatus).await?;
    assert!(
        matches!(
            catching,
            ExecutorStatus::Bootstrapping {
                target: Some(target),
                replayed_up_to: Some(replayed_up_to),
                height: Some(1),
            } if target == Slot::from(5) && replayed_up_to == Slot::from(0)
        ),
        "{catching:?}"
    );

    executor.ask(ready(channel_id)).await?;

    let online = executor.ask(GetStatus).await?;
    assert!(
        matches!(online, ExecutorStatus::Online { height: 1, .. }),
        "{online:?}"
    );
    Ok(())
}
