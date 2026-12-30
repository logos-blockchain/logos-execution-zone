// Adapted from the core actor fixtures in src/tests.rs.
use chain_state::{ChainState, ChannelEntry};
use common::{block::Block, transaction::LeeTransaction};
use kameo::{actor::Spawn as _, supervision::RestartPolicy};
use kameo_actors::{DeliveryStrategy, pubsub::PubSub};
use logos_blockchain_zone_sdk::{
    Slot,
    core::mantle::ops::channel::{ChannelId, MsgId},
};
use mempool::{MemPool, MemPoolHandle};
use sequencer_bedrock_actor::{
    mock::{CannedChannel, MockBedrockActor, SharedChannel, mock_msg_of},
    protocol::{ChannelUpdate, ViewChange},
};
use sequencer_channel_signing_actor::ChannelSigningActor;
use sequencer_core::{
    SequencerCore, TransactionOrigin,
    config::{self, BedrockConfig, SequencerConfig},
};
use sequencer_slasher_actor::SlasherActor;
use sequencer_storage_actor::{
    StorageActor,
    protocol::{AtomicUpdate, GetBlock, GetChannelViewBytes, GetFinalSnapshot, GetFirstBlockId},
};
use sharding_pool_actor::{RestartConfig, ShardingPoolActor};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
fn test_bootstrap_sequencer_key(config: &SequencerConfig) -> sequencer_stake_core::SequencerKey {
    let bytes = sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .expect("Failed to load or create channel signing key")
    .public_key()
    .to_bytes();
    sequencer_stake_core::SequencerKey::new(bytes)
        .expect("a channel signing public key is a valid Ed25519 public key")
}
async fn start_sequencer_bare_on(
    bus: kameo::actor::ActorRef<PubSub<sequencer_core::StakeConfigUpdate>>,
    config: SequencerConfig,
    channel: SharedChannel,
) -> (
    SequencerCore<StorageActor, MockBedrockActor>,
    MemPoolHandle<(TransactionOrigin, LeeTransaction)>,
) {
    let storage = StorageActor::new(&config.db_path()).expect("Failed to open database");
    let storage_ref = StorageActor::spawn(storage);

    if storage_ref.ask(GetFirstBlockId).await.unwrap().is_none() {
        let genesis_spec = config
            .genesis_spec(Some(test_bootstrap_sequencer_key(&config)))
            .unwrap();
        let (genesis, genesis_state, genesis_events) =
            sequencer_genesis::genesis_block_and_state(&genesis_spec);
        let genesis_id = genesis.header.block_id;
        storage_ref
            .ask(AtomicUpdate::from_block(
                genesis,
                Arc::new(genesis_state),
                vec![(genesis_id, genesis_events)],
            ))
            .await
            .unwrap();
    }

    let (final_state, final_tip) = storage_ref
        .ask(GetFinalSnapshot)
        .await
        .unwrap()
        .map_or_else(
            || {
                (
                    sequencer_genesis::build_initial_state(
                        *config.bedrock_config.channel_id.as_ref(),
                    ),
                    None,
                )
            },
            |(state, meta)| (state, Some(chain_state::Tip::from(meta))),
        );
    let mut chain = ChainState::from_final(final_state, final_tip);
    // An undecodable view leaves the chain on the final tier, as it does the executor's.
    let _restored = storage_ref
        .ask(GetChannelViewBytes)
        .await
        .unwrap()
        .is_some_and(|view| chain.restore_view(&view).is_ok());

    let bedrock_pool_ref = ShardingPoolActor::spawn(ShardingPoolActor::new(
        RestartConfig {
            policy: RestartPolicy::Never,
            limit: 0,
            within: Duration::ZERO,
        },
        move |_channel_id| channel.mock(),
    ));
    let channel_signing_key = sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .unwrap();
    let mempool = MemPool::new(config.mempool_max_size);
    let mempool_handle = mempool.handle().clone();
    let slasher_ref = SlasherActor::spawn(
        SlasherActor::load(
            storage_ref.clone(),
            channel_signing_key.clone(),
            *config.bedrock_config.channel_id.as_ref(),
        )
        .await,
    );
    let channel_signer = ChannelSigningActor::spawn(ChannelSigningActor::new(
        channel_signing_key.clone(),
        config.bedrock_config.channel_id,
        sequencer_core::inscribed_block_deposits,
    ));

    let sequencer = SequencerCore::new(
        config,
        mempool,
        chain,
        MsgId::root(),
        channel_signing_key,
        storage_ref,
        bedrock_pool_ref,
        bus,
        slasher_ref,
        channel_signer,
    )
    .await
    .expect("Failed to start the sequencer");
    (sequencer, mempool_handle)
}

/// The stored block at `block_id`.
async fn block_at(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor>,
    block_id: u64,
) -> Option<Block> {
    sequencer
        .storage_ref()
        .ask(GetBlock { block_id })
        .await
        .expect("Failed to read a stored block")
}

/// A channel entry carrying `block`, under the id the canned channel gives it.
fn entry_of(block: &Block, parent: MsgId) -> ChannelEntry {
    ChannelEntry {
        msg: mock_msg_of(block),
        parent,
        block: Some(block.clone()),
        finally_absent_keys: BTreeSet::new(),
        final_slot: None,
    }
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
fn setup_sequencer_config() -> SequencerConfig {
    let tempdir = tempfile::tempdir().unwrap();
    let home = tempdir.path().to_path_buf();

    SequencerConfig {
        home,
        max_num_tx_in_block: 10,
        mempool_max_size: 10000,
        mempool_max_per_account: sequencer_core::config::default_mempool_max_per_account(),
        block_create_timeout: Duration::from_secs(1),
        bedrock_config: BedrockConfig {
            channel_id: ChannelId::from([0; 32]),
            node_url: "http://not-used-in-unit-tests".parse().unwrap(),
            auth: None,
            priority_fee_percent: config::default_priority_fee_percent(),
            stale_refund_slots: 0,
            backfill_batch_slots: config::default_backfill_batch_slots(),
        },
        retry_pending_blocks_timeout: Duration::from_mins(4),
        genesis: Some(config::GenesisConfig {
            channel_params: config::default_channel_params(),
            salt: [7; 32],
            actions: vec![],
        }),
        metrics_listen_address: None,
        gossip: None,
        channel_signing_key_file: None,
        funding_public_key: None,
        wait_for_channel: false,
    }
}
#[allow(dead_code)]
async fn setup() -> (SequencerCore<StorageActor, MockBedrockActor>, ChannelEntry) {
    let (mut core, _) = start_sequencer_bare_on(
        PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed)),
        setup_sequencer_config(),
        CannedChannel::empty().share(),
    )
    .await;
    let genesis = entry_of(&block_at(&core, 1).await.unwrap(), MsgId::root());
    core.on_channel_update(&ChannelUpdate {
        view: ViewChange::Extension(vec![genesis.clone()]),
        ..empty_channel_update()
    })
    .await;
    (core, genesis)
}
