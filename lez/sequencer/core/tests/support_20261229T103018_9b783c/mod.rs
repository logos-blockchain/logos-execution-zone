//! Shared harness for the 20261229T103018-9b783c proofs: a solo sequencer over a
//! real store and a canned Bedrock channel, built through the public API only
//! (mirrors `start_sequencer_on` in `src/tests.rs`).
#![allow(dead_code, clippy::all, clippy::pedantic, clippy::nursery, clippy::restriction)]

use std::{sync::Arc, time::Duration};

use chain_state::ChainState;
use common::{
    HashType,
    block::Block,
    transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation},
};
use kameo::{actor::Spawn as _, actor::ActorRef, supervision::RestartPolicy};
use kameo_actors::{DeliveryStrategy, pubsub::PubSub};
use lee::{AccountId, test_utils::TestSigner};
use lee_core::GENESIS_BLOCK_ID;
use logos_blockchain_zone_sdk::{
    Slot,
    core::mantle::ops::channel::{ChannelId, MsgId},
};
use mempool::{MemPool, MemPoolHandle};
use sequencer_bedrock_actor::{
    mock::{CannedChannel, MockBedrockActor, mock_msg_of},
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
    protocol::{AtomicUpdate, GetBlock, GetFinalSnapshot, GetFirstBlockId},
};
use sharding_pool_actor::{RestartConfig, ShardingPoolActor};

pub type Core = SequencerCore<StorageActor, MockBedrockActor>;

pub struct Harness {
    pub sequencer: Core,
    pub mempool: MemPoolHandle<(TransactionOrigin, LeeTransaction)>,
    pub storage: ActorRef<StorageActor>,
    pub config: SequencerConfig,
    pub genesis: Block,
    _home: tempfile::TempDir,
}

pub fn config(home: &std::path::Path) -> SequencerConfig {
    SequencerConfig {
        home: home.to_path_buf(),
        max_num_tx_in_block: 10,
        mempool_max_size: 10000,
        mempool_max_per_account: config::default_mempool_max_per_account(),
        block_create_timeout: Duration::from_secs(1),
        bedrock_config: BedrockConfig {
            channel_id: ChannelId::from([0; 32]),
            node_url: "http://not-used-in-unit-tests".parse().unwrap(),
            auth: None,
            priority_fee_percent: config::default_priority_fee_percent(),
            stale_refund_slots: 0,
            backfill_batch_slots: config::default_backfill_batch_slots(),
        },
        retry_pending_blocks_timeout: Duration::from_secs(240),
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

pub fn empty_update() -> ChannelUpdate {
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

pub fn entry_of(block: &Block, parent: MsgId) -> chain_state::ChannelEntry {
    chain_state::ChannelEntry {
        msg: mock_msg_of(block),
        parent,
        block: Some(block.clone()),
        finally_absent_keys: Default::default(),
        final_slot: None,
    }
}

pub fn bootstrap_stake_account_id(config: &SequencerConfig) -> AccountId {
    TestSigner::from(
        &sequencer_core::load_or_create_stake_secret(
            &config.home.join("sequencer_stake_signing_key"),
        )
        .unwrap(),
    )
    .account_id()
}

pub async fn start() -> Harness {
    let home = tempfile::tempdir().unwrap();
    let config = config(home.path());
    let storage_ref = StorageActor::spawn(StorageActor::new(&config.db_path()).unwrap());

    let channel_signing_key = sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .unwrap();

    if storage_ref.ask(GetFirstBlockId).await.unwrap().is_none() {
        let key = sequencer_stake_core::SequencerKey::new(
            channel_signing_key.public_key().to_bytes(),
        )
        .unwrap();
        let spec = config.genesis_spec(Some(key)).unwrap();
        let (genesis, state, events) = sequencer_genesis::genesis_block_and_state(&spec);
        let id = genesis.header.block_id;
        storage_ref
            .ask(AtomicUpdate::from_block(genesis, Arc::new(state), vec![(id, events)]))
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
    let chain = ChainState::from_final(final_state, final_tip);

    let channel = CannedChannel::empty().share();
    let bedrock_pool_ref = ShardingPoolActor::spawn(ShardingPoolActor::new(
        RestartConfig {
            policy: RestartPolicy::Never,
            limit: 0,
            within: Duration::ZERO,
        },
        move |_channel_id| channel.mock(),
    ));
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
    let mut sequencer = SequencerCore::new(
        config.clone(),
        mempool,
        chain,
        MsgId::root(),
        channel_signing_key,
        storage_ref.clone(),
        bedrock_pool_ref,
        PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed)),
        slasher_ref,
        channel_signer,
    )
    .await
    .unwrap();

    let genesis = storage_ref
        .ask(GetBlock {
            block_id: GENESIS_BLOCK_ID,
        })
        .await
        .unwrap()
        .expect("genesis stored");
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&genesis, MsgId::root())]),
            ..empty_update()
        })
        .await;

    Harness {
        sequencer,
        mempool: mempool_handle,
        storage: storage_ref,
        config,
        genesis,
        _home: home,
    }
}

/// A peer block whose fee transaction settles `txs` against `state`.
pub fn settled_peer_block(
    state: &lee::V03State,
    id: u64,
    prev_hash: HashType,
    txs: Vec<LeeTransaction>,
    producer: AccountId,
) -> Block {
    let timestamp = id.saturating_mul(100);
    let (summary, payout, receipts) =
        chain_state::apply::derive_block_summary(state, &txs, id, timestamp)
            .expect("test transactions settle");
    let mut transactions = txs;
    transactions.push(LeeTransaction::Public(fee_invocation(
        summary,
        payout,
        FeePayee::Present(producer),
    )));
    transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
    common::block::HashableBlockData {
        block_id: id,
        prev_block_hash: prev_hash,
        timestamp,
        transactions,
        receipts,
    }
    .into_pending_block()
}
