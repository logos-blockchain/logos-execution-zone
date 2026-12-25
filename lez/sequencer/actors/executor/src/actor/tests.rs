use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use anyhow::{Context as _, Result};
use common::{
    HashType,
    block::{BedrockStatus, Block, BlockBody, BlockHeader, BlockMeta},
    transaction::{LeeTransaction, clock_invocation},
};
use kameo::{
    actor::{ActorRef, Spawn as _},
    error::SendError,
    supervision::RestartPolicy,
};
use kameo_actors::{DeliveryStrategy, pubsub::PubSub};
use lee::{
    Account, AccountId, Actor, PublicTransaction,
    public_transaction::{Message, WitnessSet},
    signature::PublicAccountSecret,
    test_utils::{TestSigner, witness_for},
};
use lee_core::native_token::Message as NativeMessage;
use sequencer_bedrock_actor::{
    mock::{MockBedrockActor, SharedChannel, mock_msg_of},
    protocol::{
        ChannelEntry, ChannelEvent, ChannelEventKind, ChannelUpdate, Ed25519PublicKey, FollowStart,
        PublishOutcome, Slot, ViewChange,
    },
};
use sequencer_channel_signing_actor::ChannelSigningActor;
use sequencer_core::{
    MsgId,
    config::{BedrockConfig, SequencerConfig},
    storage::{
        CoreStorage,
        blocks::{AccountBlockRecord, BlockRecord},
    },
};
use sequencer_slasher_actor::{SlasherActor, storage::SlasherStorage};
use sequencer_stake_core::{SequencerEntry, SequencerKey};
use sequencer_storage_actor::{
    encoding::BigEndian,
    mock::{MockStorageActor, SharedStore},
};
use sharding_pool_actor::{RestartConfig, ShardingPoolActor, protocol::Reset};
use tempfile::TempDir;
use tokio::{sync::mpsc, test, time::timeout};

use crate::{
    ExecutorActor,
    actor::{Args, state::State},
    protocol::{self, ChannelId, TransactionOrigin},
};

mod account_transactions;
mod reconstruction;
mod startup;
pub(super) mod stored_chain;

type MockExecutor =
    ExecutorActor<MockStorageActor, MockBedrockActor, SlasherActor<MockStorageActor>>;

/// Restarts the executor it supervises, as the service does.
#[derive(kameo::Actor)]
struct Supervisor;

/// A finalized channel entry, as the Bedrock actor reports it.
#[derive(Clone)]
pub(super) struct Finalized {
    pub msg: MsgId,
    pub block: Option<Block>,
    pub slot: u64,
    /// The key that signed the inscription.
    pub signer: Option<Ed25519PublicKey>,
    /// Whether an entry without a block carried a payload, unlike an empty one.
    pub junk: bool,
}

impl Finalized {
    /// Signed by `signer`.
    pub(super) fn signed(self, signer: Ed25519PublicKey) -> Self {
        Self {
            signer: Some(signer),
            ..self
        }
    }
}

pub(super) fn sequencer_config() -> (SequencerConfig, TempDir) {
    let home = TempDir::new().expect("Failed to create temporary home directory");
    let config = SequencerConfig {
        home: home.path().to_path_buf(),
        max_num_tx_in_block: 10,
        mempool_max_size: 10,
        mempool_max_per_account: sequencer_core::config::default_mempool_max_per_account(),
        mempool_ttl: sequencer_core::config::default_mempool_ttl(),
        mempool_eviction_bump_percent:
            sequencer_core::config::default_mempool_eviction_bump_percent(),
        block_create_timeout: std::time::Duration::from_secs(5),
        retry_pending_blocks_timeout: std::time::Duration::from_secs(5),
        bedrock_config: BedrockConfig {
            channel_id: [0; 32].into(),
            node_url: "http://not-used".parse().expect("Failed to parse URL"),
            auth: None,
            priority_fee_percent: sequencer_core::config::default_priority_fee_percent(),
            stale_refund_slots: 0,
            backfill_batch_slots: sequencer_core::config::default_backfill_batch_slots(),
        },
        genesis: Some(sequencer_core::config::GenesisConfig {
            channel_params: sequencer_core::config::default_channel_params(),
            salt: Some([7; 32]),
            actions: sequencer_genesis::test_account_supplies(),
        }),
        metrics_listen_address: None,
        gossip: None,
        channel_signing_key_file: None,
        funding_public_key: None,
        wait_for_channel: false,
        insecure_dev_proofs: false,
    };
    std::fs::write(
        config
            .home
            .join(sequencer_core::BEDROCK_FUNDING_PUBLIC_KEY_FILE),
        "00".repeat(32),
    )
    .expect("Failed to seed the Bedrock funding public key");

    (config, home)
}

fn test_transaction() -> LeeTransaction {
    let signer2 = TestSigner::from(&PublicAccountSecret::new_os_random());
    let acc2 = signer2.account_id();

    // Fees are self-pay: the payer must be a funded test account that
    // signs the transaction in the ordinary witness set, so it leads the
    // account list and signs alongside the other party.
    let accounts = testnet_initial_state::initial_pub_accounts_private_keys();
    let payer = accounts[0].account_id;
    let payer_signer = TestSigner::from(&accounts[0].secret);

    let nonces = BTreeMap::from([(payer, 0_u128.into()), (acc2, 0_u128.into())]);
    let message = Message::try_new_with_fees(
        Actor::native_balance(payer),
        lee::test_utils::signed_by(
            vec![Actor::native_balance(payer), Actor::native_balance(acc2)],
            nonces.keys().copied(),
        ),
        nonces,
        transfer_to(acc2),
        common::test_utils::test_fee_declaration(payer),
    )
    .unwrap();

    let witness_set = witness_for(&message, &[&payer_signer, &signer2]);
    PublicTransaction::new(message, witness_set).into()
}

fn transfer_to(recipient: AccountId) -> NativeMessage {
    NativeMessage::Transfer {
        to: recipient,
        amount: 1337,
    }
}

/// `tx` with the last signature byte of its first witness entry changed: a signature that does not
/// verify.
fn with_a_bad_signature(tx: LeeTransaction) -> LeeTransaction {
    let LeeTransaction::Public(tx) = tx else {
        unreachable!("the test transactions are public");
    };
    let message = tx.message().clone();
    let mut entries = tx.witness_set().clone().into_raw_parts();
    let auth_data = &mut entries[0].auth_data;
    let last_signature_byte = auth_data
        .len()
        .checked_sub(33)
        .expect("an entry ends with a signature and a 32-byte key");
    auth_data[last_signature_byte] ^= 1;
    PublicTransaction::new(message, WitnessSet::from_raw_parts(entries)).into()
}

/// A self-paid transfer from the first test account at `nonce`.
fn transfer_from_payer_at(nonce: u128, max_fee: u128) -> LeeTransaction {
    let accounts = testnet_initial_state::initial_pub_accounts_private_keys();
    let payer = accounts[0].account_id;
    let payer_signer = TestSigner::from(&accounts[0].secret);
    let recipient = accounts[1].account_id;
    let message = Message::try_new_with_fees(
        Actor::native_balance(payer),
        lee::test_utils::signed_by(
            vec![
                Actor::native_balance(payer),
                Actor::native_balance(recipient),
            ],
            [payer],
        ),
        BTreeMap::from([(payer, nonce.into())]),
        transfer_to(recipient),
        lee::FeeDeclaration::new(payer, 2_000_000, 0, max_fee),
    )
    .unwrap();
    let witness_set = witness_for(&message, &[&payer_signer]);
    PublicTransaction::new(message, witness_set).into()
}

async fn spawn_executor_on_empty_genesis() -> Result<(ActorRef<MockExecutor>, TempDir)> {
    spawn_executor_with(|config| config).await
}

async fn spawn_executor_with(
    configure: impl FnOnce(SequencerConfig) -> SequencerConfig,
) -> Result<(kameo::actor::ActorRef<MockExecutor>, TempDir)> {
    let (config, home) = sequencer_config();
    let config = configure(config);
    let storage_ref = MockStorageActor::spawn(prepare_mock_storage_with_empty_genesis());
    let executor = spawn_on_genesis(
        config,
        storage_ref,
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;
    Ok((executor, home))
}

async fn submit(
    executor: &kameo::actor::ActorRef<MockExecutor>,
    transaction: LeeTransaction,
) -> std::result::Result<(), Option<crate::error::Error>> {
    executor
        .ask(protocol::Transaction {
            transaction,
            origin: TransactionOrigin::User,
        })
        .await
        .map_err(SendError::err)
}

/// A Bedrock whose channel holds only [`empty_genesis`], with this node on turn.
fn prepare_mock_bedrock_on_genesis(_channel_id: &ChannelId) -> MockBedrockActor {
    let mut mock_bedrock = MockBedrockActor::default();
    mock_bedrock
        .expect_handle_follow_channel()
        .returning(|_msg, _ctx| Ok(follow_start()));
    mock_bedrock
        .expect_handle_get_channel_tip_slot()
        .returning(|_msg, _ctx| Ok(Some(Slot::from(0))));
    mock_bedrock
        .expect_handle_get_channel_tip_message_id()
        .returning(|_msg, _ctx| Ok(Some(mock_msg_of(&empty_genesis()))));
    mock_bedrock
        .expect_handle_initialize_channel_publisher()
        .returning(|_msg, _ctx| Ok(Vec::new()));
    mock_bedrock
        .expect_handle_check_is_our_turn()
        .returning(|_msg, _ctx| Ok(true));
    mock_bedrock
}

/// A genesis block carrying no transactions.
fn empty_genesis() -> Block {
    Block {
        header: BlockHeader {
            block_id: 1,
            prev_block_hash: HashType::default(),
            hash: HashType::default(),
            timestamp: 0,
        },
        body: BlockBody {
            transactions: vec![],
            receipts: Vec::new(),
        },
        bedrock_status: BedrockStatus::Pending,
    }
}

/// A config whose home already holds a known channel signing key, so the stake
/// config can name this node before the sequencer ever reads the key.
fn staked_sequencer_config() -> (SequencerConfig, TempDir, SequencerKey) {
    const CHANNEL_SIGNING_KEY: [u8; 32] = [0x5e; 32];

    let (config, home) = sequencer_config();
    std::fs::write(
        config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
        CHANNEL_SIGNING_KEY,
    )
    .expect("Failed to seed the channel signing key");
    let sequencer_key = SequencerKey::new(
        sequencer_core::load_or_create_signing_key(
            &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
        )
        .expect("the seeded key loads")
        .public_key()
        .to_bytes(),
    )
    .expect("the seeded key is a valid Ed25519 public key");

    (config, home, sequencer_key)
}

/// The stake config naming `sequencer_key` as a staked sequencer, which block
/// production needs to find itself in before it will build anything.
fn stake_entries(sequencer_key: SequencerKey) -> BTreeMap<SequencerKey, SequencerEntry> {
    [(
        sequencer_key,
        SequencerEntry {
            serial: 0,
            account_id: testnet_initial_state::initial_public_user_accounts()[0].account_id,
            total_staked: 1,
            pending_unstake: None,
        },
    )]
    .into()
}

fn prepare_mock_storage_with_empty_genesis() -> MockStorageActor {
    prepare_mock_storage_with_stake(BTreeMap::new())
}

fn prepare_mock_storage_with_stake(
    entries: BTreeMap<SequencerKey, SequencerEntry>,
) -> MockStorageActor {
    let genesis_block = empty_genesis();
    let genesis_block_meta = BlockMeta::from(&genesis_block);
    // The genesis state with the test accounts funded, so programs are loaded and a transaction
    // can actually settle; only the stake config is layered on, to name this node.
    let mut state = testnet_initial_state::test_initial_state().with_public_accounts([(
        system_accounts::sequencer_stake_config_account_id(),
        Account::default().with_actor_state(
            programs::sequencer_stake_account_id(),
            sequencer_stake_core::SequencerStakeConfig {
                next_serial: 0,
                channel_params: Some(sequencer_stake_core::ChannelParams {
                    minimum_sequencer_stake: 0,
                    posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
                    posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
                    max_block_size: system_accounts::DEFAULT_MAX_BLOCK_SIZE,
                    finality_depth: system_accounts::DEFAULT_FINALITY_DEPTH,
                }),
                channel_id: Some([0xC1; 32]),
                salt: [0; 32],
                entries,
                params_votes: BTreeMap::new(),
                slashed: std::collections::BTreeSet::new(),
            }
            .to_bytes()
            .into(),
        ),
    )]);
    state
        .transition_from_public_transaction(
            &clock_invocation(genesis_block_meta.id, 0),
            genesis_block_meta.id,
            0,
        )
        .expect("the genesis clock tick applies");

    let mock_storage = MockStorageActor::new();

    stored_chain::store_block(mock_storage.values(), genesis_block);
    stored_chain::store_head_state(mock_storage.values(), state.clone());
    stored_chain::store_final_snapshot(mock_storage.values(), state, genesis_block_meta);

    mock_storage
}

pub(super) fn spawn_bedrock_pool(
    ctr: impl Fn(&ChannelId) -> MockBedrockActor + Send + Sync + 'static,
) -> ActorRef<ShardingPoolActor<MockBedrockActor, ChannelId>> {
    ShardingPoolActor::spawn(ShardingPoolActor::new(
        RestartConfig {
            policy: RestartPolicy::Never,
            limit: 0,
            within: Duration::ZERO,
        },
        move |channel_id| ctr(&channel_id),
    ))
}

/// What an executor over `storage_ref` starts from, against `bedrock_pool_ref`.
pub(super) async fn executor_args<S: CoreStorage + SlasherStorage>(
    config: SequencerConfig,
    storage_ref: ActorRef<S>,
    bedrock_pool_ref: ActorRef<ShardingPoolActor<MockBedrockActor, ChannelId>>,
) -> Args<S, MockBedrockActor, SlasherActor<S>> {
    let channel_signing_key = sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .expect("Failed to load or create channel signing key");

    let slasher_ref = spawn_slasher(&config, &storage_ref, &channel_signing_key).await;
    let channel_signer_ref = spawn_channel_signer(&config, &channel_signing_key);

    Args {
        config,
        channel_signing_key,
        storage_ref,
        bedrock_pool_ref,
        stake_config_pubsub_ref: PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed)),
        mempool_dropped_pubsub_ref: PubSub::spawn(PubSub::new(DeliveryStrategy::BestEffort)),
        slasher_ref,
        channel_signer_ref,
    }
}

/// Spawns an executor over `storage_ref` and waits until it has started.
pub(super) async fn spawn_executor<S: CoreStorage + SlasherStorage>(
    config: SequencerConfig,
    storage_ref: ActorRef<S>,
    bedrock_pool_ref: ActorRef<ShardingPoolActor<MockBedrockActor, ChannelId>>,
) -> Result<ActorRef<ExecutorActor<S, MockBedrockActor, SlasherActor<S>>>> {
    let executor =
        ExecutorActor::spawn(Box::pin(executor_args(config, storage_ref, bedrock_pool_ref)).await);
    executor
        .wait_for_startup_with_result(|res| {
            res.map_err(|err| anyhow::anyhow!("Executor failed to start: {err:?}"))
        })
        .await?;
    Ok(executor)
}

/// A slasher over `storage_ref`, its committee empty until the executor hands it one.
async fn spawn_slasher<S: CoreStorage + SlasherStorage>(
    config: &SequencerConfig,
    storage_ref: &ActorRef<S>,
    channel_signing_key: &sequencer_bedrock_actor::protocol::Ed25519Key,
) -> ActorRef<SlasherActor<S>> {
    SlasherActor::spawn(
        SlasherActor::load(
            storage_ref.clone(),
            channel_signing_key.clone(),
            *config.bedrock_config.channel_id.as_ref(),
        )
        .await,
    )
}

/// A channel-signing actor signing with `channel_signing_key`.
fn spawn_channel_signer(
    config: &SequencerConfig,
    channel_signing_key: &sequencer_bedrock_actor::protocol::Ed25519Key,
) -> ActorRef<ChannelSigningActor> {
    ChannelSigningActor::spawn(ChannelSigningActor::new(
        channel_signing_key.clone(),
        config.bedrock_config.channel_id,
        sequencer_core::inscribed_block_deposits,
    ))
}

/// Initializes the executor state over `store`, against a Bedrock serving `channel`.
pub(super) async fn initialize_state(
    config: SequencerConfig,
    store: &SharedStore,
    channel: &SharedChannel,
) -> crate::Result<State<MockStorageActor, MockBedrockActor, SlasherActor<MockStorageActor>>> {
    let channel_signing_key = sequencer_core::load_or_create_signing_key(
        &config.home.join(sequencer_core::CHANNEL_SIGNING_KEY_FILE),
    )
    .expect("Failed to load or create channel signing key");
    let channel = channel.clone();
    let storage_ref = MockStorageActor::spawn(store.mock());
    let slasher_ref = spawn_slasher(&config, &storage_ref, &channel_signing_key).await;
    let channel_signer_ref = spawn_channel_signer(&config, &channel_signing_key);

    let follow_start = {
        let channel = channel.lock();
        FollowStart {
            finalized_config: MsgId::root(),
            lib_slot: channel.lib_slot,
        }
    };
    Box::pin(State::initialize(
        Args {
            config,
            channel_signing_key,
            storage_ref,
            bedrock_pool_ref: spawn_bedrock_pool(move |_channel_id| channel.mock()),
            stake_config_pubsub_ref: PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed)),
            mempool_dropped_pubsub_ref: PubSub::spawn(PubSub::new(DeliveryStrategy::BestEffort)),
            slasher_ref,
            channel_signer_ref,
        },
        follow_start,
    ))
    .await
}

/// Starts an executor over a store holding [`empty_genesis`], against a channel holding only it.
///
/// The channel's tip is the root entry, so the executor resumes on the stored chain right away.
async fn spawn_on_genesis(
    config: SequencerConfig,
    storage_ref: ActorRef<MockStorageActor>,
    bedrock_pool_ref: ActorRef<ShardingPoolActor<MockBedrockActor, ChannelId>>,
) -> Result<
    ActorRef<ExecutorActor<MockStorageActor, MockBedrockActor, SlasherActor<MockStorageActor>>>,
> {
    Box::pin(spawn_executor(config, storage_ref, bedrock_pool_ref)).await
}

/// Following started on a channel with no final config, the node's LIB unknown.
fn follow_start() -> FollowStart {
    FollowStart {
        finalized_config: MsgId::root(),
        lib_slot: None,
    }
}

/// `event` as the Bedrock actor asks it.
pub(super) const fn channel_event(channel_id: ChannelId, event: ChannelEventKind) -> ChannelEvent {
    ChannelEvent { channel_id, event }
}

/// The Bedrock actor's report that the finalized history is read up to the node's LIB.
pub(super) fn ready(channel_id: ChannelId) -> ChannelEvent {
    channel_event(channel_id, ChannelEventKind::Ready)
}

/// `block` as the Bedrock actor reports it finalized at `slot`.
pub(super) fn finalized_at(block: &Block, slot: u64) -> Finalized {
    Finalized {
        msg: mock_msg_of(block),
        block: Some(block.clone()),
        slot,
        signer: None,
        junk: false,
    }
}

/// An inscription `msg` carrying `payload`, which is not a block, finalized at `slot`.
pub(super) fn junk_at(msg: MsgId, payload: &[u8], slot: u64) -> Finalized {
    Finalized {
        msg,
        block: None,
        slot,
        signer: None,
        junk: !payload.is_empty(),
    }
}

/// One update per entry of `history`, each chained on the one before it. The first is chained
/// on the entry of its block's parent, or on the root.
pub(super) fn finalized_updates(
    channel_id: ChannelId,
    history: impl IntoIterator<Item = Finalized>,
) -> Vec<ChannelEvent> {
    let mut parent = None;
    history
        .into_iter()
        .map(|finalized| {
            let entry_parent = parent.unwrap_or_else(|| {
                finalized.block.as_ref().map_or_else(MsgId::root, |block| {
                    MsgId::from(block.header.prev_block_hash.0)
                })
            });
            parent = Some(finalized.msg);
            let signed: Vec<_> = finalized
                .signer
                .map(|signer| (finalized.msg, signer))
                .into_iter()
                .collect();
            let (finalized_signers, undecodable) = match (&finalized.block, finalized.junk) {
                (Some(_), _) => (signed, Vec::new()),
                (None, true) => (Vec::new(), signed),
                (None, false) => (Vec::new(), Vec::new()),
            };
            channel_event(
                channel_id,
                ChannelEventKind::Update(Box::new(ChannelUpdate {
                    lib_slot: Slot::from(finalized.slot),
                    finalized_config: MsgId::root(),
                    view: ViewChange::Extension(Vec::new()),
                    finalized: vec![ChannelEntry {
                        msg: finalized.msg,
                        parent: entry_parent,
                        block: finalized.block,
                        finally_absent_keys: BTreeSet::new(),
                        final_slot: Some(finalized.slot),
                        final_index: Some(0),
                        pinned_notes: std::collections::BTreeSet::new(),
                    }],
                    deposits: Vec::new(),
                    pending_deposits: Vec::new(),
                    withdrawals: Vec::new(),
                    undecodable,
                    finalized_signers,
                })),
            )
        })
        .collect()
}

/// Asks `executor` to handle every event of `events`, in order.
pub(super) async fn feed<S: CoreStorage + SlasherStorage>(
    executor: &ActorRef<ExecutorActor<S, MockBedrockActor, SlasherActor<S>>>,
    events: impl IntoIterator<Item = ChannelEvent>,
) -> Result<()> {
    for event in events {
        executor.ask(event).await?;
    }
    Ok(())
}

/// A publish refused because the channel moved under the block costs nothing
/// but the turn: the transactions go back to the mempool, and the next turn
/// builds a fresh block from them against the state the updates left behind.
/// The refusal is an ordinary outcome, so it must not count as a production
/// failure either.
#[test]
async fn a_publish_refused_as_stale_returns_its_transactions_to_the_mempool() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home, sequencer_key) = staked_sequencer_config();
    let mock_storage = prepare_mock_storage_with_stake(stake_entries(sequencer_key));

    // The first publish loses the race; the second is served and its block
    // recorded, so the test can see what the retry carried.
    let (published_tx, mut published_rx) = mpsc::unbounded_channel();
    let refused_first = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let executor = spawn_on_genesis(
        config,
        MockStorageActor::spawn(mock_storage),
        spawn_bedrock_pool(move |channel_id| {
            let mut mock_bedrock = prepare_mock_bedrock_on_genesis(channel_id);
            mock_bedrock
                .expect_handle_get_accredited_keys()
                .returning(|_msg, _ctx| Ok(None));
            let published_tx = published_tx.clone();
            let refused_first = std::sync::Arc::clone(&refused_first);
            mock_bedrock
                .expect_handle_publish_block()
                .returning(move |msg, _ctx| {
                    if !refused_first.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        return Err(sequencer_bedrock_actor::error::Error::ChannelMoved);
                    }
                    let msg_id = MsgId::from(msg.block.header.hash.0);
                    let parent = msg.parent.unwrap_or_else(MsgId::root);
                    published_tx
                        .send(msg.block)
                        .expect("the test still listens");
                    Ok(PublishOutcome {
                        this_msg: msg_id,
                        parent,
                        released_notes: Vec::new(),
                        pinned_notes: Vec::new(),
                    })
                });
            mock_bedrock
        }),
    )
    .await?;

    let transaction = test_transaction();
    let transaction_hash = transaction.hash();
    executor
        .ask(protocol::Transaction {
            transaction,
            origin: TransactionOrigin::User,
        })
        .await
        .expect("the mempool takes the transaction");

    // The refused turn inscribes nothing and leaves the actor healthy.
    executor
        .ask(protocol::ProduceBlock)
        .await
        .expect("a refused turn must still reply Ok");
    assert!(
        executor.is_alive(),
        "a refused publish is not a reason to stop producing"
    );
    assert!(
        published_rx.try_recv().is_err(),
        "nothing reached L1 on the refused turn"
    );

    // The next turn rebuilds from the requeued transaction and lands it.
    executor
        .ask(protocol::ProduceBlock)
        .await
        .expect("the retried turn must reply Ok");
    let published = published_rx
        .try_recv()
        .expect("the retried turn publishes a block");
    assert!(
        published
            .body
            .transactions
            .iter()
            .any(|tx| tx.hash() == transaction_hash),
        "the refused turn's transaction has to come back on the next one"
    );

    Ok(())
}

/// A supervised executor on [`empty_genesis`], whose Bedrock actors report every publisher they set
/// up to the returned receiver.
async fn spawn_supervised_on_genesis(
    config: SequencerConfig,
) -> Result<(
    ActorRef<Supervisor>,
    ActorRef<MockExecutor>,
    ActorRef<ShardingPoolActor<MockBedrockActor, ChannelId>>,
    mpsc::UnboundedReceiver<()>,
)> {
    let mock_storage = prepare_mock_storage_with_empty_genesis();
    let storage_ref = MockStorageActor::spawn(mock_storage);

    let (publisher_init_tx, publisher_inits) = mpsc::unbounded_channel();
    let bedrock_pool_ref = spawn_bedrock_pool(move |_channel_id| {
        let mut mock_bedrock = MockBedrockActor::default();
        mock_bedrock
            .expect_handle_follow_channel()
            .returning(|_msg, _ctx| Ok(follow_start()));
        mock_bedrock
            .expect_handle_get_channel_tip_slot()
            .returning(|_msg, _ctx| Ok(Some(Slot::from(0))));
        mock_bedrock
            .expect_handle_get_channel_tip_message_id()
            .returning(|_msg, _ctx| Ok(Some(mock_msg_of(&empty_genesis()))));
        let publisher_init_tx = publisher_init_tx.clone();
        mock_bedrock
            .expect_handle_initialize_channel_publisher()
            .returning(move |_msg, _ctx| {
                publisher_init_tx.send(()).expect("the test is listening");
                Ok(Vec::new())
            });
        mock_bedrock
            .expect_handle_check_is_our_turn()
            .returning(|_msg, _ctx| Ok(true));
        mock_bedrock
    });
    let args = Box::pin(executor_args(config, storage_ref, bedrock_pool_ref.clone())).await;
    let supervisor = Supervisor::spawn(Supervisor);
    let executor = ExecutorActor::supervise_with(&supervisor, move || args.clone())
        .restart_policy(RestartPolicy::Permanent)
        .restart_limit(5, Duration::from_mins(1))
        .spawn_with_mailbox(kameo::mailbox::unbounded())
        .await;
    executor
        .wait_for_startup_with_result(|res| {
            res.map_err(|err| anyhow::anyhow!("Executor failed to start: {err:?}"))
        })
        .await?;

    Ok((supervisor, executor, bedrock_pool_ref, publisher_inits))
}

/// Waits for the next publisher set up.
async fn publisher_set_up(publisher_inits: &mut mpsc::UnboundedReceiver<()>) -> Result<()> {
    timeout(Duration::from_secs(5), publisher_inits.recv())
        .await?
        .context("no Bedrock actor is left to set a publisher up")
}

/// Whether no further publisher gets set up for a while, so the executor stopped restarting.
async fn settled(publisher_inits: &mut mpsc::UnboundedReceiver<()>) -> bool {
    timeout(Duration::from_millis(500), publisher_inits.recv())
        .await
        .is_err()
}

/// The executor is linked to its Bedrock actor, so once that dies, the executor restarts and sets
/// a fresh one's publisher up.
#[test]
async fn the_executor_restarts_once_its_bedrock_actor_dies() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let channel_id = config.bedrock_config.channel_id;
    let (_supervisor, _executor, bedrock_pool_ref, mut publisher_inits) =
        Box::pin(spawn_supervised_on_genesis(config)).await?;
    publisher_set_up(&mut publisher_inits).await?;

    bedrock_pool_ref.ask(Reset { key: channel_id }).await?;

    publisher_set_up(&mut publisher_inits).await?;
    assert!(settled(&mut publisher_inits).await);

    Ok(())
}

/// A restarted executor replaces its Bedrock actor, whose death does not restart it again.
#[test]
async fn a_restarted_executor_replaces_its_bedrock_actor_once() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let (_supervisor, executor, _bedrock_pool_ref, mut publisher_inits) =
        Box::pin(spawn_supervised_on_genesis(config)).await?;
    publisher_set_up(&mut publisher_inits).await?;

    executor.kill();

    publisher_set_up(&mut publisher_inits).await?;
    assert!(settled(&mut publisher_inits).await);

    Ok(())
}

/// The scheduler's interval task gives up for good the first time it finds
/// this actor stopped, so a failed turn must not surface as an error — that
/// would end block production permanently.
#[test]
async fn a_failed_production_turn_does_not_stop_the_actor() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let mock_storage = prepare_mock_storage_with_empty_genesis();
    let storage_ref = MockStorageActor::spawn(mock_storage);

    let executor = spawn_on_genesis(
        config,
        storage_ref.clone(),
        spawn_bedrock_pool(|channel_id| {
            let mut mock_bedrock = prepare_mock_bedrock_on_genesis(channel_id);
            mock_bedrock
                .expect_handle_get_accredited_keys()
                .returning(|_msg, _ctx| Ok(None));
            mock_bedrock
        }),
    )
    .await?;

    // Our key holds no stake entry, so production aborts.
    executor
        .ask(protocol::ProduceBlock)
        .await
        .expect("a failed turn must still reply Ok");
    assert!(executor.is_alive(), "the actor must survive a failed turn");

    // The store served the whole turn, so the failure was production's own.
    storage_ref
        .ask(sequencer_storage_actor::mock::Checkpoint)
        .await?;

    Ok(())
}

#[test]
async fn handle_transaction_fails_on_full_mempool() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let mempool_max_size = config.mempool_max_size;

    let mock_storage = prepare_mock_storage_with_empty_genesis();
    let storage_ref = MockStorageActor::spawn(mock_storage);

    let executor = spawn_on_genesis(
        config,
        storage_ref.clone(),
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;

    storage_ref
        .tell(sequencer_storage_actor::mock::Checkpoint)
        .await?;

    // Fill mempool, one nonce after another: one pending transaction per nonce.
    let mut nonce = 0_u128;
    for _ in 0..mempool_max_size {
        executor
            .ask(protocol::Transaction {
                transaction: transfer_from_payer_at(nonce, u128::MAX),
                origin: TransactionOrigin::User,
            })
            .await?;
        nonce = nonce.checked_add(1).expect("a small nonce");
    }

    // Now the mempool is full, the next transaction should fail
    let tx = transfer_from_payer_at(nonce, u128::MAX);
    assert!(matches!(
        executor
            .ask(protocol::Transaction {
                transaction: tx,
                origin: TransactionOrigin::User
            })
            .await
            .map_err(SendError::err),
        Err(Some(crate::error::Error::MempoolIsFull))
    ));

    Ok(())
}

#[test]
async fn get_block_range_keeps_executor_responsive() -> Result<()> {
    /// Blocks the mock storage accepts but never answers.
    const STALLED_FIRST: u64 = 100;
    const STALLED_LAST: u64 = 105;

    let _res = logging::try_init();

    let (config, _home) = sequencer_config();

    let (stalled_tx, mut stalled_rx) = mpsc::unbounded_channel();
    let mut mock_storage = prepare_mock_storage_with_empty_genesis();
    mock_storage.stall_reads::<BlockRecord>(
        |key| {
            (STALLED_FIRST..=STALLED_LAST).any(|block_id| BigEndian::new(&block_id).as_ref() == key)
        },
        move || stalled_tx.send(()).expect("Test must still be listening"),
    );

    let storage_ref = MockStorageActor::spawn(mock_storage);
    let executor = spawn_on_genesis(
        config,
        storage_ref.clone(),
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;

    let range = (STALLED_FIRST..=STALLED_LAST)
        .try_into()
        .expect("Range must be within the allowed length");
    let stalled_request = tokio::spawn({
        let executor = executor.clone();
        async move { executor.ask(protocol::GetBlockRange { range }).await }
    });

    stalled_rx
        .recv()
        .await
        .expect("Executor must reach storage for the stalled range");

    timeout(
        Duration::from_secs(5),
        executor.ask(protocol::GetLastBlockId),
    )
    .await
    .expect("Executor must answer while the stalled range is still in flight")?;

    assert!(
        !stalled_request.is_finished(),
        "The stalled range must still be waiting, otherwise nothing was proven"
    );
    stalled_request.abort();

    storage_ref
        .tell(sequencer_storage_actor::mock::Checkpoint)
        .await?;

    Ok(())
}

#[test]
async fn get_account_transactions_keeps_executor_responsive() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();

    let (stalled_tx, mut stalled_rx) = mpsc::unbounded_channel();
    let mut mock_storage = prepare_mock_storage_with_empty_genesis();
    mock_storage.stall_reads::<AccountBlockRecord>(
        |_key| true,
        move || stalled_tx.send(()).expect("Test must still be listening"),
    );

    let storage_ref = MockStorageActor::spawn(mock_storage);
    let executor = spawn_on_genesis(
        config,
        storage_ref.clone(),
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;

    let stalled_request = tokio::spawn({
        let executor = executor.clone();
        async move {
            executor
                .ask(protocol::GetAccountTransactions {
                    account_id: AccountId::new([7; 32]),
                    cursor: None,
                    limit: 1,
                    newest_first: false,
                })
                .await
        }
    });

    stalled_rx
        .recv()
        .await
        .expect("Executor must reach storage for the stalled read");

    timeout(
        Duration::from_secs(5),
        executor.ask(protocol::GetLastBlockId),
    )
    .await
    .expect("Executor must answer while the stalled read is still in flight")?;

    assert!(
        !stalled_request.is_finished(),
        "The stalled read must still be waiting, otherwise nothing was proven"
    );
    stalled_request.abort();

    storage_ref
        .tell(sequencer_storage_actor::mock::Checkpoint)
        .await?;

    Ok(())
}

#[test]
async fn handle_transaction_rejects_a_fee_invalid_submission() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let mock_storage = prepare_mock_storage_with_empty_genesis();
    let storage_ref = MockStorageActor::spawn(mock_storage);
    let executor = spawn_on_genesis(
        config,
        storage_ref.clone(),
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;
    storage_ref
        .tell(sequencer_storage_actor::mock::Checkpoint)
        .await?;

    // A charged transaction whose max_fee is 0 can never cover its reserve
    // (which prices at least the serialized bytes), so admission's static check
    // rejects it before it reaches the mempool. The fee is declared (so it
    // classifies as charged, not `MissingFeeDeclaration`) but set to 0.
    let signer2 = TestSigner::from(&PublicAccountSecret::new_os_random());
    let acc2 = signer2.account_id();
    let accounts = testnet_initial_state::initial_pub_accounts_private_keys();
    let payer = accounts[0].account_id;
    let payer_signer = TestSigner::from(&accounts[0].secret);
    let message = Message::try_new_with_fees(
        Actor::native_balance(payer),
        lee::test_utils::signed_by(
            vec![Actor::native_balance(payer), Actor::native_balance(acc2)],
            [payer, acc2],
        ),
        BTreeMap::from([(payer, 0_u128.into()), (acc2, 0_u128.into())]),
        transfer_to(acc2),
        lee::FeeDeclaration::new(payer, 2_000_000, 0, 0),
    )
    .unwrap();
    let witness_set = witness_for(&message, &[&payer_signer, &signer2]);
    let tx: LeeTransaction = PublicTransaction::new(message, witness_set).into();

    let res = executor
        .ask(protocol::Transaction {
            transaction: tx,
            origin: TransactionOrigin::User,
        })
        .await;
    assert!(matches!(
        res.map_err(SendError::err),
        Err(Some(crate::error::Error::IncorrectFee(_)))
    ));

    Ok(())
}

#[test]
async fn handle_transaction_rejects_a_transaction_too_large_for_any_block() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home) = sequencer_config();
    let storage_ref = MockStorageActor::spawn(prepare_mock_storage_with_empty_genesis());
    let executor = spawn_on_genesis(
        config,
        storage_ref,
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;

    let expected_max =
        system_accounts::DEFAULT_MAX_BLOCK_SIZE - sequencer_core::config::BLOCK_OVERHEAD;
    let payload = vec![0_u8; usize::try_from(expected_max)? + 1];
    let target =
        Actor::native_balance(testnet_initial_state::initial_public_user_accounts()[0].account_id);
    let message = Message::try_new(
        target,
        lee::test_utils::signed_by(vec![target], []),
        BTreeMap::new(),
        payload,
    )?;
    let tx: LeeTransaction = PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(Vec::new()),
    )
    .into();

    let res = executor
        .ask(protocol::Transaction {
            transaction: tx,
            origin: TransactionOrigin::User,
        })
        .await;
    assert!(
        matches!(
            res.map_err(SendError::err),
            Err(Some(crate::error::Error::TransactionTooLarge { size, max }))
                if max == expected_max && size > max
        ),
        "an oversized transaction was admitted"
    );

    Ok(())
}

#[test]
async fn handle_transaction_rejects_a_system_injection() -> Result<()> {
    let _res = logging::try_init();

    let (config, _home, sequencer_key) = staked_sequencer_config();
    let storage_ref = MockStorageActor::spawn(prepare_mock_storage_with_empty_genesis());
    let executor = spawn_on_genesis(
        config,
        storage_ref,
        spawn_bedrock_pool(prepare_mock_bedrock_on_genesis),
    )
    .await?;

    let recipient_id = testnet_initial_state::initial_public_user_accounts()[0].account_id;
    let receipt = Actor::new(recipient_id, programs::bridge_account_id());
    let message = Message::try_new(
        receipt,
        lee::test_utils::signed_by(vec![receipt], []),
        BTreeMap::new(),
        bridge_core::Message::Deposit {
            l1_deposit_op_id: [7; 32],
            recipient_id,
            amount: 1,
        },
    )?;
    let deposit: LeeTransaction =
        PublicTransaction::new(message, WitnessSet::from_raw_parts(Vec::new())).into();
    let upgrader = Actor::new(
        recipient_id,
        system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID,
    );
    let upgrade: LeeTransaction = PublicTransaction::new(
        Message::try_new(upgrader, [], BTreeMap::new(), ())?,
        WitnessSet::from_raw_parts(Vec::new()),
    )
    .into();
    let stake_config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    let slash: LeeTransaction = PublicTransaction::new(
        Message::try_new(
            stake_config,
            [],
            BTreeMap::new(),
            sequencer_stake_core::Message::Slash {
                sequencer_key,
                inscription: [0; 32],
                approvals: Vec::new(),
            },
        )?,
        WitnessSet::from_raw_parts(Vec::new()),
    )
    .into();

    for (tx, what) in [
        (deposit, "a bridge deposit"),
        (upgrade, "a system upgrade"),
        (slash, "a slash"),
    ] {
        let res = executor
            .ask(protocol::Transaction {
                transaction: tx,
                origin: TransactionOrigin::Gossip,
            })
            .await;
        let Err(Some(err)) = res.map_err(SendError::err) else {
            panic!("{what} was admitted");
        };
        assert!(matches!(
            err,
            crate::error::Error::SystemInjectionNotSequencer
        ));
        // so gossip rejects it rather than forwarding it
        assert!(err.is_definitive(), "{what} must be refused definitively");
    }

    Ok(())
}

#[test]
async fn handle_transaction_refuses_a_bad_signature_at_the_head_non_definitively() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // Judged against this node's head: a peer on another head may hold it valid.
    let res = submit(&executor, with_a_bad_signature(test_transaction())).await;
    let Err(Some(err)) = res else {
        panic!("a bad signature was admitted: {res:?}");
    };
    assert!(matches!(err, crate::error::Error::RefusedAtHead(_)));
    assert!(!err.is_definitive());
    assert!(err.is_refused_at_head());

    Ok(())
}

#[test]
async fn handle_transaction_refuses_a_malformed_transaction_definitively() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // No witness entry for its signer: invalid whatever the head.
    let LeeTransaction::Public(tx) = transfer_from_payer_at(0, u128::MAX) else {
        unreachable!("the test transactions are public");
    };
    let unsigned = PublicTransaction::new(tx.message().clone(), WitnessSet::from_raw_parts(vec![]));
    let res = submit(&executor, unsigned.into()).await;
    let Err(Some(err)) = res else {
        panic!("a malformed transaction was admitted: {res:?}");
    };
    assert!(matches!(err, crate::error::Error::InvalidTransaction(_)));
    assert!(err.is_definitive());

    Ok(())
}

#[test]
async fn handle_transaction_screens_the_fee_before_verifying_signatures() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // A max fee of 0 never covers the reserve, and the signature is bad too: the fee screen
    // answers first, and its refusal is advisory.
    let res = submit(
        &executor,
        with_a_bad_signature(transfer_from_payer_at(0, 0)),
    )
    .await;
    let Err(Some(err)) = res else {
        panic!("an unfundable transaction was admitted: {res:?}");
    };
    assert!(matches!(err, crate::error::Error::IncorrectFee(_)));
    assert!(!err.is_definitive());

    Ok(())
}

#[test]
async fn handle_transaction_admits_nonces_n_and_n_plus_one_back_to_back() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // Nonce 1 is ahead of the head: it is authenticated against the key nonce 0's pending
    // transaction commits it to.
    submit(&executor, transfer_from_payer_at(0, u128::MAX))
        .await
        .map_err(|err| anyhow::anyhow!("nonce 0 refused: {err:?}"))?;
    submit(&executor, transfer_from_payer_at(1, u128::MAX))
        .await
        .map_err(|err| anyhow::anyhow!("nonce 1 refused: {err:?}"))?;

    Ok(())
}

#[test]
async fn handle_transaction_checks_a_future_nonce_against_its_pending_key() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    submit(&executor, transfer_from_payer_at(0, u128::MAX))
        .await
        .map_err(|err| anyhow::anyhow!("nonce 0 refused: {err:?}"))?;

    // Nonce 0's pending transaction commits the account to its key at nonce 1.
    let res = submit(
        &executor,
        with_a_bad_signature(transfer_from_payer_at(1, u128::MAX)),
    )
    .await;
    let Err(Some(err)) = res else {
        panic!("a bad signature against the pending key was admitted: {res:?}");
    };
    assert!(matches!(err, crate::error::Error::PendingAuthentication(_)));
    assert!(!err.is_refused_at_head());
    assert!(!err.is_definitive());

    Ok(())
}

#[test]
async fn handle_transaction_refuses_a_future_nonce_without_a_pending_transaction() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // Nothing is pending at nonce 0, so nothing commits the account's key at nonce 1: even a
    // correctly signed transaction there cannot be authenticated.
    let res = submit(&executor, transfer_from_payer_at(1, u128::MAX)).await;
    let Err(Some(err)) = res else {
        panic!("a future nonce with nothing pending before it was admitted: {res:?}");
    };
    assert!(matches!(err, crate::error::Error::PendingAuthentication(_)));
    assert!(!err.is_definitive());

    Ok(())
}

#[test]
async fn forged_future_nonces_cannot_block_an_account() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;

    // Anyone can name the account as signer and payer of a transaction at a future nonce, with a
    // signature they made up. None may take a slot or count toward the account's limit.
    let limit = sequencer_core::config::default_mempool_max_per_account();
    for nonce in 1..=u128::try_from(limit)? {
        let res = submit(
            &executor,
            with_a_bad_signature(transfer_from_payer_at(nonce, u128::MAX)),
        )
        .await;
        let Err(Some(err)) = res else {
            panic!("a forged transaction at nonce {nonce} was admitted: {res:?}");
        };
        assert!(matches!(err, crate::error::Error::PendingAuthentication(_)));
    }

    // The owner's own transactions still go through, at the head and on top of it.
    submit(&executor, transfer_from_payer_at(0, u128::MAX))
        .await
        .map_err(|err| anyhow::anyhow!("nonce 0 refused: {err:?}"))?;
    submit(&executor, transfer_from_payer_at(1, u128::MAX))
        .await
        .map_err(|err| anyhow::anyhow!("nonce 1 refused: {err:?}"))?;

    Ok(())
}

#[test]
async fn handle_transaction_keeps_the_first_transaction_seen_at_a_nonce() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_on_empty_genesis().await?;
    let first = transfer_from_payer_at(0, u128::MAX);

    submit(&executor, first.clone())
        .await
        .map_err(|err| anyhow::anyhow!("nonce 0 refused: {err:?}"))?;

    // The very same transaction again is already pending.
    submit(&executor, first)
        .await
        .map_err(|err| anyhow::anyhow!("an identical re-send refused: {err:?}"))?;

    // Another one at the same nonce is not.
    let res = submit(&executor, transfer_from_payer_at(0, u128::MAX - 1)).await;
    let Err(Some(err)) = res else {
        panic!("a second transaction at a pending nonce was admitted: {res:?}");
    };
    let crate::error::Error::PendingSlot(refusal) = &err else {
        panic!("expected a pending-slot refusal, got {err:?}");
    };
    assert!(matches!(
        refusal.downcast_ref(),
        Some(sequencer_core::pending::PendingRefusal::NoncePending { .. })
    ));
    assert!(!err.is_definitive());

    Ok(())
}

#[test]
async fn handle_transaction_limits_the_pending_transactions_of_one_account() -> Result<()> {
    let _res = logging::try_init();
    let (executor, _home) = spawn_executor_with(|config| SequencerConfig {
        mempool_max_per_account: 2,
        ..config
    })
    .await?;

    for nonce in 0..2 {
        submit(&executor, transfer_from_payer_at(nonce, u128::MAX))
            .await
            .map_err(|err| anyhow::anyhow!("nonce {nonce} refused: {err:?}"))?;
    }
    let res = submit(&executor, transfer_from_payer_at(2, u128::MAX)).await;
    let Err(Some(crate::error::Error::PendingSlot(refusal))) = &res else {
        panic!("expected a pending-slot refusal, got {res:?}");
    };
    assert!(matches!(
        refusal.downcast_ref(),
        Some(sequencer_core::pending::PendingRefusal::AccountLimit { limit: 2, .. })
    ));

    Ok(())
}
