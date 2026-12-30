#![expect(clippy::shadow_unrelated, reason = "We don't care about it in tests")]

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use bridge_core::{DepositMetadata, DepositRecipient};
use chain_state::{ChainState, ChannelEntry};
use common::{
    HashType,
    block::{BedrockStatus, Block, BlockMeta, HashableBlockData},
    transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation},
};
use kameo::{actor::Spawn as _, supervision::RestartPolicy};
use kameo_actors::{DeliveryStrategy, pubsub::PubSub};
use lee::{
    Account, AccountId, Actor, FeeDeclaration, PublicTransaction, RootCall, TransactionEntry,
    V03State,
    program::Program,
    test_utils::{
        TestPrivateKeys, TestSigner, init_witness, no_seal, signer_nonces, witness_for,
        witness_for_zone,
    },
};
use lee_core::{GENESIS_BLOCK_ID, account::Nonce};
use logos_blockchain_zone_sdk::{
    Slot,
    core::{
        events::{DepositNote, DepositRecreatedNotes},
        mantle::{
            Note, TxHash,
            ledger::{Inputs, NoteId, Outputs, Utxo},
            ops::{
                Op,
                channel::{
                    ChannelId, MsgId,
                    channel_transfer::ChannelTransferOp,
                    deposit::Metadata,
                    inscribe::{Inscription, InscriptionOp},
                },
            },
            transactions::Ops,
        },
    },
    key_management_system_service::keys::{Ed25519Key, Ed25519PublicKey, ZkPublicKey},
    sequencer::DepositInfo,
};
use sequencer_bedrock_actor::{
    mock::{CannedChannel, MockBedrockActor, RemovalEvidence, SharedChannel, mock_msg_of},
    protocol::{ChannelUpdate, L1Order, LiveChannelConfig, PublishOutcome, ViewChange},
};
use sequencer_channel_signing_actor::ChannelSigningActor;
use sequencer_slasher_actor::SlasherActor;
use sequencer_storage_actor::{
    Schema, StorageActor, Writes,
    encoding::{BigEndian, BorshArc},
    protocol::{Get, GetFirst, GetLast, Store, WriteBatch},
};
use sharding_pool_actor::{RestartConfig, ShardingPoolActor};
use tempfile::tempdir;
use testnet_initial_state::{initial_pub_accounts_private_keys, initial_public_user_accounts};
use tokio::sync::Mutex;

use crate::{
    SequencerCore, TransactionOrigin, build_bridge_deposit_tx_from_event,
    build_finalize_unstake_tx, build_finalize_unstake_txs,
    config::{self, BedrockConfig, SequencerConfig},
    config_target, deposit_already_minted, deposit_never_mints, extract_bridge_deposit_recipient,
    is_restricted_recipient, is_sequencer_only_program, resubmittable_txs,
    storage::{
        self, ChannelViewRecord, FinalSnapshotRecord, HeadStateRecord,
        blocks::{BlockEventsRecord, BlockRecord},
        bridge::{PendingDepositEventRecord, pending_deposits},
    },
};

/// The inscription a test slash names; only has to match the approvals.
const TEST_INSCRIPTION: [u8; 32] = [0xA1; 32];
/// The channel the slash fixtures are staked and signed on.
const TEST_CHANNEL_ID: [u8; 32] = [0xC1; 32];
/// The salt `system_accounts::sequencer_stake_config_account` leaves in the config.
const TEST_STAKE_SALT: [u8; 32] = [0; 32];
/// The tips the fee distribution tests pay out.
const TIPS: u128 = 7;
/// What a test sequencer and its slasher store.
const SCHEMA: Schema = Schema::merge(&[storage::SCHEMA, sequencer_slasher_actor::storage::SCHEMA]);

/// The bootstrap sequencer's key for `config`: read from `config.home`'s key
/// file if present, else generated and persisted there. Callers building
/// genesis state by hand must use this rather than a fixed constant, so it
/// always matches what's actually on disk.
/// A final L1 position before any entry a test finalizes.
const EARLY: L1Order = L1Order { slot: 0, index: 0 };

/// Longer than the pause between two reads of a verdict.
const TWO_VERDICT_READS: Duration = Duration::from_millis(2500);

/// The genesis block a test store is seeded with, with its events and state.
#[derive(Writes)]
struct GenesisWrites {
    events: Store<BlockEventsRecord>,
    block: Store<BlockRecord>,
    head_state: Store<HeadStateRecord>,
}

/// How a test delivers the same L1 history.
#[derive(Clone, Copy, Debug)]
enum Delivery {
    Split,
    Batched,
    ReadTwice,
}

fn test_bootstrap_sequencer_key(config: &SequencerConfig) -> sequencer_stake_core::SequencerKey {
    let bytes =
        crate::load_or_create_signing_key(&config.home.join(crate::CHANNEL_SIGNING_KEY_FILE))
            .expect("Failed to load or create channel signing key")
            .public_key()
            .to_bytes();
    sequencer_stake_core::SequencerKey::new(bytes)
        .expect("a channel signing public key is a valid Ed25519 public key")
}

fn test_sequencer_seed(sequencer_key: sequencer_stake_core::SequencerKey) -> Option<u8> {
    (0..=u8::MAX).find(|seed| test_sequencer_key(*seed) == sequencer_key)
}

/// A new key's admission on `state`, approved by every accredited key, or with no approvals when
/// fewer than two are accredited or one is not a test key.
fn test_admission(
    state: &V03State,
    sequencer_key: sequencer_stake_core::SequencerKey,
    ownership: AccountId,
) -> sequencer_stake_core::Admission {
    use sequencer_stake_core::ed25519_dalek::{Signer as _, SigningKey};

    let config = crate::committee_discovery::read_config(state).expect("the stake config exists");
    let channel_id = config.channel_id.expect("genesis set the channel id");
    let payload = sequencer_stake_core::admission_payload(sequencer_key, ownership);
    let valid_until = lee_core::BlockId::MAX - 1;
    let seeds: Option<Vec<_>> = config
        .accredited_committee_members()
        .map(|signer| test_sequencer_seed(*signer).map(|seed| (*signer, seed)))
        .collect();
    let approvals = match seeds {
        Some(seeds) if seeds.len() >= 2 => seeds
            .into_iter()
            .map(|(signer, seed)| {
                let key = SigningKey::from_bytes(&[seed; 32]);
                sequencer_stake_core::CommitteeApproval {
                    signer,
                    valid_until,
                    signature: key
                        .sign(&sequencer_stake_core::committee_approval_message(
                            sequencer_stake_core::ADMISSION_DOMAIN,
                            channel_id,
                            config.salt,
                            &payload,
                            valid_until,
                        ))
                        .to_bytes()
                        .to_vec(),
                }
            })
            .collect(),
        _ => Vec::new(),
    };
    let seed = test_sequencer_seed(sequencer_key).expect("the staked key is a test key");
    sequencer_stake_core::Admission {
        possession: sequencer_genesis::sign_possession(&[seed; 32], &channel_id, ownership),
        approvals,
    }
}

fn test_sequencer_key(seed: u8) -> sequencer_stake_core::SequencerKey {
    let bytes = Ed25519Key::from_bytes(&[seed; 32]).public_key().to_bytes();
    sequencer_stake_core::SequencerKey::new(bytes)
        .expect("a channel signing public key is a valid Ed25519 public key")
}

async fn start_sequencer(
    config: SequencerConfig,
) -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>> {
    start_sequencer_on(config, CannedChannel::empty().share()).await
}

/// [`start_sequencer`] against a Bedrock serving `channel`, which reports the
/// stored genesis as its first entry.
async fn start_sequencer_on(
    config: SequencerConfig,
    channel: SharedChannel,
) -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>> {
    let mut sequencer = start_sequencer_bare_on(config, channel).await;
    if sequencer.chain().lock().await.head_tip().is_none() {
        let genesis = block_at(&sequencer, GENESIS_BLOCK_ID)
            .await
            .expect("the store is seeded with genesis");
        sequencer
            .on_channel_update(&ChannelUpdate {
                view: ViewChange::Extension(vec![entry_of(&genesis, MsgId::root())]),
                ..empty_channel_update()
            })
            .await;
    }
    // A committee of this node alone, so a pin needs only its own signature.
    sequencer
        .channel_signer
        .tell(sequencer_channel_signing_actor::protocol::ChannelView {
            live_keys: vec![sequencer.channel_signing_key.public_key()],
            required_signatures: 1,
            transfer_signatures: 1,
            target: None,
        })
        .await
        .expect("the channel-signing actor should accept a view");
    sequencer
}

/// A sequencer over the store at `config`'s home, seeded with the genesis this
/// node stakes itself in when it holds nothing yet. The chain is restored from
/// the store the way the executor restores it: the final tier, with the stored
/// channel view folded over it.
async fn start_sequencer_bare_on(
    config: SequencerConfig,
    channel: SharedChannel,
) -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>> {
    let storage =
        StorageActor::new(&config.db_path(), SCHEMA, &[]).expect("Failed to open database");
    let storage_ref = StorageActor::spawn(storage);

    if storage_ref
        .ask(GetFirst::<BlockRecord>::new())
        .await
        .unwrap()
        .is_none()
    {
        let genesis_spec = config
            .genesis_spec(Some(test_bootstrap_sequencer_key(&config)))
            .unwrap();
        let (genesis, genesis_state, genesis_events) =
            sequencer_genesis::genesis_block_and_state(&genesis_spec);
        let genesis_id = genesis.header.block_id;
        let writes = GenesisWrites {
            events: Store::new(
                BigEndian::new(&genesis_id),
                BlockEventsRecord {
                    events: genesis_events,
                },
            ),
            block: Store::new(BigEndian::new(&genesis_id), BlockRecord { block: genesis }),
            head_state: Store::from_value(HeadStateRecord {
                state: BorshArc(Arc::new(genesis_state)),
            }),
        };
        storage_ref.ask(WriteBatch(writes)).await.unwrap();
    }

    let (final_state, final_tip) = storage_ref
        .ask(Get::<FinalSnapshotRecord>::default())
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
            |snapshot| {
                let (state, meta) = snapshot.into_parts();
                (state, Some(chain_state::Tip::from(meta)))
            },
        );
    let mut chain =
        ChainState::from_final(final_state, final_tip).with_dev_proofs(config.dev_proofs());
    if let Some(view) = storage_ref
        .ask(Get::<ChannelViewRecord>::default())
        .await
        .unwrap()
    {
        chain
            .restore_view(&view.bytes)
            .expect("the stored view decodes");
    }

    let bedrock_pool_ref = ShardingPoolActor::spawn(ShardingPoolActor::new(
        RestartConfig {
            policy: RestartPolicy::Never,
            limit: 0,
            within: Duration::ZERO,
        },
        move |_channel_id| channel.mock(),
    ));
    let channel_signing_key =
        crate::load_or_create_signing_key(&config.home.join(crate::CHANNEL_SIGNING_KEY_FILE))
            .unwrap();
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
        crate::inscribed_block_deposits,
    ));

    let mempool = crate::new_mempool(
        config.mempool_max_size,
        config.mempool_eviction_bump_percent,
    );
    SequencerCore::new(
        config,
        mempool,
        chain,
        MsgId::root(),
        channel_signing_key,
        storage_ref,
        bedrock_pool_ref,
        PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed)),
        PubSub::spawn(PubSub::new(DeliveryStrategy::BestEffort)),
        slasher_ref,
        channel_signer,
    )
    .await
    .expect("Failed to start the sequencer")
}

/// The stored block at `block_id`.
async fn block_at(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    block_id: u64,
) -> Option<Block> {
    sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .expect("Failed to read a stored block")
        .map(|record| record.block)
}

/// A channel entry carrying `block`, under the id the canned channel gives it.
fn entry_of(block: &Block, parent: MsgId) -> ChannelEntry {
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

/// `block` as the channel finalizes it: the view's entry for it, else a new
/// one on the pin.
async fn finalized_as_held(chain: &Mutex<ChainState>, block: &Block) -> ChannelEntry {
    let chain = chain.lock().await;
    chain
        .view()
        .iter()
        .find(|entry| {
            entry
                .block
                .as_ref()
                .is_some_and(|held| held.header.hash == block.header.hash)
        })
        .cloned()
        .unwrap_or_else(|| entry_of(block, chain.pin()))
}

/// What the canned channel reports for `block` published on `parent`.
fn publish_outcome(block: &Block, parent: MsgId) -> PublishOutcome {
    PublishOutcome {
        this_msg: mock_msg_of(block),
        parent,
        released_notes: Vec::new(),
        pinned_notes: Vec::new(),
    }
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

/// Key of the account holding a solo channel creator's genesis stake. Read
/// from the same file genesis uses, which creates it on first read.
fn bootstrap_stake_key(config: &SequencerConfig) -> TestSigner {
    TestSigner::from(
        &crate::load_or_create_stake_secret(&config.home.join("sequencer_stake_signing_key"))
            .expect("Failed to load or create the stake secret"),
    )
}

fn bootstrap_stake_account_id(config: &SequencerConfig) -> AccountId {
    bootstrap_stake_key(config).account_id()
}

fn setup_sequencer_config() -> SequencerConfig {
    let tempdir = tempfile::tempdir().unwrap();
    let home = tempdir.path().to_path_buf();

    SequencerConfig {
        home,
        max_num_tx_in_block: 10,
        mempool_max_size: 10000,
        mempool_max_per_account: crate::config::default_mempool_max_per_account(),
        mempool_ttl: crate::config::default_mempool_ttl(),
        mempool_eviction_bump_percent: crate::config::default_mempool_eviction_bump_percent(),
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
            salt: Some([7; 32]),
            actions: sequencer_genesis::test_account_supplies(),
        }),
        metrics_listen_address: None,
        gossip: None,
        channel_signing_key_file: None,
        funding_public_key: None,
        wait_for_channel: false,
        insecure_dev_proofs: false,
    }
}

/// `setup_sequencer_config` in `home`, its genesis left without a salt.
fn unsalted_config_in(home: &tempfile::TempDir) -> SequencerConfig {
    let mut config = setup_sequencer_config();
    config.home = home.path().to_path_buf();
    config.genesis.as_mut().unwrap().salt = None;
    config
}

#[test]
fn a_genesis_without_a_salt_draws_one_into_its_home_and_keeps_it() {
    let (home, other_home) = (tempdir().unwrap(), tempdir().unwrap());
    let salt_of = |config: &SequencerConfig| config.genesis_spec(None).unwrap().salt;

    let config = unsalted_config_in(&home);
    let drawn = salt_of(&config);
    assert_eq!(salt_of(&config), drawn, "a restart keeps the drawn salt");
    assert_eq!(
        std::fs::read(home.path().join(crate::GENESIS_SALT_FILE)).unwrap(),
        drawn
    );
    assert_ne!(salt_of(&unsalted_config_in(&other_home)), drawn);
}

#[tokio::test]
async fn an_unsalted_genesis_records_the_salt_its_home_holds() {
    let home = tempdir().unwrap();
    let sequencer = start_sequencer(unsalted_config_in(&home)).await;

    let salt = sequencer
        .with_state(crate::committee_discovery::read_config, None)
        .await
        .expect("genesis records the committee")
        .salt;
    assert_eq!(
        std::fs::read(home.path().join(crate::GENESIS_SALT_FILE)).unwrap(),
        salt
    );
}

#[test]
fn a_salt_in_the_config_is_used_as_is() {
    let home = tempdir().unwrap();
    let mut config = setup_sequencer_config();
    config.home = home.path().to_path_buf();

    assert_eq!(config.genesis_spec(None).unwrap().salt, [7; 32]);
    assert!(!home.path().join(crate::GENESIS_SALT_FILE).exists());
}

#[test]
fn a_bootstrap_genesis_without_a_channel_key_fails_rather_than_drawing_one() {
    let home = tempdir().unwrap();
    let mut config = setup_sequencer_config();
    config.home = home.path().to_path_buf();
    config.channel_signing_key_file = None;
    let key_path = config.channel_signing_key_path();

    let err = config
        .genesis_spec(Some(test_sequencer_key(1)))
        .expect_err("a missing channel key is an error");

    assert!(
        format!("{err:#}").contains(&key_path.display().to_string()),
        "{err:#}"
    );
    assert!(!key_path.exists());
    assert!(!home.path().join("sequencer_stake_signing_key").exists());
}

#[test]
fn only_the_fee_and_system_upgrader_are_sequencer_only() {
    assert!(is_sequencer_only_program(programs::fee_account_id()));
    assert!(is_sequencer_only_program(
        programs::system_upgrader_account_id()
    ));
    assert!(!is_sequencer_only_program(programs::bridge_account_id()));
    assert!(!is_sequencer_only_program(programs::clock_account_id()));
}

#[test]
fn a_config_is_given_up_on_only_once_the_channel_has_moved_past_it() {
    type Core = SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>;
    let deadline = Core::CONFIG_LANDING_DEADLINE;
    let submitted_at = Slot::new(100);

    // Neither an unknown submission slot nor an unreadable tip is evidence
    // that the config will not land.
    assert!(!Core::landing_deadline_passed(None, Some(Slot::new(1_000))));
    assert!(!Core::landing_deadline_passed(Some(submitted_at), None));

    assert!(!Core::landing_deadline_passed(
        Some(submitted_at),
        Some(Slot::new(100 + deadline - 1))
    ));
    assert!(Core::landing_deadline_passed(
        Some(submitted_at),
        Some(Slot::new(100 + deadline))
    ));
}

/// A peer block whose fee transaction settles `txs` against `state`.
fn settled_peer_block(
    state: &lee::V03State,
    id: u64,
    prev_hash: HashType,
    txs: Vec<LeeTransaction>,
    producer: lee::AccountId,
) -> common::block::Block {
    let timestamp = id.saturating_mul(100);
    let (summary, payout, receipts) = chain_state::apply::derive_block_summary(
        state,
        &txs,
        id,
        timestamp,
        lee::DevProofs::Allowed,
    )
    .expect("test transactions settle");
    let mut transactions = txs;
    transactions.push(LeeTransaction::Public(fee_invocation(
        summary,
        payout,
        FeePayee::Present(producer),
    )));
    transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
    HashableBlockData {
        block_id: id,
        prev_block_hash: prev_hash,
        timestamp,
        transactions,
        receipts,
    }
    .into_pending_block()
}

/// Asserts the block body is `user_txs` followed by the forced fee invocation
/// (whatever summary it settled to) and the canonical clock invocation.
fn assert_block_tail(block: &common::block::Block, user_txs: &[LeeTransaction]) {
    let txs = &block.body.transactions;
    assert_eq!(&txs[..user_txs.len()], user_txs, "user transactions differ");
    let [fee_tx, clock_tx] = &txs[user_txs.len()..] else {
        panic!("expected exactly the fee + clock tail");
    };
    let LeeTransaction::Public(fee_tx) = fee_tx else {
        panic!("fee tx must be public");
    };
    assert_eq!(
        fee_tx.message().execution.root.to.program_account_id,
        programs::fee_account_id()
    );
    assert_eq!(
        *clock_tx,
        LeeTransaction::Public(clock_invocation(
            block.header.block_id,
            block.header.timestamp
        ))
    );
}

fn create_signing_key_for_account1() -> TestSigner {
    TestSigner::from(&initial_pub_accounts_private_keys()[0].secret)
}

fn create_signing_key_for_account2() -> TestSigner {
    TestSigner::from(&initial_pub_accounts_private_keys()[1].secret)
}

/// The zone of `sequencer`'s head state, which its transactions must be signed for.
async fn head_zone(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
) -> [u8; 32] {
    sequencer.with_state(lee::V03State::zone, None).await
}

async fn common_setup() -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>
{
    let config = setup_sequencer_config();
    common_setup_with_config(config).await
}

async fn common_setup_with_config(
    config: SequencerConfig,
) -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>> {
    let mut sequencer = start_sequencer(config).await;

    let tx = common::test_utils::produce_dummy_empty_transaction();
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();

    sequencer.run_production_turn().await.unwrap();

    sequencer
}

fn tx_is_bridge_deposit(
    tx: &LeeTransaction,
    deposit_op_id: [u8; 32],
    expected_amount: u64,
) -> bool {
    let LeeTransaction::Public(public_tx) = tx else {
        return false;
    };

    let lee::RootCall { to, message } = &public_tx.message.execution.root;
    if to.program_account_id != programs::bridge_account_id() {
        return false;
    }

    let message: bridge_core::Message = match borsh::from_slice(message) {
        Ok(message) => message,
        Err(_err) => return false,
    };

    matches!(
        message,
        bridge_core::Message::Deposit {
            l1_deposit_op_id,
            amount,
            ..
        } if l1_deposit_op_id == deposit_op_id && amount == expected_amount
    )
}

/// A bridge `Deposit` wrapped as a *charged* user transaction: a real witness
/// (so it is not a system injection) plus a fee declaration.
///
/// This is the forged deposit shape a user could submit through the mempool
/// which the charged-path bridge guard in `settle_transaction` reverts.
fn create_charged_bridge_deposit(
    zone: &[u8; 32],
    op_id: [u8; 32],
    recipient_id: AccountId,
    amount: bridge_core::BridgeAmount,
    payer_nonce: u128,
    payer_key: &TestSigner,
) -> LeeTransaction {
    let bridge_program_id = programs::bridge_account_id();
    let payer = payer_key.account_id();
    let receipt = Actor::new(
        bridge_core::deposit_receipt_account_id(bridge_program_id, op_id),
        bridge_program_id,
    );
    let message = lee::public_transaction::Message {
        admission_evidence: vec![lee::PublicAccountEvidence::Pda {
            program: bridge_program_id,
            seed: bridge_core::deposit_receipt_seed(op_id),
        }],
        ..lee::public_transaction::Message::try_new_with_fees(
            receipt,
            lee::test_utils::signed_by(
                vec![
                    receipt,
                    Actor::native_balance(system_accounts::bridge_account_id()),
                    Actor::native_balance(recipient_id),
                ],
                [payer],
            ),
            BTreeMap::from([(payer, payer_nonce.into())]),
            bridge_core::Message::Deposit {
                l1_deposit_op_id: op_id,
                recipient_id,
                amount,
            },
            common::test_utils::test_fee_declaration(payer),
        )
        .expect("charged bridge deposit message builds")
    };
    let witness = witness_for_zone(&message, zone, &[payer_key]);
    LeeTransaction::Public(PublicTransaction::new(message, witness))
}

#[tokio::test]
async fn a_charged_bridge_deposit_is_dropped_by_the_builder_bridge_guard() {
    // A signed, fee-paying deposit debits the bridge: settlement reverts it, and
    // the builder drops any user-submitted deposit before settling.
    let config = setup_sequencer_config();

    let mut sequencer = start_sequencer(config).await;

    let payer_key = create_signing_key_for_account1();
    let recipient_id = initial_public_user_accounts()[1].account_id;
    let op_id = [0x5a_u8; 32];
    let zone = head_zone(&sequencer).await;
    let forged = create_charged_bridge_deposit(&zone, op_id, recipient_id, 1, 0, &payer_key);

    let mut state = sequencer.with_state(Clone::clone, None).await;
    let opening = chain_state::apply::opening_fee_state(&state);
    let (_, receipt) = chain_state::apply::settle_transaction(
        &forged,
        &mut state,
        &opening,
        2,
        0,
        0,
        &mut fee_core::BlockFeeSummary::default(),
        lee::DevProofs::Allowed,
    )
    .expect("a charged deposit debiting the bridge settles as a paid revert");
    assert!(!receipt.success);
    assert!(!deposit_already_minted(&state, HashType(op_id)));

    sequencer
        .mempool
        .insert((TransactionOrigin::User, forged))
        .unwrap();

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .expect("produced block is stored");

    assert!(
        !block
            .body
            .transactions
            .iter()
            .any(|tx| tx_is_bridge_deposit(tx, op_id, 1)),
        "the charged forged deposit must be dropped by the builder's bridge guard",
    );
    assert!(
        !sequencer
            .with_state(|state| deposit_already_minted(state, HashType(op_id)), None)
            .await,
        "a dropped deposit must not mint the receipt PDA",
    );
}

#[tokio::test]
async fn a_reverted_withdraw_releases_nothing_on_l1() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let payer = &initial_pub_accounts_private_keys()[0];
    let payer_signer = TestSigner::from(&payer.secret);
    let root = Actor::new(payer.account_id, programs::bridge_account_id());
    let message = lee::public_transaction::Message::try_new_with_fees(
        root,
        lee::test_utils::signed_by(
            vec![
                root,
                Actor::native_balance(payer.account_id),
                Actor::native_balance(system_accounts::bridge_account_id()),
            ],
            [payer_signer.account_id()],
        ),
        signer_nonces(&[&payer_signer], vec![Nonce(0)]),
        bridge_core::Message::Withdraw {
            amount: u64::MAX,
            bedrock_account_pk: [0; 32],
        },
        common::test_utils::test_fee_declaration(payer.account_id),
    )
    .unwrap();
    let witness_set = witness_for_zone(&message, &zone, &[&payer_signer]);
    let withdraw = LeeTransaction::Public(PublicTransaction::new(message, witness_set));
    sequencer
        .mempool
        .insert((TransactionOrigin::User, withdraw.clone()))
        .unwrap();

    let built = sequencer.build_block_from_mempool().await.unwrap();

    // Withdrawing more than the payer holds reverts.
    assert_block_tail(&built.block, std::slice::from_ref(&withdraw));
    assert!(built.block.body.is_reverted(0));
    assert!(built.withdrawals.is_empty());
}

#[tokio::test]
async fn the_builder_orders_by_tip_without_breaking_a_nonce_sequence() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let zone = head_zone(&sequencer).await;

    let accounts = initial_pub_accounts_private_keys();
    let transfer = |from: usize, nonce: u128, tip: u64| {
        let (from_id, to_id) = (accounts[from].account_id, accounts[1 - from].account_id);
        common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &zone,
            from_id,
            nonce,
            to_id,
            1,
            &TestSigner::from(&accounts[from].secret),
            FeeDeclaration::new(from_id, 2_000_000, tip, u128::MAX >> 1),
        )
    };
    // Alice's tipped second transfer must wait behind her first;
    // Bob's tip beats Alice's untipped head even though he arrived last.
    let alice_first = transfer(0, 0, 0);
    let alice_second = transfer(0, 1, 5);
    let bob = transfer(1, 0, 3);

    for tx in [&alice_first, &alice_second, &bob] {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
    }

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");

    let position = |needle: &LeeTransaction| {
        block
            .body
            .transactions
            .iter()
            .position(|tx| tx == needle)
            .expect("all three transfers are included")
    };
    assert!(position(&bob) < position(&alice_first));
    assert!(position(&alice_first) < position(&alice_second));
}

#[tokio::test]
async fn an_evicted_or_expired_transaction_is_dropped_from_the_gossip_seen_cache() {
    let config = SequencerConfig {
        mempool_max_size: 1,
        mempool_ttl: Duration::ZERO,
        ..setup_sequencer_config()
    };
    let mut sequencer = start_sequencer(config).await;
    let mut next_drop = subscribe_to_drops(&sequencer).await;

    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let transfer = |from: usize, tip: u64| {
        let (from_id, to_id) = (accounts[from].account_id, accounts[1 - from].account_id);
        common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &zone,
            from_id,
            0,
            to_id,
            1,
            &TestSigner::from(&accounts[from].secret),
            FeeDeclaration::new(from_id, 2_000_000, tip, u128::MAX >> 1),
        )
    };
    let (cheap, rich) = (transfer(0, 0), transfer(1, 5));

    sequencer
        .admit_to_mempool(TransactionOrigin::User, cheap.clone())
        .unwrap();
    sequencer
        .admit_to_mempool(TransactionOrigin::User, rich.clone())
        .unwrap();
    assert_eq!(next_drop().await, vec![cheap.hash()]);

    sequencer.expire_mempool();
    assert_eq!(next_drop().await, vec![rich.hash()]);
}

#[tokio::test]
async fn a_replaced_or_unfundable_transaction_is_dropped_from_the_gossip_seen_cache() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let mut next_drop = subscribe_to_drops(&sequencer).await;

    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let transfer = |from: usize, payer: usize, tip: u64| {
        let (from_id, to_id) = (accounts[from].account_id, accounts[1 - from].account_id);
        common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &zone,
            from_id,
            0,
            to_id,
            1,
            &TestSigner::from(&accounts[from].secret),
            FeeDeclaration::new(accounts[payer].account_id, 2_000_000, tip, u128::MAX >> 1),
        )
    };

    // An orphan given back at a pending tx's nonce replaces it.
    let pending = transfer(0, 0, 0);
    sequencer
        .admit_to_mempool(TransactionOrigin::User, pending.clone())
        .unwrap();
    sequencer.give_back(TransactionOrigin::User, transfer(0, 0, 1));
    assert_eq!(next_drop().await, vec![pending.hash()]);

    // Paid by an account that did not sign it, so the build's fee screen drops it.
    let unfundable = transfer(1, 0, 0);
    sequencer
        .mempool
        .insert((TransactionOrigin::User, unfundable.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    assert_eq!(next_drop().await, vec![unfundable.hash()]);
}

/// Subscribes to the hashes the sequencer tells gossip to forget; each call of the returned
/// closure waits for the next batch.
async fn subscribe_to_drops(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
) -> impl AsyncFnMut() -> Vec<HashType> + use<> {
    /// Forwards every [`crate::MempoolDropped`] into a channel the test can assert on; stands in
    /// for the gossip actor.
    struct DroppedSink(tokio::sync::mpsc::UnboundedSender<Vec<HashType>>);

    impl kameo::Actor for DroppedSink {
        type Args = Self;
        type Error = std::convert::Infallible;

        async fn on_start(
            args: Self::Args,
            _actor_ref: kameo::actor::ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(args)
        }
    }

    impl kameo::message::Message<crate::MempoolDropped> for DroppedSink {
        type Reply = ();

        async fn handle(
            &mut self,
            crate::MempoolDropped(hashes): crate::MempoolDropped,
            _ctx: &mut kameo::message::Context<Self, Self::Reply>,
        ) -> Self::Reply {
            _ = self.0.send(hashes);
        }
    }

    let (sink_tx, mut sink_rx) = tokio::sync::mpsc::unbounded_channel();
    sequencer
        .mempool_dropped_pubsub_ref
        .ask(kameo_actors::pubsub::Subscribe(DroppedSink::spawn(
            DroppedSink(sink_tx),
        )))
        .await
        .unwrap();
    async move || {
        tokio::time::timeout(Duration::from_secs(5), sink_rx.recv())
            .await
            .expect("the pubsub should deliver the dropped hashes")
            .expect("the sink stays subscribed")
    }
}

#[test]
fn an_eviction_must_raise_the_priority_by_the_bump() {
    assert!(crate::outbids(110, 100, 10));
    assert!(!crate::outbids(109, 100, 10));
    assert!(crate::outbids(1, 0, 10));
    assert!(!crate::outbids(0, 0, 10));
}

#[tokio::test]
async fn a_transaction_ahead_of_its_nonce_waits_for_the_gap() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let zone = head_zone(&sequencer).await;
    let (acc1, acc2) = (
        initial_public_user_accounts()[0].account_id,
        initial_public_user_accounts()[1].account_id,
    );
    let transfer = |nonce| {
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc1,
            nonce,
            acc2,
            10,
            &create_signing_key_for_account1(),
        )
    };

    let second = transfer(1);
    sequencer
        .mempool
        .insert((TransactionOrigin::User, second.clone()))
        .unwrap();
    let block_id = sequencer.run_production_turn().await.unwrap();
    assert_block_tail(&block_at(&sequencer, block_id).await.unwrap(), &[]);
    assert_eq!(sequencer.mempool.len(), 1, "the gapped tx is kept");

    let first = transfer(0);
    sequencer
        .mempool
        .insert((TransactionOrigin::User, first.clone()))
        .unwrap();
    let block_id = sequencer.run_production_turn().await.unwrap();
    assert_block_tail(
        &block_at(&sequencer, block_id).await.unwrap(),
        &[first, second],
    );
}

#[tokio::test]
async fn an_exempt_public_bridge_deposit_is_dropped_by_the_builder_bridge_guard() {
    // An empty-witness bridge `Deposit` classifies as an exempt system
    // injection, so `settle_transaction` applies it — a legit deposit replays
    // through that same path. Only the builder's origin-gated guard can drop a
    // *user*-submitted one. Without it the fee classification waves a forged
    // public deposit straight through (the consensus replay gap is #809).
    let config = setup_sequencer_config();

    let mut sequencer = start_sequencer(config).await;

    let recipient = DepositRecipient::Identified(create_signing_key_for_account2().evidence());
    let op_id = [0x7c_u8; 32];
    let forged = build_bridge_deposit_tx_from_event(&PendingDepositEventRecord {
        deposit_op_id: HashType(op_id),
        source_tx_hash: HashType([1_u8; 32]),
        amount: 1,
        metadata: borsh::to_vec(&DepositMetadata { recipient }).unwrap(),
    })
    .expect("bridge deposit tx builds");

    sequencer
        .mempool
        .insert((TransactionOrigin::User, forged))
        .unwrap();

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .expect("produced block is stored");

    assert!(
        !block
            .body
            .transactions
            .iter()
            .any(|tx| tx_is_bridge_deposit(tx, op_id, 1)),
        "a user-submitted exempt bridge deposit must be dropped by the builder guard",
    );
    assert!(
        !sequencer
            .with_state(|state| deposit_already_minted(state, HashType(op_id)), None)
            .await,
        "a dropped deposit must not mint the receipt PDA",
    );
}

#[tokio::test]
async fn a_mempool_transaction_too_large_for_any_block_is_dropped() {
    // Pushed straight into the mempool, past the admission check that would refuse it.
    let mut config = setup_sequencer_config();
    config
        .genesis
        .as_mut()
        .unwrap()
        .channel_params
        .max_block_size = 4 * 1024;
    let mut sequencer = start_sequencer(config).await;
    let zone = head_zone(&sequencer).await;

    let segment = Actor::new(
        TestSigner::new(212).account_id(),
        lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
    );
    let message = lee::public_transaction::Message::try_new(
        segment,
        lee::test_utils::signed_by(vec![segment], []),
        BTreeMap::new(),
        program_loader_core::Message::WriteSegment {
            bytecode: vec![0; 8192],
            next_segment: None,
        },
    )
    .unwrap();
    let oversized = LeeTransaction::Public(lee::PublicTransaction::new(
        message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    ));
    let user_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        initial_public_user_accounts()[0].account_id,
        0,
        initial_public_user_accounts()[1].account_id,
        10,
        &create_signing_key_for_account1(),
    );
    for tx in [oversized.clone(), user_tx.clone()] {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx))
            .unwrap();
    }

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert!(block.body.transactions.contains(&user_tx));
    assert!(!block.body.transactions.contains(&oversized));
}

#[tokio::test]
async fn unused_declared_gas_is_recredited_after_settlement() {
    // Room for every transfer within the build loop's deadline, however loaded the machine.
    let mut config = setup_sequencer_config();
    config.block_create_timeout = Duration::from_secs(10);
    let mut sequencer = common_setup_with_config(config).await;
    let zone = head_zone(&sequencer).await;
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let sign_key = create_signing_key_for_account1();

    // Six transfers declaring the default 2M-cycle test gas limit each — 12M
    // declared against the 10M block budget. The budget tracks the gas each
    // settlement actually charged, so the padded declarations only occupy the
    // block one at a time and all six fit.
    let transfers: Vec<_> = (0..6_u128)
        .map(|nonce| {
            common::test_utils::create_transaction_native_token_transfer_in(
                &zone, acc1, nonce, acc2, 10, &sign_key,
            )
        })
        .collect();
    for tx in &transfers {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
    }

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, &transfers);
}

#[tokio::test]
async fn a_block_full_of_charged_gas_defers_the_rest() {
    // Room for every transfer within the build loop's deadline, however loaded the machine.
    let mut config = setup_sequencer_config();
    config.block_create_timeout = Duration::from_secs(10);
    let mut sequencer = common_setup_with_config(config).await;
    let zone = head_zone(&sequencer).await;
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let sign_key = create_signing_key_for_account1();

    // A reverted transfer settles first and is charged its whole declared budget — native
    // execution itself burns no cycles, so a settled transfer alone never fills a block. The
    // second transfer declares the full per-block cap: it fits an empty budget, but not on top
    // of what the block already charged — deferred, not dropped. It does not close the block:
    // the third, queued behind it, still makes it.
    let transfers = vec![
        common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &zone,
            acc1,
            0,
            acc2,
            u128::MAX >> 1,
            &sign_key,
            lee::FeeDeclaration::new(acc1, fee_core::market::MAX_GAS_EXEC >> 1, 0, u128::MAX >> 1),
        ),
        common::test_utils::create_transaction_native_token_transfer_with_fees_in(
            &zone,
            acc1,
            1,
            acc2,
            10,
            &sign_key,
            lee::FeeDeclaration::new(acc1, fee_core::market::MAX_GAS_EXEC, 0, u128::MAX >> 1),
        ),
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc2,
            0,
            acc1,
            10,
            &create_signing_key_for_account2(),
        ),
    ];
    for tx in &transfers {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
    }

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, &[transfers[0].clone(), transfers[2].clone()]);
    // One receipt per user transaction; the reverted transfer is charged its whole budget.
    assert_eq!(block.body.receipts.len(), block.body.transactions.len() - 2);
    let receipt = block.body.receipts.first().unwrap();
    assert!(!receipt.success);
    assert_eq!(receipt.fee.gas_exec, fee_core::market::MAX_GAS_EXEC >> 1);

    // Deferred, not dropped: it leads the next block.
    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, &transfers[1..2]);
}

#[tokio::test]
async fn an_over_cap_transaction_is_dropped_not_deferred() {
    // C1: a charged transaction whose declared gas exceeds the caps fits no
    // budget, not even an empty one. The RPC door screens these out, but gossip
    // ingest does not, so the builder must DROP it — deferring it would stall
    // every subsequent block behind it. A normal transfer queued after it must
    // still make the block.
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let sign_key = create_signing_key_for_account1();

    // Declares exec gas one cycle beyond the per-block cap, so it can never fit
    // any block. Origin `Gossip` stands in for the unscreened ingest path.
    let over_cap = common::test_utils::create_transaction_native_token_transfer_with_fees_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &sign_key,
        lee::FeeDeclaration::new(acc1, fee_core::market::MAX_GAS_EXEC + 1, 0, u128::MAX >> 1),
    );
    let normal = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc2,
        0,
        acc1,
        10,
        &create_signing_key_for_account2(),
    );

    sequencer
        .mempool
        .insert((TransactionOrigin::Gossip, over_cap))
        .unwrap();
    sequencer
        .mempool
        .insert((TransactionOrigin::User, normal.clone()))
        .unwrap();

    // The over-cap tx is dropped and the normal transfer still makes the block:
    // the builder did not stall behind the unfittable transaction.
    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, std::slice::from_ref(&normal));

    // Nothing was deferred: the next block carries no user transactions.
    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, &[]);
}

#[test]
fn transaction_pre_check_pass() {
    let tx = common::test_utils::produce_dummy_empty_transaction();
    let result = tx.transaction_stateless_check();

    assert!(result.is_ok());
}

#[tokio::test]
async fn transaction_pre_check_native_transfer_valid() {
    let _sequencer = common_setup().await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key1 = create_signing_key_for_account1();

    let tx =
        common::test_utils::create_transaction_native_token_transfer(acc1, 0, acc2, 10, &sign_key1);
    let result = tx.transaction_stateless_check();

    assert!(result.is_ok());
}

#[tokio::test]
async fn transaction_pre_check_native_transfer_other_signature() {
    let sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key2 = create_signing_key_for_account2();

    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone, acc1, 0, acc2, 10, &sign_key2,
    );

    // Signature is valid, stateless check pass
    let tx = tx.transaction_stateless_check().unwrap();

    // Signature is not from sender. Execution fails
    let result = tx.execute_check_on_state(
        sequencer.chain().lock().await.head_state_mut(),
        0,
        0,
        lee::DevProofs::Allowed,
    );

    assert!(matches!(
        result,
        Err(lee::error::LeeError::InvalidProgramBehavior(
            lee::error::InvalidProgramBehaviorError::NativeTransferFailed(
                lee_core::native_token::TransferError::UnauthorizedSender { .. }
            )
        ))
    ));
}

#[tokio::test]
async fn transaction_pre_check_native_transfer_sent_too_much() {
    let sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key1 = create_signing_key_for_account1();

    let overdraft = initial_public_user_accounts()[0].balance * 2;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone, acc1, 0, acc2, overdraft, &sign_key1,
    );

    let result = tx.transaction_stateless_check();

    // Passed pre-check
    assert!(result.is_ok());

    let result = result.unwrap().execute_check_on_state(
        sequencer.chain().lock().await.head_state_mut(),
        0,
        0,
        lee::DevProofs::Allowed,
    );
    // Balance-sufficiency is checked by the protocol's own transfer implementation.
    let is_failed_at_balance_mismatch = matches!(
        result.err().unwrap(),
        lee::error::LeeError::InvalidProgramBehavior(
            lee::error::InvalidProgramBehaviorError::NativeTransferFailed(
                lee_core::native_token::TransferError::InsufficientBalance { .. }
            )
        )
    );

    assert!(is_failed_at_balance_mismatch);
}

#[tokio::test]
async fn transaction_execute_native_transfer() {
    let sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key1 = create_signing_key_for_account1();

    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone, acc1, 0, acc2, 100, &sign_key1,
    );

    tx.execute_check_on_state(
        sequencer.chain().lock().await.head_state_mut(),
        0,
        0,
        lee::DevProofs::Allowed,
    )
    .unwrap();

    let bal_from = sequencer
        .with_state(
            |s| s.get_account_by_id(acc1).data.native_balance().unwrap(),
            None,
        )
        .await;
    let bal_to = sequencer
        .with_state(
            |s| s.get_account_by_id(acc2).data.native_balance().unwrap(),
            None,
        )
        .await;

    // execute_check_on_state applies the raw diff (no fee settlement), so the
    // balances move by exactly the transferred amount.
    assert_eq!(bal_from, initial_public_user_accounts()[0].balance - 100);
    assert_eq!(bal_to, initial_public_user_accounts()[1].balance + 100);
}

#[tokio::test]
async fn push_tx_into_mempool_fails_until_a_turn_frees_it() {
    let config = SequencerConfig {
        mempool_max_size: 1,
        ..setup_sequencer_config()
    };
    let mut sequencer = common_setup_with_config(config).await;

    let tx = common::test_utils::produce_dummy_empty_transaction();

    // Fill the mempool
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    let other = common::test_utils::create_transaction_native_token_transfer(
        initial_public_user_accounts()[0].account_id,
        0,
        initial_public_user_accounts()[1].account_id,
        10,
        &create_signing_key_for_account1(),
    );
    assert_eq!(
        sequencer
            .mempool
            .insert((TransactionOrigin::User, other))
            .err(),
        Some(crate::Rejected::Underpriced),
        "a full mempool evicts only what a tx outbids"
    );

    // Empty the mempool by producing a block
    sequencer.run_production_turn().await.unwrap();

    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();
}

/// Orphaned transactions were included once, so a full mempool does not drop them.
#[tokio::test]
async fn orphaned_transactions_are_requeued_past_a_full_mempool() {
    let config = SequencerConfig {
        mempool_max_size: 1,
        ..setup_sequencer_config()
    };
    let mut sequencer = start_sequencer(config).await;
    sequencer
        .mempool
        .insert((
            TransactionOrigin::User,
            common::test_utils::produce_dummy_empty_transaction(),
        ))
        .unwrap();
    let orphan = common::test_utils::create_transaction_native_token_transfer(
        initial_public_user_accounts()[0].account_id,
        0,
        initial_public_user_accounts()[1].account_id,
        10,
        &create_signing_key_for_account1(),
    );

    sequencer.resubmit_orphaned(vec![orphan]);

    assert_eq!(sequencer.mempool.len(), 2);
}

#[tokio::test]
async fn build_block_from_mempool() {
    let mut sequencer = common_setup().await;
    let genesis_height = sequencer.chain_height().await.unwrap_or(0);

    let tx = common::test_utils::produce_dummy_empty_transaction();
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();

    let result = sequencer.build_block_from_mempool().await;
    assert!(result.is_ok());
    // Building itself does not advance the head; only apply-after-publish does.
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), genesis_height);
}

/// A live channel sitting at the root config entry, which the tests' updates call finalized.
fn live_channel(keys: Vec<Ed25519PublicKey>) -> LiveChannelConfig {
    LiveChannelConfig {
        keys,
        config_tip: MsgId::root(),
        required_signatures: 1,
        transfer_threshold: 1,
        posting_timeframe: config::default_channel_params().posting_timeframe,
        posting_timeout: config::default_channel_params().posting_timeout,
    }
}

#[tokio::test]
async fn a_stake_only_moves_the_committee_once_it_has_finalized() {
    // Genesis stakes the bootstrap key, so the head wants it accredited already.
    let mut sequencer = common_setup().await;
    let chain = sequencer.chain();
    let finalized = MsgId::root();

    assert!(
        config_target(
            chain.lock().await.final_state(),
            &live_channel(Vec::new()),
            finalized
        )
        .is_none(),
        "an unfinalized stake must not move the committee"
    );

    let genesis = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(
            &lee_core::GENESIS_BLOCK_ID,
        )))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized_as_held(&sequencer.chain(), &genesis).await],
            ..empty_channel_update()
        })
        .await;

    let final_state = chain.lock().await.final_state().clone();
    let wanted = config_target(&final_state, &live_channel(Vec::new()), finalized)
        .expect("the stake is irreversible now, so the committee should follow it");
    assert!(
        config_target(
            &final_state,
            &live_channel(Vec::new()),
            MsgId::from([1; 32])
        )
        .is_none(),
        "no config is targeted while another is still in flight"
    );
    assert!(
        config_target(&final_state, &live_channel(wanted.keys), finalized).is_none(),
        "a committee that already matches must not be resubmitted"
    );
}

#[tokio::test]
async fn replay_transactions_are_rejected_in_the_same_block() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key1 = create_signing_key_for_account1();

    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone, acc1, 0, acc2, 100, &sign_key1,
    );

    // The mempool holds one tx per signer nonce, the first seen
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    assert_eq!(
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .err(),
        Some(crate::Rejected::Occupied)
    );

    // Create block
    sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(
            &sequencer.chain_height().await.unwrap_or(0),
        )))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();

    // Only one user tx should be included; the fee and clock txs are always appended last.
    assert_block_tail(&block, std::slice::from_ref(&tx));
}

#[tokio::test]
async fn replay_transactions_are_rejected_in_different_blocks() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    let sign_key1 = create_signing_key_for_account1();

    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone, acc1, 0, acc2, 100, &sign_key1,
    );

    // The transaction should be included the first time
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(
            &sequencer.chain_height().await.unwrap_or(0),
        )))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    assert_block_tail(&block, std::slice::from_ref(&tx));

    // Add same transaction should fail
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(
            &sequencer.chain_height().await.unwrap_or(0),
        )))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    // The replay is rejected, so only the fee and clock txs are in the block.
    assert_block_tail(&block, &[]);
}

#[tokio::test]
async fn restart_from_storage() {
    let config = setup_sequencer_config();
    let acc1_account_id = initial_public_user_accounts()[0].account_id;
    let acc2_account_id = initial_public_user_accounts()[1].account_id;
    let balance_to_move = 13;

    // In the following code block a transaction will be processed that moves `balance_to_move`
    // from `acc_1` to `acc_2`. The block created with that transaction will be kept stored in
    // the temporary directory for the block storage of this test.
    let storage_weak = {
        let mut sequencer = start_sequencer(config.clone()).await;
        let zone = head_zone(&sequencer).await;
        let signing_key = create_signing_key_for_account1();

        let tx = common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc1_account_id,
            0,
            acc2_account_id,
            balance_to_move,
            &signing_key,
        );

        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
        sequencer.run_production_turn().await.unwrap();
        let block = sequencer
            .storage_ref
            .ask(Get::<BlockRecord>::new(BigEndian::new(
                &sequencer.chain_height().await.unwrap_or(0),
            )))
            .await
            .unwrap()
            .map(|record| record.block)
            .unwrap();
        assert_block_tail(&block, std::slice::from_ref(&tx));
        sequencer.storage_ref.downgrade()
    };
    storage_weak.wait_for_shutdown_with_result(|_| ()).await;

    // Instantiating a new sequencer from the same config. This should load the existing block
    // with the above transaction and update the state to reflect that.
    let sequencer = start_sequencer(config.clone()).await;
    let balance_acc_1 = sequencer
        .with_state(
            |s| {
                s.get_account_by_id(acc1_account_id)
                    .data
                    .native_balance()
                    .unwrap()
            },
            None,
        )
        .await;
    let balance_acc_2 = sequencer
        .with_state(
            |s| {
                s.get_account_by_id(acc2_account_id)
                    .data
                    .native_balance()
                    .unwrap()
            },
            None,
        )
        .await;

    // Balances should be consistent with the stored block: the recipient
    // gained exactly the transfer; the sender also paid a real fee.
    assert!(balance_acc_1 < initial_public_user_accounts()[0].balance - balance_to_move);
    assert_eq!(
        balance_acc_2,
        initial_public_user_accounts()[1].balance + balance_to_move
    );
}

#[tokio::test]
async fn get_pending_blocks() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    sequencer.run_production_turn().await.unwrap();
    sequencer.run_production_turn().await.unwrap();
    sequencer.run_production_turn().await.unwrap();
    assert_eq!(sequencer.get_pending_blocks().await.unwrap().len(), 4);
}

#[tokio::test]
async fn produce_block_with_correct_prev_meta_after_restart() {
    let config = setup_sequencer_config();
    let acc1_account_id = initial_public_user_accounts()[0].account_id;
    let acc2_account_id = initial_public_user_accounts()[1].account_id;

    // Step 1: Create initial database with some block metadata
    let (storage_weak, expected_prev_meta) = {
        let mut sequencer = start_sequencer(config.clone()).await;
        let zone = head_zone(&sequencer).await;

        let signing_key = create_signing_key_for_account1();

        // Add a transaction and produce a block to set up block metadata
        let tx = common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc1_account_id,
            0,
            acc2_account_id,
            100,
            &signing_key,
        );

        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx))
            .unwrap();
        sequencer.run_production_turn().await.unwrap();

        // Get the metadata of the last block produced
        let meta = sequencer
            .storage_ref
            .ask(GetLast::<BlockRecord>::new())
            .await
            .unwrap()
            .map(|(_block_id, record)| BlockMeta::from(&record.block))
            .unwrap();
        (sequencer.storage_ref.downgrade(), meta)
    };
    storage_weak.wait_for_shutdown_with_result(|_| ()).await;

    // Step 2: Restart sequencer from the same storage
    let mut sequencer = start_sequencer(config.clone()).await;
    let zone = head_zone(&sequencer).await;

    // Step 3: Submit a new transaction
    let signing_key = create_signing_key_for_account1();
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1_account_id,
        1, // Next nonce
        acc2_account_id,
        50,
        &signing_key,
    );

    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();

    // Step 4: Produce new block
    sequencer.run_production_turn().await.unwrap();

    // Step 5: Verify the new block has correct previous block metadata
    let new_block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(
            &sequencer.chain_height().await.unwrap_or(0),
        )))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();

    assert_eq!(
        new_block.header.prev_block_hash, expected_prev_meta.hash,
        "New block's prev_block_hash should match the stored metadata hash"
    );
    assert_block_tail(&new_block, std::slice::from_ref(&tx));
}

#[tokio::test]
async fn user_tx_that_chain_calls_clock_reverts() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;

    let clock_reader = test_programs::clock_reader();

    // Deploy `clock_reader` at the header account `clock_reader_id`, which signs for its own
    // header.
    // A funded genesis account signs and pays both deployment fees.
    let payer = &initial_pub_accounts_private_keys()[0];
    let payer_signer = TestSigner::from(&payer.secret);
    let segment_key = TestSigner::new(210);
    let segment_id = segment_key.account_id();
    let header_key = TestSigner::new(211);
    let clock_reader_id = header_key.account_id();

    // Segments only ever hold `user_elf`.
    let user_elf = clock_reader.user_elf().expect("valid ProgramBinary");
    let segment = Actor::new(segment_id, lee_core::program::PROGRAM_LOADER_ACCOUNT_ID);
    let segment_message = lee::public_transaction::Message::try_new_with_fees(
        segment,
        lee::test_utils::signed_by(
            vec![segment],
            signer_nonces(
                &[&segment_key, &payer_signer],
                vec![lee_core::account::Nonce(0), lee_core::account::Nonce(0)],
            )
            .keys()
            .copied(),
        ),
        signer_nonces(
            &[&segment_key, &payer_signer],
            vec![lee_core::account::Nonce(0), lee_core::account::Nonce(0)],
        ),
        program_loader_core::Message::WriteSegment {
            bytecode: user_elf,
            next_segment: None,
        },
        common::test_utils::test_fee_declaration(payer.account_id),
    )
    .expect("WriteSegment message should always be serializable");
    let segment_witness_set =
        witness_for_zone(&segment_message, &zone, &[&segment_key, &payer_signer]);
    let segment_tx = LeeTransaction::Public(lee::PublicTransaction::new(
        segment_message,
        segment_witness_set,
    ));
    sequencer
        .mempool
        .insert((TransactionOrigin::User, segment_tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();

    let header = Actor::new(
        clock_reader_id,
        lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
    );
    let header_message = lee::public_transaction::Message::try_new_with_fees(
        header,
        lee::test_utils::signed_by(
            vec![header],
            signer_nonces(
                &[&header_key, &payer_signer],
                vec![lee_core::account::Nonce(0), lee_core::account::Nonce(1)],
            )
            .keys()
            .copied(),
        ),
        signer_nonces(
            &[&header_key, &payer_signer],
            vec![lee_core::account::Nonce(0), lee_core::account::Nonce(1)],
        ),
        program_loader_core::Message::CreateHeader {
            first_segment: segment_id,
            immutable: true,
        },
        common::test_utils::test_fee_declaration(payer.account_id),
    )
    .expect("CreateHeader message should always be serializable");
    let header_witness_set =
        witness_for_zone(&header_message, &zone, &[&header_key, &payer_signer]);
    let deploy_tx = LeeTransaction::Public(lee::PublicTransaction::new(
        header_message,
        header_witness_set,
    ));
    sequencer
        .mempool
        .insert((TransactionOrigin::User, deploy_tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();

    // A funded payer calls `clock_reader`, which forwards `clock_message` to the clock.
    let clock = system_accounts::clock_actor();
    let caller = Actor::new(payer.account_id, clock_reader_id);
    let user_tx = |clock_message: &clock_core::Message, nonce: u128| {
        let message = lee::public_transaction::Message::try_new_with_fees(
            caller,
            lee::test_utils::signed_by(vec![caller, clock], [payer_signer.account_id()]),
            signer_nonces(&[&payer_signer], vec![lee_core::account::Nonce(nonce)]),
            clock_message,
            common::test_utils::test_fee_declaration(payer.account_id),
        )
        .expect("Clock message should always be serializable");
        let witness_set = witness_for_zone(&message, &zone, &[&payer_signer]);
        LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set))
    };

    // A tick for the block being produced passes the clock's own check, so only the
    // restricted-account guard can stop it: it is included as a paid revert.
    let tick_block_id = sequencer.chain_height().await.unwrap_or(0) + 1;
    let tick = user_tx(
        &clock_core::Message::Tick {
            timestamp: 0,
            block_id: tick_block_id,
        },
        2,
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tick.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block = block_at(&sequencer, tick_block_id)
        .await
        .expect("The turn should produce the tick's block");
    let at = block
        .body
        .transactions
        .iter()
        .position(|tx| *tx == tick)
        .expect("the tick is included");
    assert!(!block.body.receipts[at].success);

    // The same transaction with a read-only message is included, so the setup is sound. The
    // revert spent nonce 2.
    let read = user_tx(&clock_core::Message::ReadBlockId { granularity: 1 }, 3);
    sequencer
        .mempool
        .insert((TransactionOrigin::User, read.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block = block_at(&sequencer, tick_block_id + 1)
        .await
        .expect("The turn should produce a block");
    assert_block_tail(&block, &[read]);
}

#[tokio::test]
async fn block_production_aborts_when_clock_account_data_is_corrupted() {
    let mut sequencer = common_setup().await;

    // Corrupt the clock account's clock actor state so deserialization fails.
    let clock_program_id = programs::clock_account_id();
    let clock_account_id = system_accounts::clock_account_id();
    let mut corrupted = sequencer
        .with_state(|s| s.get_account_by_id(clock_account_id), None)
        .await;
    corrupted
        .data
        .set_actor_state(clock_program_id, vec![0xff; 3].into());
    sequencer
        .chain()
        .lock()
        .await
        .head_state_mut()
        .force_insert_account(clock_account_id, corrupted);

    // Push a dummy transaction so the mempool is non-empty.
    let tx = common::test_utils::produce_dummy_empty_transaction();
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();

    // Block production must fail because the appended clock tx cannot execute.
    let result = sequencer.run_production_turn().await;
    assert!(
        result.is_err(),
        "Block production should abort when clock account data is corrupted"
    );
}

/// Builds a [`V03State`] with the clock program and `program` registered, the clock account
/// initialized, and the clock advanced to `clock_timestamp` so that reads of the clock
/// observe it.
fn state_with_clock_and_program(program: Program, clock_timestamp: u64) -> V03State {
    let program_id = AccountId::for_test_program(program.id());
    let mut state = V03State::new().with_programs_at([
        (programs::clock_account_id(), programs::clock(), true),
        (program_id, program, true),
    ]);
    state.force_insert_account(
        system_accounts::clock_account_id(),
        system_accounts::clock_account(),
    );
    state
        .transition_from_public_transaction(
            &clock_invocation(1, clock_timestamp),
            1,
            clock_timestamp,
        )
        .expect("Clock invocation should advance the clock");
    state
}

fn time_locked_transfer_transaction(
    from: AccountId,
    from_key: &TestSigner,
    from_nonce: u128,
    to: AccountId,
    amount: u128,
    deadline: u64,
) -> PublicTransaction {
    let program_id = AccountId::for_test_program(test_programs::time_locked_transfer().id());
    let payer = Actor::new(from, program_id);
    let message = lee::public_transaction::Message::try_new(
        payer,
        lee::test_utils::signed_by(
            vec![
                payer,
                Actor::native_balance(from),
                Actor::native_balance(to),
            ],
            [from],
        ),
        BTreeMap::from([(from, Nonce(from_nonce))]),
        (amount, deadline, to),
    )
    .unwrap();
    let witness_set = witness_for(&message, &[from_key]);
    PublicTransaction::new(message, witness_set)
}

#[test]
fn time_locked_transfer_succeeds_when_deadline_has_passed() {
    let clock_timestamp = 600;
    let mut state =
        state_with_clock_and_program(test_programs::time_locked_transfer(), clock_timestamp);

    let recipient_id = AccountId::new([42; 32]);
    let key1 = TestSigner::new(1);
    let sender_id = key1.account_id();
    state.force_insert_account(sender_id, Account::funded(100));
    state.force_insert_account(recipient_id, Account::default());

    let amount = 100;
    // Deadline is in the past relative to the block, so the transfer is unlocked.
    let deadline = 0;

    let tx = time_locked_transfer_transaction(sender_id, &key1, 0, recipient_id, amount, deadline);

    state
        .transition_from_public_transaction(&tx, 2, clock_timestamp)
        .unwrap();

    // Balances changed.
    assert_eq!(
        state
            .get_account_by_id(sender_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .get_account_by_id(recipient_id)
            .data
            .native_balance()
            .unwrap(),
        100
    );
}

#[test]
fn time_locked_transfer_fails_when_deadline_is_in_the_future() {
    let clock_timestamp = 600;
    let mut state =
        state_with_clock_and_program(test_programs::time_locked_transfer(), clock_timestamp);

    let recipient_id = AccountId::new([42; 32]);
    let key1 = TestSigner::new(1);
    let sender_id = key1.account_id();
    state.force_insert_account(sender_id, Account::funded(100));
    state.force_insert_account(recipient_id, Account::default());

    let amount = 100;
    // Far-future deadline: the block's timestamp is outside the program's validity window.
    let deadline = u64::MAX;

    let tx = time_locked_transfer_transaction(sender_id, &key1, 0, recipient_id, amount, deadline);

    let result = state.transition_from_public_transaction(&tx, 2, clock_timestamp);

    assert!(
        matches!(result, Err(lee::error::LeeError::OutOfValidityWindow)),
        "Transfer should fail when deadline is in the future, got {result:?}"
    );
    // Balances unchanged.
    assert_eq!(
        state
            .get_account_by_id(sender_id)
            .data
            .native_balance()
            .unwrap(),
        100
    );
    assert_eq!(
        state
            .get_account_by_id(recipient_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
}

/// Sends `message` to the clock from the `clock_reader` guest and returns the reply it stored.
fn clock_reply_to_guest(
    clock: clock_core::ClockAccountData,
    message: clock_core::Message,
) -> clock_core::Reply {
    let clock_reader = test_programs::clock_reader();
    let clock_reader_id = AccountId::for_test_program(clock_reader.id());
    let mut state = V03State::new().with_programs_at([
        (programs::clock_account_id(), programs::clock(), true),
        (clock_reader_id, clock_reader, true),
    ]);
    state.force_insert_account(
        system_accounts::clock_account_id(),
        Account::default().with_actor_state(programs::clock_account_id(), clock.to_bytes().into()),
    );
    let reader = Actor::new(AccountId::new([7; 32]), clock_reader_id);
    state.force_insert_account(reader.account_id, Account::default());
    let tx_message = lee::public_transaction::Message::try_new(
        reader,
        lee::test_utils::signed_by(vec![reader, system_accounts::clock_actor()], []),
        BTreeMap::new(),
        message,
    )
    .unwrap();
    let tx = PublicTransaction::new(
        tx_message,
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    );
    state
        .transition_from_public_transaction(&tx, 100, clock.timestamp)
        .unwrap();
    borsh::from_slice(
        state
            .get_account_by_id(reader.account_id)
            .data
            .actor_state(clock_reader_id)
            .as_ref(),
    )
    .unwrap()
}

#[test]
fn a_guest_reading_the_clock_receives_the_rounded_value() {
    let clock = clock_core::ClockAccountData {
        block_id: 57,
        timestamp: 125_400,
    };

    assert_eq!(
        clock_reply_to_guest(clock, clock_core::Message::ReadBlockId { granularity: 50 }),
        clock_core::Reply::BlockId(50)
    );
    assert_eq!(
        clock_reply_to_guest(
            clock,
            clock_core::Message::ReadTimestamp { granularity: 1_000 }
        ),
        clock_core::Reply::Timestamp(125_000)
    );
}

fn cooldown_data(cooldown_ms: u64, last_run_timestamp: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(&cooldown_ms.to_le_bytes());
    buf.extend_from_slice(&last_run_timestamp.to_le_bytes());
    buf
}

fn cooldown_transaction(state_id: AccountId) -> PublicTransaction {
    let program_id = AccountId::for_test_program(test_programs::cooldown().id());
    let state = Actor::new(state_id, program_id);
    let message = lee::public_transaction::Message::try_new(
        state,
        lee::test_utils::signed_by(vec![state, system_accounts::clock_actor()], []),
        BTreeMap::new(),
        (),
    )
    .unwrap();
    let witness_set = witness_for(&message, &[]);
    PublicTransaction::new(message, witness_set)
}

#[test]
fn cooldown_opens_after_the_cooldown_elapses() {
    let state_id = AccountId::new([99; 32]);

    let genesis_timestamp = 1000;
    let cooldown_ms = 500;
    // Last run was at genesis, so any timestamp >= genesis + cooldown should work.
    let last_run_timestamp = genesis_timestamp;

    // Advance the clock so the cooldown check reads an updated timestamp.
    let block_timestamp = genesis_timestamp + cooldown_ms;
    let mut state = state_with_clock_and_program(test_programs::cooldown(), block_timestamp);

    state.force_insert_account(
        state_id,
        Account::default().with_actor_state(
            AccountId::for_test_program(test_programs::cooldown().id()),
            cooldown_data(cooldown_ms, last_run_timestamp).into(),
        ),
    );

    let tx = cooldown_transaction(state_id);

    state
        .transition_from_public_transaction(&tx, 2, block_timestamp)
        .unwrap();

    assert_eq!(
        state
            .get_account_by_id(state_id)
            .data
            .actor_state(AccountId::for_test_program(test_programs::cooldown().id()))
            .as_ref(),
        cooldown_data(cooldown_ms, block_timestamp)
    );
}

#[test]
fn cooldown_rejects_before_the_cooldown_elapses() {
    let state_id = AccountId::new([99; 32]);

    let genesis_timestamp = 1000;
    let cooldown_ms = 500;
    let last_run_timestamp = genesis_timestamp;

    // Timestamp is only 100ms after the last run, well within the 500ms cooldown.
    let block_timestamp = genesis_timestamp + 100;
    let mut state = state_with_clock_and_program(test_programs::cooldown(), block_timestamp);

    state.force_insert_account(
        state_id,
        Account::default().with_actor_state(
            AccountId::for_test_program(test_programs::cooldown().id()),
            cooldown_data(cooldown_ms, last_run_timestamp).into(),
        ),
    );

    let tx = cooldown_transaction(state_id);

    let result = state.transition_from_public_transaction(&tx, 2, block_timestamp);

    assert!(
        result.is_err(),
        "The program should fail during the cooldown period"
    );
    assert_eq!(
        state
            .get_account_by_id(state_id)
            .data
            .actor_state(AccountId::for_test_program(test_programs::cooldown().id()))
            .as_ref(),
        cooldown_data(cooldown_ms, last_run_timestamp)
    );
}

#[test]
fn resubmittable_txs_drops_clock_and_bridge_deposits() {
    let user_tx = common::test_utils::produce_dummy_empty_transaction();
    let deposit_tx = build_bridge_deposit_tx_from_event(&PendingDepositEventRecord {
        deposit_op_id: HashType([13; 32]),
        source_tx_hash: HashType([7; 32]),
        amount: 1,
        metadata: borsh::to_vec(&DepositMetadata {
            recipient: DepositRecipient::Identified(create_signing_key_for_account1().evidence()),
        })
        .unwrap(),
    })
    .unwrap();
    let withdraw_tx = {
        let bridge = Actor::new(
            system_accounts::bridge_account_id(),
            programs::bridge_account_id(),
        );
        let message = lee::public_transaction::Message::try_new(
            bridge,
            lee::test_utils::signed_by(vec![bridge], []),
            BTreeMap::new(),
            bridge_core::Message::Withdraw {
                amount: 1,
                bedrock_account_pk: [0; 32],
            },
        )
        .unwrap();
        LeeTransaction::Public(PublicTransaction::new(
            message,
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ))
    };

    let release_tx = {
        let config = Actor::new(
            system_accounts::sequencer_stake_config_account_id(),
            programs::sequencer_stake_account_id(),
        );
        let message = lee::public_transaction::Message::try_new(
            config,
            [(config, lee::Authority::None)],
            BTreeMap::new(),
            sequencer_stake_core::Message::FinalizeUnstake {
                sequencer_key: test_sequencer_key(0x46),
            },
        )
        .unwrap();
        LeeTransaction::Public(PublicTransaction::new(
            message,
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ))
    };

    let block = common::test_utils::produce_dummy_block(
        2,
        Some(HashType([1; 32])),
        vec![user_tx.clone(), deposit_tx, release_tx, withdraw_tx.clone()],
    );

    // The trailing clock tx, the sequencer-generated deposit and the
    // sequencer-built stake release are dropped; user txs (withdrawals
    // included) are returned.
    assert_eq!(resubmittable_txs(&block), vec![user_tx, withdraw_tx]);
}

/// An approved change can't be rebuilt, so a rewind returns it; the producer rebuilds `Apply`.
#[test]
fn resubmittable_txs_keeps_an_approved_system_change_and_drops_apply() {
    let schedule = system_upgrader_tx(&system_upgrader_core::Message::Schedule {
        name: programs::CLOCK_NAME,
        first_segment: AccountId::new([1; 32]),
        image_id: [0; 8],
        immutable: false,
        activation_height: 5,
        approvals: vec![],
    });
    let apply = system_upgrader_tx(&system_upgrader_core::Message::Apply {
        name: programs::CLOCK_NAME,
        activation_height: 5,
    });

    let block = common::test_utils::produce_dummy_block(
        2,
        Some(HashType([1; 32])),
        vec![schedule.clone(), apply],
    );

    assert_eq!(resubmittable_txs(&block), vec![schedule]);
}

#[test]
fn resubmittable_txs_of_blocks_without_user_txs_is_empty() {
    // No transactions at all (not even the mandatory clock tx).
    let empty = HashableBlockData {
        receipts: Vec::new(),
        block_id: 1,
        prev_block_hash: HashType([0; 32]),
        timestamp: 0,
        transactions: vec![],
    }
    .into_pending_block();
    assert!(resubmittable_txs(&empty).is_empty());

    let clock_only = common::test_utils::produce_dummy_block(1, None, vec![]);
    assert!(resubmittable_txs(&clock_only).is_empty());
}

#[tokio::test]
async fn follow_update_persists_the_blocks_it_adopts() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");

    let peer_block = common::test_utils::produce_dummy_block(2, Some(genesis_meta.hash), vec![]);
    let pin = sequencer.chain().lock().await.pin();
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&peer_block, pin)]),
            ..empty_channel_update()
        })
        .await;

    assert!(block_at(&sequencer, 2).await.is_some());
}

/// A publish that never reaches the channel leaves the head and the pin where
/// they were, so the next turn builds the same height again.
#[tokio::test]
async fn a_failed_publish_leaves_the_head_and_the_pin_alone() {
    let config = setup_sequencer_config();
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(config, channel.clone()).await;
    let zone = head_zone(&sequencer).await;

    let first = sequencer.run_production_turn().await.unwrap();
    let pin = sequencer.chain().lock().await.pin();

    channel.serve(CannedChannel {
        publish_fails: true,
        ..CannedChannel::empty()
    });
    sequencer
        .mempool
        .insert((
            TransactionOrigin::User,
            common::test_utils::create_transaction_native_token_transfer_in(
                &zone,
                initial_public_user_accounts()[0].account_id,
                0,
                initial_public_user_accounts()[1].account_id,
                10,
                &create_signing_key_for_account1(),
            ),
        ))
        .unwrap();
    let failed = sequencer.run_production_turn().await;
    assert!(failed.is_err(), "the canned publish failure must surface");
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), first);
    assert_eq!(sequencer.chain().lock().await.pin(), pin);
    assert_eq!(sequencer.mempool.len(), 1, "the user transaction is kept");
}

/// A block is chained on the pin its head was built on, so a tip that moved
/// between building and publishing refuses the inscription instead of taking
/// a height the channel already carries.
#[tokio::test]
async fn a_block_is_refused_when_the_channel_tip_moved_under_it() {
    let config = setup_sequencer_config();
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(config, channel.clone()).await;

    let first = sequencer.run_production_turn().await.unwrap();

    // Someone else's inscription took the tip since our head was built.
    channel.serve(CannedChannel {
        tip: Some(MsgId::from([42_u8; 32])),
        ..CannedChannel::empty()
    });

    let refused = sequencer.run_production_turn().await;
    assert!(
        refused.is_err(),
        "a block chained on a stale entry must not be inscribed"
    );
    assert_eq!(
        sequencer.chain_height().await.unwrap_or(0),
        first,
        "the head is unchanged"
    );
}

/// An entry without a block (garbage, an empty payload) owns the channel tip
/// without moving the head. The pin follows it, so the next block lands on
/// the junk entry, its content chained on the last valid block.
#[tokio::test]
async fn production_chains_on_a_garbage_entry_at_the_tip() {
    let config = setup_sequencer_config();
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(config, channel.clone()).await;

    let first = sequencer.run_production_turn().await.unwrap();

    let junk = MsgId::from([42_u8; 32]);
    let pin = sequencer.chain().lock().await.pin();
    channel.serve(CannedChannel {
        tip: Some(junk),
        ..CannedChannel::empty()
    });
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![ChannelEntry {
                msg: junk,
                parent: pin,
                block: None,
                finally_absent_keys: BTreeSet::new(),
                final_slot: None,
                final_index: None,
                pinned_notes: std::collections::BTreeSet::new(),
            }]),
            ..empty_channel_update()
        })
        .await;
    assert_eq!(sequencer.chain().lock().await.pin(), junk);

    let next = sequencer
        .run_production_turn()
        .await
        .expect("the pin must follow the channel tip past a garbage entry");
    assert_eq!(next, first + 1, "the junk owns no height");
    let chain = sequencer.chain();
    let chain = chain.lock().await;
    assert_eq!(chain.view().last().unwrap().parent, junk);
}

/// A conflict that drops our newest block rewinds the head and the pin onto
/// what the channel kept, and the next block takes the freed height.
#[tokio::test]
async fn a_conflict_dropping_our_newest_block_rewinds_the_head_and_the_pin() {
    let config = setup_sequencer_config();
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(config, channel.clone()).await;

    sequencer.run_production_turn().await.unwrap();
    let dropped = sequencer.run_production_turn().await.unwrap();
    let kept = sequencer.chain().lock().await.view()[..2].to_vec();
    let block2_msg = kept[1].msg;

    channel.serve(CannedChannel {
        tip: Some(block2_msg),
        ..CannedChannel::empty()
    });
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: kept,
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    assert_eq!(sequencer.chain().lock().await.pin(), block2_msg);
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), dropped - 1);
    assert_eq!(
        sequencer.run_production_turn().await.unwrap(),
        dropped,
        "the next block retakes the freed height on the surviving entry"
    );
}

/// A conflict that drops only a garbage entry moves the pin back without
/// touching the head.
#[tokio::test]
async fn a_conflict_dropping_a_garbage_entry_rewinds_only_the_pin() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    let first = sequencer.run_production_turn().await.unwrap();
    let kept = sequencer.chain().lock().await.view().to_vec();
    let pin = kept.last().unwrap().msg;

    let junk = MsgId::from([42_u8; 32]);
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![ChannelEntry {
                msg: junk,
                parent: pin,
                block: None,
                finally_absent_keys: BTreeSet::new(),
                final_slot: None,
                final_index: None,
                pinned_notes: std::collections::BTreeSet::new(),
            }]),
            ..empty_channel_update()
        })
        .await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: kept,
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    assert_eq!(sequencer.chain().lock().await.pin(), pin);
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), first);
    sequencer
        .run_production_turn()
        .await
        .expect("the next block must pin on the block the garbage sat on");
}

/// A fully finalized view still pins, on the newest finalized entry.
#[tokio::test]
async fn the_pin_stays_on_a_finalized_entry() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    let finalized = finalized_as_held(&sequencer.chain(), &block2).await;
    let block2_msg = finalized.msg;

    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;

    let chain = sequencer.chain();
    {
        let chain = chain.lock().await;
        assert!(chain.view().is_empty());
        assert_eq!(
            chain.pin(),
            block2_msg,
            "the finalized entry carries the pin"
        );
    }
    sequencer
        .run_production_turn()
        .await
        .expect("the next block must pin on the finalized tip");
}

#[tokio::test]
async fn follow_update_records_deposits_for_the_production_drain() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    let recipient = DepositRecipient::Identified(create_signing_key_for_account1().evidence());
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let deposit = DepositInfo {
        op_id: [21; 32],
        tx_hash: TxHash::from([9; 32]),
        channel_id: ChannelId::from([0; 32]),
        inputs: Inputs::empty(),
        amount: 5,
        metadata: Metadata::new_unchecked(metadata),
        notes: DepositRecreatedNotes::default(),
    };

    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;

    let pending = pending_deposits(&sequencer.storage_ref).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].deposit_op_id, HashType([21; 32]));
}

/// A deposit of `amount` to the first test account, its value re-created as
/// the channel notes `notes`.
fn deposit_info(op_id: [u8; 32], amount: u64, notes: &[NoteId]) -> DepositInfo {
    let recipient = DepositRecipient::Identified(create_signing_key_for_account1().evidence());
    deposit_info_to(op_id, amount, notes, recipient)
}

fn deposit_info_to(
    op_id: [u8; 32],
    amount: u64,
    notes: &[NoteId],
    recipient: DepositRecipient,
) -> DepositInfo {
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let notes: Vec<DepositNote> = notes
        .iter()
        .map(|&note_id| DepositNote {
            note_id,
            value: amount,
            pk: ZkPublicKey::from(num_bigint::BigUint::from(1_u8)),
        })
        .collect();
    DepositInfo {
        op_id,
        tx_hash: TxHash::from([9; 32]),
        channel_id: ChannelId::from([0; 32]),
        inputs: Inputs::empty(),
        amount,
        metadata: Metadata::new_unchecked(metadata),
        notes: DepositRecreatedNotes::try_from(notes).expect("deposit notes fit"),
    }
}

/// A distinct channel note id per `seed`.
fn channel_note(seed: u8) -> NoteId {
    Utxo::new(
        [seed; 32],
        0,
        Note::new(1, ZkPublicKey::from(num_bigint::BigUint::from(1_u8))),
    )
    .id()
}

/// How many times the block mints `op_id`'s deposit of `amount`.
fn mint_count(block: &Block, op_id: [u8; 32], amount: u64) -> usize {
    block
        .body
        .transactions
        .iter()
        .filter(|tx| tx_is_bridge_deposit(tx, op_id, amount))
        .count()
}

#[tokio::test]
async fn an_observed_deposit_mints_in_a_block_pinned_on_its_notes() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x5d; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&block, op_id, 5),
        1,
        "the observed deposit is minted"
    );
    assert_eq!(
        pins.lock().unwrap().last(),
        Some(&vec![note]),
        "the block is published pinned on the deposit's note"
    );
}

/// A node that observed a deposit and minted it in the block it produced, with
/// that deposit and block.
async fn sequencer_minting_an_observed_deposit() -> (
    SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    DepositInfo,
    Block,
) {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;
    let deposit = deposit_info([0x5d; 32], 5, &[note]);
    sequencer
        .on_observed_deposits(std::slice::from_ref(&deposit))
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");

    (sequencer, deposit, block)
}

/// Whether this node signs a peer's pin of `block` on `deposit`'s notes.
async fn signs_peer_pin(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    block: &Block,
    deposit: &DepositInfo,
) -> bool {
    let peer = Ed25519Key::from_bytes(&[8; 32]);
    let signer = &sequencer.channel_signer;
    signer
        .tell(sequencer_channel_signing_actor::protocol::ChannelView {
            live_keys: vec![
                sequencer.channel_signing_key.public_key(),
                peer.public_key(),
            ],
            required_signatures: 1,
            transfer_signatures: 2,
            target: None,
        })
        .await
        .expect("the channel-signing actor should accept a view");
    let (publisher, mut outbound) = tokio::sync::mpsc::channel(8);
    signer
        .tell(sequencer_channel_signing_actor::protocol::SetPublisher(
            publisher,
        ))
        .await
        .expect("the channel-signing actor should accept a publisher");

    let channel_id = sequencer.sequencer_config.bedrock_config.channel_id;
    let pin = Ops::new(
        logos_blockchain_zone_sdk::core::era::ForkDigest::new([0; 32]),
        [
            Op::ChannelInscribe(InscriptionOp {
                channel_id,
                inscription: Inscription::new_unchecked(borsh::to_vec(block).unwrap()),
                parent: MsgId::root(),
                signer: peer.public_key().into_unverified(),
            }),
            Op::ChannelTransfer(ChannelTransferOp {
                channel_id,
                inputs: Inputs::try_new(
                    deposit
                        .notes
                        .iter()
                        .map(|note| note.note_id)
                        .collect::<Vec<_>>(),
                )
                .expect("the deposit's notes fit"),
                outputs: Outputs::try_new(
                    deposit
                        .notes
                        .iter()
                        .map(|note| Note::new(note.value, note.pk))
                        .collect::<Vec<_>>(),
                )
                .expect("the deposit's notes fit"),
            }),
        ],
    );
    signer
        .ask(sequencer_channel_signing_actor::protocol::Wire::Draft(
            sequencer_channel_signing_actor::protocol::Draft { tx: Box::new(pin) },
        ))
        .await
        .expect("the channel-signing actor should accept a draft");

    matches!(
        outbound.try_recv(),
        Ok(sequencer_channel_signing_actor::protocol::Wire::Signature(
            _
        ))
    )
}

#[tokio::test]
async fn a_peer_pin_of_an_observed_deposit_is_signed() {
    let (sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;

    assert!(signs_peer_pin(&sequencer, &block, &deposit).await);
}

/// A proposer whose L1 finality lags may still pin a deposit this node saw
/// finalize.
#[tokio::test]
async fn a_peer_pin_of_a_deposit_final_on_l1_is_still_signed() {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit.clone())],
            ..empty_channel_update()
        })
        .await;

    assert!(signs_peer_pin(&sequencer, &block, &deposit).await);
}

#[tokio::test]
async fn a_peer_pin_of_a_deposit_minted_in_a_final_block_is_not_signed() {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;
    // The pin rides in the inscription's L1 tx, so the deposit is final with the block.
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized_as_held(&sequencer.chain(), &block).await],
            deposits: vec![(EARLY, deposit.clone())],
            ..empty_channel_update()
        })
        .await;

    assert!(!signs_peer_pin(&sequencer, &block, &deposit).await);
}

/// The final tip after a block minting a deposit finalizes at slot 10 with the deposit just before
/// or just after it, delivered in one update, in two, or the same update twice.
async fn final_tip_after(deposit_first: bool, delivery: Delivery) -> Option<u64> {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;
    let mut entry = finalized_as_held(&sequencer.chain(), &block).await;
    entry.final_slot = Some(10);
    entry.final_index = Some(1);
    let deposit_at = L1Order {
        slot: 10,
        index: if deposit_first { 0 } else { 2 },
    };
    let both = ChannelUpdate {
        finalized: vec![entry.clone()],
        deposits: vec![(deposit_at, deposit.clone())],
        ..empty_channel_update()
    };
    let updates = match delivery {
        Delivery::Batched => vec![both],
        Delivery::ReadTwice => vec![both.clone(), both],
        Delivery::Split => {
            let deposit_update = ChannelUpdate {
                deposits: vec![(deposit_at, deposit)],
                ..empty_channel_update()
            };
            let entry_update = ChannelUpdate {
                finalized: vec![entry],
                ..empty_channel_update()
            };
            if deposit_first {
                vec![deposit_update, entry_update]
            } else {
                vec![entry_update, deposit_update]
            }
        }
    };
    for update in &updates {
        sequencer.on_channel_update(update).await;
    }
    let final_tip = sequencer.chain().lock().await.final_tip();
    final_tip.map(|tip| tip.block_id)
}

/// The head tip after the view is re-read as genesis and then `block`, which mints `deposit`,
/// pinned on its notes or not.
async fn head_tip_with_peer_mint(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    deposit: &DepositInfo,
    block: &Block,
    pinned: bool,
) -> Option<u64> {
    let genesis = block_at(sequencer, GENESIS_BLOCK_ID)
        .await
        .expect("the store is seeded with genesis");
    let genesis_entry = entry_of(&genesis, MsgId::root());
    let mut mint = entry_of(block, genesis_entry.msg);
    if pinned {
        mint.pinned_notes = deposit
            .notes
            .iter()
            .map(|note| chain_state::note_key(&note.note_id))
            .collect();
    }
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: vec![genesis_entry, mint],
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;
    let head_tip = sequencer.chain().lock().await.head_tip();
    head_tip.map(|tip| tip.block_id)
}

#[tokio::test]
async fn our_pinned_block_minting_an_observed_deposit_enters_our_head() {
    let (sequencer, _deposit, block) = sequencer_minting_an_observed_deposit().await;

    let head_tip = sequencer.chain().lock().await.head_tip();
    assert_eq!(
        head_tip.map(|tip| tip.block_id),
        Some(block.header.block_id)
    );
}

/// The deposit stays recorded, as after a reorg that dropped it with no update: it backs no
/// unpinned mint, so this node's head matches one that never saw it.
#[tokio::test]
async fn an_unpinned_mint_of_an_unfinal_deposit_stays_out_of_the_head() {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;

    assert_eq!(
        head_tip_with_peer_mint(&mut sequencer, &deposit, &block, false).await,
        Some(GENESIS_BLOCK_ID)
    );
}

#[tokio::test]
async fn a_mint_pinned_on_its_deposit_notes_enters_the_head() {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;

    assert_eq!(
        head_tip_with_peer_mint(&mut sequencer, &deposit, &block, true).await,
        Some(block.header.block_id)
    );
}

#[tokio::test]
async fn an_unpinned_mint_enters_the_head_once_its_deposit_is_final() {
    let (mut sequencer, deposit, block) = sequencer_minting_an_observed_deposit().await;
    head_tip_with_peer_mint(&mut sequencer, &deposit, &block, false).await;

    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;

    let head_tip = sequencer.chain().lock().await.head_tip();
    assert_eq!(
        head_tip.map(|tip| tip.block_id),
        Some(block.header.block_id)
    );
}

#[tokio::test]
async fn a_deposit_backs_a_mint_only_from_before_its_block_however_it_is_delivered() {
    let minted = Some(2);
    for delivery in [Delivery::Split, Delivery::Batched, Delivery::ReadTwice] {
        assert_eq!(
            final_tip_after(true, delivery).await,
            minted,
            "{delivery:?}"
        );
        assert_ne!(
            final_tip_after(false, delivery).await,
            minted,
            "{delivery:?}"
        );
    }
}

/// A committee key that never signs leaves the pin short, so the block goes
/// out unpinned without the mint and the deposit mints once final.
#[tokio::test]
async fn a_pin_short_of_signatures_leaves_its_deposit_to_finality() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;
    let zone = head_zone(&sequencer).await;
    let silent_peer = Ed25519Key::from_bytes(&[8; 32]).public_key();
    sequencer
        .channel_signer
        .tell(sequencer_channel_signing_actor::protocol::ChannelView {
            live_keys: vec![sequencer.channel_signing_key.public_key(), silent_peer],
            required_signatures: 1,
            transfer_signatures: 2,
            target: None,
        })
        .await
        .expect("the channel-signing actor should accept a view");
    let user_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        initial_public_user_accounts()[0].account_id,
        0,
        initial_public_user_accounts()[1].account_id,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, user_tx.clone()))
        .unwrap();

    let op_id = [0x6a; 32];
    let deposit = deposit_info(op_id, 5, &[note]);
    sequencer
        .on_observed_deposits(std::slice::from_ref(&deposit))
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&block, op_id, 5),
        0,
        "an unpinned block must not mint an observed deposit"
    );
    assert!(
        block.body.transactions.contains(&user_tx),
        "the rest of the block still goes out"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
    assert!(
        sequencer.observed_deposits.is_empty(),
        "a deposit whose pin went unsigned is not pinned again"
    );

    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;
    let final_block_id = sequencer.run_production_turn().await.unwrap();
    let final_block = block_at(&sequencer, final_block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&final_block, op_id, 5),
        1,
        "the deposit mints once final"
    );
}

#[tokio::test]
async fn deposits_past_the_pin_input_limit_mint_in_the_next_block() {
    let notes: Vec<NoteId> = (0..=u8::MAX).map(channel_note).collect();
    let (first_notes, second_notes) = notes.split_at(usize::from(u8::MAX));
    let channel = CannedChannel {
        channel_notes: notes.iter().copied().collect(),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let (first, second) = ([0x6b; 32], [0x6c; 32]);
    sequencer
        .on_observed_deposits(&[
            deposit_info(first, 5, first_notes),
            deposit_info(second, 5, second_notes),
        ])
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&block, first, 5), 1);
    assert_eq!(
        mint_count(&block, second, 5),
        0,
        "both deposits' notes do not fit one pin"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&first_notes.to_vec()));

    let next_block_id = sequencer.run_production_turn().await.unwrap();
    let next_block = block_at(&sequencer, next_block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&next_block, second, 5), 1);
    assert_eq!(pins.lock().unwrap().last(), Some(&second_notes.to_vec()));
}

/// Runs a turn pinning one observed deposit on `channel`, whose pin fails, and
/// checks the block still goes out with the deposit left to finality.
async fn assert_failed_pin_leaves_its_deposit_to_finality(channel: CannedChannel) {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..channel
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x6d; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    let block_id = sequencer
        .run_production_turn()
        .await
        .expect("a failed pin does not cost the turn");

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&block, op_id, 5), 0);
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
    assert!(
        sequencer.observed_deposits.is_empty(),
        "a deposit whose pin failed is not pinned again"
    );
}

#[tokio::test]
async fn a_pin_that_fails_to_prepare_leaves_its_deposit_to_finality() {
    assert_failed_pin_leaves_its_deposit_to_finality(CannedChannel {
        prepare_pin_fails: true,
        ..CannedChannel::empty()
    })
    .await;
}

#[tokio::test]
async fn a_pin_that_fails_to_publish_leaves_its_deposit_to_finality() {
    assert_failed_pin_leaves_its_deposit_to_finality(CannedChannel {
        publish_pin_fails: true,
        ..CannedChannel::empty()
    })
    .await;
}

#[tokio::test]
async fn an_observed_deposit_off_the_branch_is_not_minted() {
    let channel = CannedChannel::empty();
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x5e; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[channel_note(1)])])
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&block, op_id, 5),
        0,
        "a deposit whose note is not a channel note on this branch is not minted"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
}

#[tokio::test]
async fn a_pinned_deposit_is_not_minted_again_once_final() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x5f; 32];
    let deposit = deposit_info(op_id, 5, &[note]);
    sequencer
        .on_observed_deposits(std::slice::from_ref(&deposit))
        .await;
    let pinned_block_id = sequencer.run_production_turn().await.unwrap();
    let pinned_block = block_at(&sequencer, pinned_block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&pinned_block, op_id, 5), 1);

    // The deposit finalizes before the block minting it does.
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&block, op_id, 5),
        0,
        "the head already holds the mint, so the final record is skipped"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
    let records = pending_deposits(&sequencer.storage_ref).await.unwrap();
    assert!(
        records
            .iter()
            .any(|record| record.deposit_op_id == HashType(op_id)),
        "the record stays until the mint is final"
    );
}

/// The first test account, which [`deposit_info`] credits.
fn deposit_recipient() -> AccountId {
    initial_public_user_accounts()[0].account_id
}

/// The native balance `account_id` holds in head state.
async fn native_balance(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    account_id: AccountId,
) -> u128 {
    sequencer
        .with_state(
            |state| {
                state
                    .get_account_by_id(account_id)
                    .data
                    .native_balance()
                    .unwrap()
            },
            None,
        )
        .await
}

/// Reorgs the channel back to genesis: the view keeps only genesis, and
/// `shared` serves `channel` with its tip there.
async fn reorg_to_genesis(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    shared: &SharedChannel,
    channel: CannedChannel,
) {
    let canonical = sequencer.chain().lock().await.view()[..1].to_vec();
    let genesis = canonical[0].msg;
    // The channel's notes already follow the reorg when its update arrives.
    shared.serve(CannedChannel {
        tip: Some(genesis),
        ..channel
    });
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical,
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;
}

#[test]
fn a_deposit_mint_names_its_recipient_and_fee_accounts_are_restricted() {
    let recipient = DepositRecipient::Identified(lee::PublicAccountEvidence::Pda {
        program: programs::fee_account_id(),
        seed: fee_core::fee_inbox_seed(),
    });
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let mint =
        LeeTransaction::Public(sequencer_bridge::deposit_mint([0x65; 32], 5, &metadata).unwrap());

    assert_eq!(
        extract_bridge_deposit_recipient(&mint),
        Some(system_accounts::fee_inbox_account_id())
    );
    for account_id in system_accounts::fee_account_ids()
        .into_iter()
        .chain([system_accounts::clock_account_id()])
    {
        assert!(is_restricted_recipient(account_id));
    }
    assert!(!is_restricted_recipient(deposit_recipient()));
}

#[test]
fn only_a_minted_or_restricted_deposit_never_mints() {
    let state = testnet_initial_state::initial_state();
    let record = |op_id: u8, metadata: Vec<u8>| PendingDepositEventRecord {
        deposit_op_id: HashType([op_id; 32]),
        source_tx_hash: HashType([op_id; 32]),
        amount: 1,
        metadata,
    };
    let to = |recipient| borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let inbox = DepositRecipient::Identified(lee::PublicAccountEvidence::Pda {
        program: programs::fee_account_id(),
        seed: fee_core::fee_inbox_seed(),
    });
    let user = DepositRecipient::Identified(create_signing_key_for_account2().evidence());

    assert!(deposit_never_mints(&state, &record(1, to(inbox))));
    assert!(!deposit_never_mints(&state, &record(2, vec![0xff])));
    assert!(!deposit_never_mints(&state, &record(3, to(user.clone()))));

    let mut state = state;
    let LeeTransaction::Public(mint) =
        build_bridge_deposit_tx_from_event(&record(3, to(user.clone()))).unwrap()
    else {
        panic!("a bridge deposit is a public transaction");
    };
    state
        .transition_from_public_transaction(&mint, 2, 0)
        .unwrap();
    assert!(deposit_never_mints(&state, &record(3, to(user))));
}

#[tokio::test]
async fn a_deposit_to_a_fee_account_is_left_out_and_production_goes_on() {
    for (op_id, seed) in [
        ([0x62; 32], fee_core::fee_inbox_seed()),
        ([0x63; 32], fee_core::fee_escrow_seed()),
    ] {
        let mut sequencer = start_sequencer(setup_sequencer_config()).await;
        let mut state = sequencer.with_state(Clone::clone, None).await;
        let recipient = DepositRecipient::Identified(lee::PublicAccountEvidence::Pda {
            program: programs::fee_account_id(),
            seed,
        });
        let honest_op_id = [0x64; 32];
        sequencer
            .on_channel_update(&ChannelUpdate {
                deposits: vec![
                    (EARLY, deposit_info_to(op_id, 5, &[], recipient)),
                    (EARLY, deposit_info(honest_op_id, 5, &[])),
                ],
                ..empty_channel_update()
            })
            .await;

        let height = sequencer.run_production_turn().await.unwrap();
        let block = block_at(&sequencer, height)
            .await
            .expect("produced block is stored");
        assert_eq!(mint_count(&block, op_id, 5), 0);
        assert_eq!(mint_count(&block, honest_op_id, 5), 1);
        chain_state::apply_block_to_state(&block, &mut state, lee::DevProofs::Allowed)
            .expect("adopters accept the block");
        sequencer.run_production_turn().await.unwrap();
    }
}

#[tokio::test]
async fn a_final_deposit_mints_in_the_next_block_and_not_again() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;

    let op_id = [0x61; 32];
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit_info(op_id, 5, &[]))],
            ..empty_channel_update()
        })
        .await;
    let first = sequencer.run_production_turn().await.unwrap();
    assert!(
        sequencer
            .with_state(|state| deposit_already_minted(state, HashType(op_id)), None)
            .await,
        "the receipt marks the deposit minted in head state"
    );
    let second = sequencer.run_production_turn().await.unwrap();

    let first = block_at(&sequencer, first)
        .await
        .expect("produced block is stored");
    let second = block_at(&sequencer, second)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&first, op_id, 5), 1);
    assert_eq!(
        mint_count(&second, op_id, 5),
        0,
        "the receipt from the first mint keeps the record from minting again"
    );
}

#[tokio::test]
async fn an_observed_deposit_is_not_minted_again_next_turn() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x62; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    let first = sequencer.run_production_turn().await.unwrap();
    let second = sequencer.run_production_turn().await.unwrap();

    let first = block_at(&sequencer, first)
        .await
        .expect("produced block is stored");
    let second = block_at(&sequencer, second)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&first, op_id, 5), 1);
    assert_eq!(
        mint_count(&second, op_id, 5),
        0,
        "the receipt from the first mint keeps the observation from minting again"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
}

#[tokio::test]
async fn an_observed_deposit_with_a_note_off_the_branch_is_not_minted() {
    let on_branch = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([on_branch]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x66; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[on_branch, channel_note(2)])])
        .await;
    let block_id = sequencer.run_production_turn().await.unwrap();

    let block = block_at(&sequencer, block_id)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&block, op_id, 5),
        0,
        "a deposit is minted only once every one of its notes is a channel note"
    );
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
    assert!(
        sequencer.observed_deposits.is_empty(),
        "a deposit with a note off the branch is forgotten"
    );
}

#[tokio::test]
async fn an_observed_deposit_without_notes_is_minted_only_once_final() {
    let channel = CannedChannel::empty();
    let pins = Arc::clone(&channel.pins);
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;

    let op_id = [0x67; 32];
    let deposit = deposit_info(op_id, 5, &[]);
    sequencer
        .on_observed_deposits(std::slice::from_ref(&deposit))
        .await;
    let observed = sequencer.run_production_turn().await.unwrap();
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;
    let finalized = sequencer.run_production_turn().await.unwrap();

    let observed = block_at(&sequencer, observed)
        .await
        .expect("produced block is stored");
    let finalized = block_at(&sequencer, finalized)
        .await
        .expect("produced block is stored");
    assert_eq!(
        mint_count(&observed, op_id, 5),
        0,
        "a deposit without notes has nothing to pin the block on"
    );
    assert_eq!(mint_count(&finalized, op_id, 5), 1);
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
}

#[tokio::test]
async fn an_orphaned_final_deposit_mint_is_minted_again_once() {
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
    let balance_before = native_balance(&sequencer, deposit_recipient()).await;

    let op_id = [0x63; 32];
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit_info(op_id, 5, &[]))],
            ..empty_channel_update()
        })
        .await;
    sequencer.run_production_turn().await.unwrap();

    reorg_to_genesis(&mut sequencer, &channel, CannedChannel::empty()).await;
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 1);
    assert!(
        !sequencer
            .with_state(|state| deposit_already_minted(state, HashType(op_id)), None)
            .await,
        "the receipt reverts with the orphaned block"
    );
    let replacement = sequencer.run_production_turn().await.unwrap();

    let replacement = block_at(&sequencer, replacement)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&replacement, op_id, 5), 1);
    assert_eq!(
        native_balance(&sequencer, deposit_recipient()).await,
        balance_before + 5,
        "the recipient is credited once across the reorg"
    );
}

#[tokio::test]
async fn an_orphaned_pinned_deposit_is_minted_again_pinned_on_its_notes() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let shared = channel.clone().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), shared.clone()).await;
    let balance_before = native_balance(&sequencer, deposit_recipient()).await;

    let op_id = [0x64; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    sequencer.run_production_turn().await.unwrap();

    // The deposit survived the reorg, so its note is still a channel note.
    reorg_to_genesis(&mut sequencer, &shared, channel).await;
    assert!(
        !sequencer
            .with_state(|state| deposit_already_minted(state, HashType(op_id)), None)
            .await,
        "the receipt reverts with the orphaned block"
    );
    let replacement = sequencer.run_production_turn().await.unwrap();

    let replacement = block_at(&sequencer, replacement)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&replacement, op_id, 5), 1);
    assert_eq!(pins.lock().unwrap().last(), Some(&vec![note]));
    assert_eq!(
        native_balance(&sequencer, deposit_recipient()).await,
        balance_before + 5,
        "the recipient is credited once across the reorg"
    );
}

#[tokio::test]
async fn an_orphaned_pinned_deposit_whose_notes_left_the_branch_is_not_minted_again() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let shared = channel.share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), shared.clone()).await;
    let balance_before = native_balance(&sequencer, deposit_recipient()).await;

    let op_id = [0x65; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    sequencer.run_production_turn().await.unwrap();

    // The reorg that orphaned the block took the deposit with it.
    reorg_to_genesis(
        &mut sequencer,
        &shared,
        CannedChannel {
            pins: Arc::clone(&pins),
            ..CannedChannel::empty()
        },
    )
    .await;
    let replacement = sequencer.run_production_turn().await.unwrap();

    let replacement = block_at(&sequencer, replacement)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&replacement, op_id, 5), 0);
    assert_eq!(pins.lock().unwrap().last(), Some(&Vec::new()));
    assert_eq!(
        native_balance(&sequencer, deposit_recipient()).await,
        balance_before,
        "a deposit no longer on L1 is not credited"
    );
    assert!(
        sequencer.observed_deposits.is_empty(),
        "a deposit no longer on L1 is forgotten"
    );
}

#[tokio::test]
async fn a_node_that_does_not_produce_forgets_a_deposit_a_reorg_dropped() {
    let note = channel_note(1);
    let mut sequencer =
        start_sequencer_on(setup_sequencer_config(), CannedChannel::empty().share()).await;
    let op_id = [0x6f; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    assert!(sequencer.chain().lock().await.knows_l1_deposit(&op_id));

    // Its note is not on the channel's L1 branch: the deposit was dropped.
    sequencer.on_channel_update(&empty_channel_update()).await;

    assert!(sequencer.observed_deposits.is_empty());
    assert!(!sequencer.chain().lock().await.knows_l1_deposit(&op_id));
}

#[tokio::test]
async fn a_deposit_still_on_l1_survives_the_prune_of_each_update() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;
    let op_id = [0x70; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;

    sequencer.on_channel_update(&empty_channel_update()).await;

    assert_eq!(sequencer.observed_deposits.len(), 1);
    assert!(sequencer.chain().lock().await.knows_l1_deposit(&op_id));
}

#[tokio::test]
async fn a_minted_deposit_whose_notes_its_pin_spent_stays_observed() {
    let note = channel_note(1);
    let channel = CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let pins = Arc::clone(&channel.pins);
    let shared = channel.clone().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), shared.clone()).await;

    let op_id = [0x6e; 32];
    sequencer
        .on_observed_deposits(&[deposit_info(op_id, 5, &[note])])
        .await;
    sequencer.run_production_turn().await.unwrap();

    // The pin spent the deposit's note.
    shared.serve(CannedChannel {
        pins: Arc::clone(&pins),
        ..CannedChannel::empty()
    });
    sequencer.run_production_turn().await.unwrap();
    assert_eq!(
        sequencer.observed_deposits.len(),
        1,
        "a deposit minted on the head is kept"
    );

    // The block minting it is orphaned and the deposit's note is back.
    reorg_to_genesis(&mut sequencer, &shared, channel).await;
    let replacement = sequencer.run_production_turn().await.unwrap();

    let replacement = block_at(&sequencer, replacement)
        .await
        .expect("produced block is stored");
    assert_eq!(mint_count(&replacement, op_id, 5), 1);
    assert_eq!(pins.lock().unwrap().last(), Some(&vec![note]));
}

#[tokio::test]
async fn follow_adopted_peer_block_applies_and_persists() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config.clone()).await;
    let zone = head_zone(&sequencer).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    let peer_block = settled_peer_block(
        &sequencer.with_state(Clone::clone, None).await,
        2,
        genesis_meta.hash,
        vec![tx],
        bootstrap_stake_account_id(&config),
    );

    let pin = sequencer.chain().lock().await.pin();
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&peer_block, pin)]),
            ..empty_channel_update()
        })
        .await;

    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 2);
    let stored = block_at(&sequencer, 2)
        .await
        .expect("adopted peer block should be persisted");
    assert_eq!(stored.header.hash, peer_block.header.hash);
    assert_eq!(
        sequencer
            .with_state(
                |s| s.get_account_by_id(acc2).data.native_balance().unwrap(),
                None
            )
            .await,
        initial_public_user_accounts()[1].balance + 10
    );
}

#[tokio::test]
async fn a_peer_block_prunes_the_pending_transactions_it_used_the_nonces_of() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config.clone()).await;
    let zone = head_zone(&sequencer).await;
    let genesis_hash = block_at(&sequencer, 1)
        .await
        .expect("genesis is stored")
        .header
        .hash;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let transfer_at = |nonce| {
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc1,
            nonce,
            acc2,
            10,
            &create_signing_key_for_account1(),
        )
    };
    let included = transfer_at(0);
    let next = transfer_at(1);
    for tx in [&included, &next] {
        sequencer
            .mempool
            .insert((TransactionOrigin::Gossip, tx.clone()))
            .unwrap();
    }
    let peer_block = settled_peer_block(
        &sequencer.with_state(Clone::clone, None).await,
        2,
        genesis_hash,
        vec![included],
        bootstrap_stake_account_id(&config),
    );

    let pin = sequencer.chain().lock().await.pin();
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&peer_block, pin)]),
            ..empty_channel_update()
        })
        .await;

    assert_eq!(sequencer.mempool.len(), 1);
    assert_eq!(
        sequencer.mempool.pop().map(|(_, tx)| tx.hash()),
        Some(next.hash()),
        "only the transaction whose nonce the peer block used is pruned"
    );
}

#[tokio::test]
async fn a_pending_private_transaction_is_pruned_once_the_head_spends_its_nullifier() {
    let mut sequencer = common_setup().await;
    let spent = lee_core::Nullifier::for_dummy(&[1; 32]);
    let message = lee::privacy_preserving_transaction::Message {
        execution: lee_core::ProvenExecution {
            private_actions: vec![lee_core::PrivateAction {
                nullifier: spent,
                ..lee_core::PrivateAction::default()
            }],
            ..lee_core::ProvenExecution::default()
        },
        ..lee::privacy_preserving_transaction::Message::default()
    };
    let tx = LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
        message,
        lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
            vec![],
            lee::privacy_preserving_transaction::circuit::Proof::from_inner(vec![]),
        ),
    ));
    sequencer
        .mempool
        .insert((TransactionOrigin::Gossip, tx.clone()))
        .unwrap();
    assert_eq!(
        sequencer
            .mempool
            .insert((TransactionOrigin::Gossip, tx))
            .err(),
        Some(mempool::Rejected::Occupied),
        "a copy takes no second place"
    );

    sequencer.prune_mempool().await;
    assert_eq!(sequencer.mempool.len(), 1, "an unspent nullifier stays");

    {
        let mut chain = sequencer.chain.lock().await;
        let head = chain.head_state_mut();
        *head =
            std::mem::take(head).with_private_accounts([(lee_core::Commitment::default(), spent)]);
    }
    sequencer.prune_mempool().await;
    assert!(sequencer.mempool.is_empty());
}

#[tokio::test]
async fn an_extension_repeating_our_own_entry_is_deduped() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let view_msgs =
        |chain: &ChainState| -> Vec<MsgId> { chain.view().iter().map(|entry| entry.msg).collect() };
    let (ours, view_before) = {
        let chain = sequencer.chain();
        let chain = chain.lock().await;
        (chain.view().last().unwrap().clone(), view_msgs(&chain))
    };

    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![ours]),
            ..empty_channel_update()
        })
        .await;

    assert_eq!(
        view_msgs(&*sequencer.chain().lock().await),
        view_before,
        "the repeated entry must not be held twice"
    );
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 2);
    assert_eq!(
        sequencer
            .with_state(
                |s| s.get_account_by_id(acc2).data.native_balance().unwrap(),
                None
            )
            .await,
        initial_public_user_accounts()[1].balance + 10,
        "the transfer must not be double-applied"
    );
}

#[tokio::test]
async fn a_conflict_dropping_our_block_reverts_it_and_requeues_its_user_txs() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let kept = sequencer.chain().lock().await.view()[..1].to_vec();

    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: kept,
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 1);
    assert_eq!(
        sequencer
            .with_state(
                |s| s.get_account_by_id(acc1).data.native_balance().unwrap(),
                None
            )
            .await,
        initial_public_user_accounts()[0].balance,
        "the dropped transfer must be reverted from the head"
    );
    sequencer.mempool.unpark();
    let (origin, requeued) = sequencer
        .mempool
        .pop()
        .expect("the dropped user tx should be requeued");
    assert!(matches!(origin, TransactionOrigin::User));
    assert_eq!(requeued, tx);
    assert!(
        sequencer.mempool.pop().is_none(),
        "the clock tx must not be requeued"
    );
}

#[tokio::test]
async fn a_conflict_after_finalization_requeues_nothing() {
    // A finalized block is below the view, so a conflict that no longer names
    // it reverts nothing and requeues nothing.
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    let finalized = finalized_as_held(&sequencer.chain(), &block2).await;

    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: Vec::new(),
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    assert_eq!(
        sequencer.chain_height().await.unwrap_or(0),
        2,
        "an irreversible block cannot be reverted"
    );
    assert_eq!(
        sequencer
            .with_state(
                |s| s.get_account_by_id(acc2).data.native_balance().unwrap(),
                None
            )
            .await,
        initial_public_user_accounts()[1].balance + 10,
        "the finalized transfer stands"
    );
    sequencer.mempool.unpark();
    assert!(
        sequencer.mempool.pop().is_none(),
        "a transaction that is already irreversible must not be requeued"
    );
}

#[tokio::test]
async fn follow_finalized_own_block_moves_final_tier_and_marks_store() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    let tx = common::test_utils::produce_dummy_empty_transaction();
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    let finalized = finalized_as_held(&sequencer.chain(), &block2).await;

    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;

    let final_tip = sequencer
        .chain()
        .lock()
        .await
        .final_tip()
        .expect("final tip set");
    assert_eq!(final_tip.block_id, 2);
    assert_eq!(
        sequencer.chain_height().await.unwrap_or(0),
        2,
        "head is unchanged"
    );
    let stored = block_at(&sequencer, 2).await.unwrap();
    assert!(matches!(stored.bedrock_status, BedrockStatus::Finalized));
}

#[tokio::test]
async fn follow_finalized_backfill_block_is_applied_and_marked_finalized() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");

    // A peer block the view never held arrives straight from the finalized
    // (backfill) stream.
    let peer_block = common::test_utils::produce_dummy_block(2, Some(genesis_meta.hash), vec![]);
    let finalized = finalized_as_held(&sequencer.chain(), &peer_block).await;

    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;

    assert_eq!(
        sequencer.chain_height().await.unwrap_or(0),
        2,
        "head mirrors final on backfill"
    );
    let stored = block_at(&sequencer, 2)
        .await
        .expect("backfilled block should be persisted");
    assert_eq!(stored.header.hash, peer_block.header.hash);
    assert!(matches!(stored.bedrock_status, BedrockStatus::Finalized));
}

#[tokio::test]
async fn restart_restores_the_view_and_recovers_from_a_conflict() {
    let config = setup_sequencer_config();
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;

    // Produce block 2 (a user transfer), then "crash" before it finalizes.
    let (storage_weak, tx, genesis_entry) = {
        let mut sequencer = start_sequencer(config.clone()).await;
        let zone = head_zone(&sequencer).await;
        let tx = common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            acc1,
            0,
            acc2,
            10,
            &create_signing_key_for_account1(),
        );
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
        sequencer.run_production_turn().await.unwrap();
        let genesis_entry = sequencer.chain().lock().await.view()[0].clone();
        (sequencer.storage_ref.downgrade(), tx, genesis_entry)
    };
    storage_weak.wait_for_shutdown_with_result(|_| ()).await;

    // Restart: nothing is finalized, so block 2 must come back in the view,
    // not final — the L1 can still drop it.
    let mut sequencer = start_sequencer(config.clone()).await;
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 2);

    // The channel replaces block 2 with a competing empty block 2'.
    let genesis = block_at(&sequencer, 1).await.unwrap();
    let block2_prime =
        common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
    let replacement = entry_of(&block2_prime, genesis_entry.msg);
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: vec![genesis_entry, replacement],
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    // The head moved onto 2': transfer reverted, store overwritten, and the
    // dropped user tx returned to the mempool.
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 2);
    let head_tip = sequencer
        .chain()
        .lock()
        .await
        .head_tip()
        .expect("head tip set");
    assert_eq!(head_tip.hash, block2_prime.header.hash);
    assert_eq!(
        sequencer
            .with_state(
                |s| s.get_account_by_id(acc1).data.native_balance().unwrap(),
                None
            )
            .await,
        initial_public_user_accounts()[0].balance,
        "the dropped transfer must be reverted"
    );
    let stored = block_at(&sequencer, 2).await.unwrap();
    assert_eq!(stored.header.hash, block2_prime.header.hash);
    sequencer.mempool.unpark();
    let (origin, requeued) = sequencer
        .mempool
        .pop()
        .expect("the dropped user tx should be requeued");
    assert!(matches!(origin, TransactionOrigin::User));
    assert_eq!(requeued, tx);
}

/// A block the conflict keeps is on the head with its transactions applied,
/// so requeueing them would duplicate work the block already carries.
#[tokio::test]
async fn a_conflict_keeping_our_block_requeues_nothing() {
    let config = setup_sequencer_config();
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let mut sequencer = start_sequencer(config).await;

    let tx = common::test_utils::create_transaction_native_token_transfer(
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    assert!(
        sequencer.mempool.pop().is_none(),
        "production must have drained the transaction into the block"
    );
    let view = sequencer.chain().lock().await.view().to_vec();

    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Conflict {
                canonical: view,
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    let head_tip = sequencer
        .chain()
        .lock()
        .await
        .head_tip()
        .expect("head tip set");
    assert_eq!(
        head_tip.hash, block2.header.hash,
        "the block stays on the head"
    );
    sequencer.mempool.unpark();
    assert!(
        sequencer.mempool.pop().is_none(),
        "a kept block must not requeue its transactions"
    );
}

#[tokio::test]
async fn restart_reanchors_on_the_persisted_final_snapshot() {
    let config = setup_sequencer_config();

    // Produce block 2 and follow its finalization, which persists the final
    // snapshot; then "crash".
    let (zone, storage_weak) = {
        let mut sequencer = start_sequencer(config.clone()).await;
        let tx = common::test_utils::produce_dummy_empty_transaction();
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx))
            .unwrap();
        sequencer.run_production_turn().await.unwrap();
        let block2 = block_at(&sequencer, 2).await.unwrap();
        let finalized = finalized_as_held(&sequencer.chain(), &block2).await;
        sequencer
            .on_channel_update(&ChannelUpdate {
                finalized: vec![finalized],
                ..empty_channel_update()
            })
            .await;
        (
            head_zone(&sequencer).await,
            sequencer.storage_ref.downgrade(),
        )
    };
    storage_weak.wait_for_shutdown_with_result(|_| ()).await;

    // Restart: the final tier re-anchors on the snapshot instead of treating
    // the whole stored chain as final.
    let sequencer = start_sequencer(config.clone()).await;
    let chain = sequencer.chain();
    let chain = chain.lock().await;
    assert_eq!(chain.final_tip().expect("final tip set").block_id, 2);
    assert_eq!(chain.head_tip().expect("head tip set").block_id, 2);
    // The restored state keeps the zone genesis entered, not the channel id it started in.
    assert_ne!(zone, *config.bedrock_config.channel_id.as_ref());
    assert_eq!(chain.head_state().zone(), zone);
    let (snapshot, _) = sequencer
        .storage_ref
        .ask(Get::<FinalSnapshotRecord>::default())
        .await
        .unwrap()
        .expect("the final snapshot is persisted")
        .into_parts();
    assert_eq!(snapshot.zone(), zone);
}

#[tokio::test]
async fn a_publish_on_a_pin_the_view_moved_past_is_dropped() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");
    let pin = sequencer.chain().lock().await.pin();

    // A peer block wins height 2 while "our" block is in flight.
    let peer_block = common::test_utils::produce_dummy_block(2, Some(genesis_meta.hash), vec![]);
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&peer_block, pin)]),
            ..empty_channel_update()
        })
        .await;

    // Our competing block at the same height, on the same pin.
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer(
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    let our_block = common::test_utils::produce_dummy_block(2, Some(genesis_meta.hash), vec![tx]);
    sequencer
        .record_produced_block(publish_outcome(&our_block, pin), our_block.clone())
        .await
        .unwrap();

    // The stale block must not reach the store; the head keeps the peer block.
    let stored = block_at(&sequencer, 2).await.unwrap();
    assert_eq!(stored.header.hash, peer_block.header.hash);
    let head_tip = sequencer.chain().lock().await.head_tip().expect("head tip");
    assert_eq!(head_tip.hash, peer_block.header.hash);
}

#[tokio::test]
async fn a_published_block_that_does_not_apply_moves_only_the_pin() {
    let config = setup_sequencer_config();
    let sequencer = start_sequencer(config).await;
    let pin = sequencer.chain().lock().await.pin();

    // The head moved under us: our block's parent is no longer the tip.
    let stale = common::test_utils::produce_dummy_block(2, Some(HashType([9; 32])), vec![]);
    sequencer
        .record_produced_block(publish_outcome(&stale, pin), stale.clone())
        .await
        .unwrap();

    assert!(block_at(&sequencer, 2).await.is_none());
    assert_eq!(
        sequencer.chain_height().await.unwrap_or(0),
        1,
        "head is unchanged"
    );
    assert_eq!(
        sequencer.chain().lock().await.pin(),
        mock_msg_of(&stale),
        "the inscription is on the channel all the same"
    );
}

#[tokio::test]
async fn follow_update_persists_blocks_meta_and_state_atomically() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config.clone()).await;
    let zone = head_zone(&sequencer).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    let block2 = settled_peer_block(
        &sequencer.with_state(Clone::clone, None).await,
        2,
        genesis_meta.hash,
        vec![tx],
        bootstrap_stake_account_id(&config),
    );
    let mut state_after_2 = sequencer.with_state(Clone::clone, None).await;
    chain_state::apply::apply_block_to_state(&block2, &mut state_after_2, lee::DevProofs::Allowed)
        .expect("block2 applies");
    let block3 = settled_peer_block(
        &state_after_2,
        3,
        block2.header.hash,
        vec![],
        bootstrap_stake_account_id(&config),
    );
    let pin = sequencer.chain().lock().await.pin();
    let entry2 = entry_of(&block2, pin);
    let entry3 = entry_of(&block3, entry2.msg);

    // Both adopted, then block 2 finalized.
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry2.clone(), entry3]),
            ..empty_channel_update()
        })
        .await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![entry2],
            ..empty_channel_update()
        })
        .await;

    // Blocks, tip meta and state all reflect the end of the batch: a late
    // finalized entry for an earlier block must not drag the tip meta back.
    let meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("meta is set");
    assert_eq!(meta.id, 3);
    assert_eq!(meta.hash, block3.header.hash);
    let stored2 = block_at(&sequencer, 2).await.unwrap();
    assert!(matches!(stored2.bedrock_status, BedrockStatus::Finalized));
    let stored_balance = sequencer
        .storage_ref
        .ask(Get::<HeadStateRecord>::default())
        .await
        .unwrap()
        .expect("the store holds a chain")
        .state
        .0
        .get_account_by_id(acc2)
        .data
        .native_balance()
        .unwrap();
    assert_eq!(
        stored_balance,
        initial_public_user_accounts()[1].balance + 10
    );
}

/// A finalized block below the final tip cannot be checked against the tier,
/// so it settles nothing: an accredited key could inscribe any bytes there.
#[tokio::test]
async fn a_foreign_block_below_the_final_tip_settles_no_deposit_record() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    // Final tier at block 2.
    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    let finalized = finalized_as_held(&sequencer.chain(), &block2).await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;

    let recipient = DepositRecipient::Identified(create_signing_key_for_account1().evidence());
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let deposit = DepositInfo {
        op_id: [21; 32],
        tx_hash: TxHash::from([9; 32]),
        channel_id: ChannelId::from([0; 32]),
        inputs: Inputs::empty(),
        amount: 5,
        metadata: Metadata::new_unchecked(metadata),
        notes: DepositRecreatedNotes::default(),
    };
    sequencer
        .on_channel_update(&ChannelUpdate {
            deposits: vec![(EARLY, deposit)],
            ..empty_channel_update()
        })
        .await;
    let record = pending_deposits(&sequencer.storage_ref)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("the deposit is recorded");

    // A crafted block 1 carrying the deposit's mint, as the next entry.
    let forged = common::test_utils::produce_dummy_block(
        1,
        None,
        vec![build_bridge_deposit_tx_from_event(&record).unwrap()],
    );
    let pin = sequencer.chain().lock().await.pin();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![entry_of(&forged, pin)],
            ..empty_channel_update()
        })
        .await;

    assert!(
        pending_deposits(&sequencer.storage_ref)
            .await
            .unwrap()
            .iter()
            .any(|event| event.deposit_op_id == record.deposit_op_id),
        "a block the final tier cannot vouch for must not settle the deposit"
    );
}

/// A competitor at our height that finalizes takes our block off the head,
/// so our user transactions go back to the mempool.
#[tokio::test]
async fn a_finalized_competitor_requeues_the_user_txs_of_our_block() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;
    let zone = head_zone(&sequencer).await;

    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        acc1,
        0,
        acc2,
        10,
        &create_signing_key_for_account1(),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    let genesis = sequencer.chain().lock().await.view()[0].clone();
    let genesis_block = genesis.block.clone().unwrap();
    let peer_block =
        common::test_utils::produce_dummy_block(2, Some(genesis_block.header.hash), vec![]);

    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![genesis.clone(), entry_of(&peer_block, genesis.msg)],
            view: ViewChange::Conflict {
                canonical: Vec::new(),
                orphaned: Vec::new(),
            },
            ..empty_channel_update()
        })
        .await;

    let head_tip = sequencer.chain().lock().await.head_tip().unwrap();
    assert_eq!(head_tip.hash, peer_block.header.hash);
    sequencer.mempool.unpark();
    let (origin, requeued) = sequencer
        .mempool
        .pop()
        .expect("our dropped user tx should be requeued");
    assert!(matches!(origin, TransactionOrigin::User));
    assert_eq!(requeued, tx);
}

/// A block the store dropped when a conflict took it off the head is written
/// again when the next conflict puts it back.
#[tokio::test]
async fn a_block_back_on_the_head_is_stored_again() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config).await;

    sequencer.run_production_turn().await.unwrap();
    let view = sequencer.chain().lock().await.view().to_vec();
    let block2 = view[1].block.clone().unwrap();

    for canonical in [view[..1].to_vec(), view.clone()] {
        sequencer
            .on_channel_update(&ChannelUpdate {
                view: ViewChange::Conflict {
                    canonical,
                    orphaned: Vec::new(),
                },
                ..empty_channel_update()
            })
            .await;
    }

    let stored = block_at(&sequencer, 2)
        .await
        .expect("the block is back in the store");
    assert_eq!(stored.header.hash, block2.header.hash);
    assert!(matches!(stored.bedrock_status, BedrockStatus::Pending));
}

/// Diagnostic repro: exercises `sequencer_stake`'s `Stake` instruction (the outer call writes
/// the stake record and chains the native transfer that funds it) directly through
/// `V03State::transition_from_public_transaction`, with no sequencer/mempool/Bedrock machinery
/// involved, to isolate whether the LEE state machine itself writes the ownership account's
/// record correctly.
#[test]
fn diag_sequencer_stake_writes_the_ownership_account_record() {
    let funding_key = TestSigner::new(21);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(22);
    let ownership_id = ownership_key.account_id();

    let amount: u128 = 5_000_000;
    let sequencer_key = test_sequencer_key(0x42);

    let config_id = system_accounts::sequencer_stake_config_account_id();
    let mut state = V03State::new()
        .with_programs_at([(
            programs::sequencer_stake_account_id(),
            programs::sequencer_stake(),
            true,
        )])
        .with_public_accounts([
            (funding_id, Account::funded(amount)),
            (
                config_id,
                system_accounts::sequencer_stake_config_account(
                    Some(crate::config::default_channel_params()),
                    Some(TEST_CHANNEL_ID),
                ),
            ),
        ]);

    assert_eq!(
        state.get_account_by_id(ownership_id),
        Account::default(),
        "ownership account must start out fresh"
    );

    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message {
        admission_evidence: vec![stake_funds_evidence(&ownership_id)],
        ..lee::public_transaction::Message::try_new(
            ownership,
            lee::test_utils::signed_by(
                vec![
                    ownership,
                    Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                    Actor::native_balance(funding_id),
                    Actor::new(config_id, sequencer_stake_program_id),
                ],
                signer_nonces(&[&funding_key, &ownership_key], vec![Nonce(0), Nonce(0)])
                    .keys()
                    .copied(),
            ),
            signer_nonces(&[&funding_key, &ownership_key], vec![Nonce(0), Nonce(0)]),
            sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                has_record: false,
                funding: funding_id,
                admission: Some(test_admission(&state, sequencer_key, ownership_id)),
            },
        )
        .unwrap()
    };
    let witness_set = witness_for(&message, &[&funding_key, &ownership_key]);
    let tx = PublicTransaction::new(message, witness_set);

    state
        .transition_from_public_transaction(&tx, 1, 0)
        .expect("Stake transaction should succeed");

    let ownership_account = state.get_account_by_id(ownership_id);
    assert!(
        !ownership_account
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .is_empty(),
        "ownership account should hold sequencer_stake's record"
    );
    assert_eq!(
        ownership_account.data.native_balance().unwrap(),
        0,
        "the ownership account never custodies the stake"
    );

    let funds_account =
        state.get_account_by_id(system_accounts::stake_funds_account_id(&ownership_id));
    assert_eq!(
        funds_account
            .data
            .actor_states
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID],
        "the funds PDA holds nothing but its native balance, which only the native program writes"
    );
    assert_eq!(funds_account.data.native_balance().unwrap(), amount);
}

/// Builds a `Stake` moving `amount` from `funding` into `ownership`'s stake
/// funds PDA via a native transfer, taking each signer's nonce from
/// `state`.
fn stake_transaction(
    state: &V03State,
    funding: (AccountId, &TestSigner),
    ownership: (AccountId, &TestSigner),
    sequencer_key: sequencer_stake_core::SequencerKey,
    amount: u128,
) -> PublicTransaction {
    let admission = crate::committee_discovery::read_config(state)
        .is_none_or(|config| !config.entries.contains_key(&sequencer_key))
        .then(|| test_admission(state, sequencer_key, ownership.0));
    stake_transaction_with(state, funding, ownership, sequencer_key, amount, admission)
}

fn stake_transaction_with(
    state: &V03State,
    funding: (AccountId, &TestSigner),
    ownership: (AccountId, &TestSigner),
    sequencer_key: sequencer_stake_core::SequencerKey,
    amount: u128,
    admission: Option<sequencer_stake_core::Admission>,
) -> PublicTransaction {
    let (funding_id, funding_key) = funding;
    let (ownership_id, ownership_key) = ownership;
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let has_record = !state
        .get_account_by_id(ownership_id)
        .data
        .actor_state(sequencer_stake_program_id)
        .is_empty();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message {
        admission_evidence: vec![stake_funds_evidence(&ownership_id)],
        ..lee::public_transaction::Message::try_new(
            ownership,
            lee::test_utils::signed_by(
                vec![
                    ownership,
                    Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                    Actor::native_balance(funding_id),
                    Actor::new(
                        system_accounts::sequencer_stake_config_account_id(),
                        sequencer_stake_program_id,
                    ),
                ],
                signer_nonces(
                    &[funding_key, ownership_key],
                    vec![
                        state.get_account_by_id(funding_id).nonce,
                        state.get_account_by_id(ownership_id).nonce,
                    ],
                )
                .keys()
                .copied(),
            ),
            signer_nonces(
                &[funding_key, ownership_key],
                vec![
                    state.get_account_by_id(funding_id).nonce,
                    state.get_account_by_id(ownership_id).nonce,
                ],
            ),
            sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                has_record,
                funding: funding_id,
                admission,
            },
        )
        .unwrap()
    };
    let witness_set = witness_for_zone(&message, &state.zone(), &[funding_key, ownership_key]);
    PublicTransaction::new(message, witness_set)
}

fn stake_funds_evidence(ownership_id: &AccountId) -> lee::PublicAccountEvidence {
    lee::PublicAccountEvidence::Pda {
        program: programs::sequencer_stake_account_id(),
        seed: sequencer_stake_core::stake_funds_seed(ownership_id),
    }
}

fn stake_entry(
    state: &V03State,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> Option<sequencer_stake_core::SequencerEntry> {
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    sequencer_stake_core::SequencerStakeConfig::from_bytes(
        state
            .get_account_by_id(system_accounts::sequencer_stake_config_account_id())
            .data
            .actor_state(sequencer_stake_program_id)
            .as_ref(),
    )
    .expect("config account should decode")
    .entries
    .get(&sequencer_key)
    .copied()
}

/// The `sequencer_stake` program and its config account, plus a funding
/// account holding `funding_balance`.
fn stake_test_state(funding_id: AccountId, funding_balance: u128) -> V03State {
    V03State::new()
        .with_programs_at([(
            programs::sequencer_stake_account_id(),
            programs::sequencer_stake(),
            true,
        )])
        .with_public_accounts([
            (funding_id, Account::funded(funding_balance)),
            (
                system_accounts::sequencer_stake_config_account_id(),
                system_accounts::sequencer_stake_config_account(
                    Some(crate::config::default_channel_params()),
                    Some(TEST_CHANNEL_ID),
                ),
            ),
        ])
}

/// Stakes `seeds` in the genesis block from an account of their own.
fn stake_founders(state: &mut V03State, seeds: &[u8]) {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let funding_key = TestSigner::new(91);
    let funding_id = funding_key.account_id();
    state.force_insert_account(
        funding_id,
        Account::funded(amount.saturating_mul(u128::try_from(seeds.len()).unwrap())),
    );
    for seed in seeds {
        let (ownership_id, ownership_key) = committee_ownership(*seed);
        let stake = stake_transaction(
            state,
            (funding_id, &funding_key),
            (ownership_id, &ownership_key),
            test_sequencer_key(*seed),
            amount,
        );
        state
            .transition_from_public_transaction(&stake, GENESIS_BLOCK_ID, 0)
            .expect("a founder's stake should succeed");
    }
}

/// Builds an `UnstakeRequest` against `ownership`.
fn unstake_request_transaction(
    state: &V03State,
    ownership: (AccountId, &TestSigner),
    sequencer_key: sequencer_stake_core::SequencerKey,
    amount: u128,
    destination: AccountId,
) -> PublicTransaction {
    let (ownership_id, ownership_key) = ownership;
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message::try_new(
        ownership,
        lee::test_utils::signed_by(
            vec![
                ownership,
                Actor::new(
                    system_accounts::sequencer_stake_config_account_id(),
                    sequencer_stake_program_id,
                ),
            ],
            [ownership_id],
        ),
        BTreeMap::from([(ownership_id, state.get_account_by_id(ownership_id).nonce)]),
        sequencer_stake_core::Message::UnstakeRequest {
            sequencer_key,
            amount,
            destination,
        },
    )
    .unwrap();
    let witness_set = witness_for_zone(&message, &state.zone(), &[ownership_key]);
    PublicTransaction::new(message, witness_set)
}

fn pending_payouts(
    state: &V03State,
    destination: AccountId,
) -> Vec<(u64, lee_core::native_token::Message)> {
    state
        .publications_from(0)
        .filter_map(|(position, publication)| match publication {
            lee::Publication::Clear(body) => Some((position, body)),
            lee::Publication::Sealed(_) => None,
        })
        .filter(|(_, body)| {
            body.from.program_account_id == lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID
                && body.to == Actor::native_balance(destination)
        })
        .map(|(position, body)| (position, borsh::from_slice(&body.message).unwrap()))
        .collect()
}

// A payout destination already in public state, so settlement admits it as public.
fn signed_destination(state: &mut V03State, seed: u8) -> AccountId {
    let destination = AccountId::new([seed; 32]);
    state.force_insert_account(
        destination,
        Account {
            nonce: Nonce(1),
            ..Account::default()
        },
    );
    destination
}

/// Anyone can credit a program-owned account, so an `UnstakeRequest` sized off
/// the balance rather than the tracked stake must be rejected.
#[test]
fn an_unstake_request_cannot_exceed_the_tracked_stake() {
    let funding_key = TestSigner::new(31);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(32);
    let ownership_id = ownership_key.account_id();

    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let donation = 1;
    let sequencer_key = test_sequencer_key(0x43);

    let mut state = stake_test_state(funding_id, amount + donation);
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );
    state
        .transition_from_public_transaction(&stake, 1, 0)
        .expect("Stake should succeed");

    // Donate to the funds PDA without increasing the tracked stake.
    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);
    let message = lee::public_transaction::Message::try_new(
        Actor::native_balance(funding_id),
        lee::test_utils::signed_by(
            vec![
                Actor::native_balance(funding_id),
                Actor::native_balance(funds_id),
            ],
            [funding_id],
        ),
        BTreeMap::from([(funding_id, state.get_account_by_id(funding_id).nonce)]),
        lee_core::native_token::Message::Transfer {
            to: funds_id,
            amount: donation,
        },
    )
    .unwrap();
    let witness_set = witness_for(&message, &[&funding_key]);
    state
        .transition_from_public_transaction(&PublicTransaction::new(message, witness_set), 2, 0)
        .expect("donation should succeed");

    let balance = state
        .get_account_by_id(funds_id)
        .data
        .native_balance()
        .unwrap();
    assert_eq!(
        balance,
        amount + donation,
        "balance now exceeds total_staked"
    );

    let over = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        balance,
        funding_id,
    );
    state
        .transition_from_public_transaction(&over, 3, 0)
        .expect_err("an UnstakeRequest for the full balance must be rejected");

    // The tracked total is still releasable.
    let exact = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        funding_id,
    );
    state
        .transition_from_public_transaction(&exact, 4, 0)
        .expect("an UnstakeRequest for the tracked stake should succeed");
}

#[test]
fn dust_credited_before_a_stake_neither_blocks_nor_inflates_it() {
    let funding_key = TestSigner::new(71);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(72);
    let ownership_id = ownership_key.account_id();
    let griefer_key = TestSigner::new(73);
    let griefer_id = griefer_key.account_id();

    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let dust = 1;
    let sequencer_key = test_sequencer_key(0x47);

    let mut state = stake_test_state(funding_id, amount)
        .with_public_accounts([(griefer_id, Account::funded(dust))]);
    // Built before the credit lands, as a stake waiting in the mempool is.
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );

    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);
    let message = lee::public_transaction::Message::try_new(
        Actor::native_balance(griefer_id),
        lee::test_utils::signed_by(
            vec![
                Actor::native_balance(griefer_id),
                Actor::native_balance(funds_id),
            ],
            [griefer_id],
        ),
        BTreeMap::from([(griefer_id, state.get_account_by_id(griefer_id).nonce)]),
        lee_core::native_token::Message::Transfer {
            to: funds_id,
            amount: dust,
        },
    )
    .unwrap();
    let message = lee::public_transaction::Message {
        admission_evidence: vec![stake_funds_evidence(&ownership_id)],
        ..message
    };
    let witness_set = witness_for(&message, &[&griefer_key]);
    state
        .transition_from_public_transaction(&PublicTransaction::new(message, witness_set), 1, 0)
        .expect("anyone can credit the funds account");

    state
        .transition_from_public_transaction(&stake, GENESIS_BLOCK_ID, 0)
        .expect("the dust must not block the stake");

    assert_eq!(
        stake_entry(&state, sequencer_key).map(|entry| entry.total_staked),
        Some(amount),
        "the recorded stake is the requested amount, not the funds balance"
    );
    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        dust + amount
    );
    let record = sequencer_stake_core::StakeRecord::from_bytes(
        state
            .get_account_by_id(ownership_id)
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .as_ref(),
    )
    .expect("the ownership account holds the stake record");
    assert_eq!(record.sequencer_key, sequencer_key);
}

#[test]
fn a_stake_whose_funding_fails_records_nothing() {
    let funding_key = TestSigner::new(74);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(75);
    let ownership_id = ownership_key.account_id();

    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x48);

    let mut state = stake_test_state(funding_id, amount - 1);
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );

    let err = state
        .transition_from_public_transaction(&stake, 1, 0)
        .expect_err("a stake the funding account cannot cover must be refused");
    assert!(
        format!("{err:?}").contains("InsufficientBalance"),
        "rejected for the wrong reason: {err:?}"
    );

    assert_eq!(stake_entry(&state, sequencer_key), None);
    assert!(
        state
            .get_account_by_id(ownership_id)
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .is_empty(),
        "the ownership record rolls back with the failed transfer"
    );
    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);
    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .get_account_by_id(funding_id)
            .data
            .native_balance()
            .unwrap(),
        amount - 1
    );
}

#[test]
fn a_top_up_is_rejected_while_an_unstake_request_is_pending() {
    let funding_key = TestSigner::new(33);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(34);
    let ownership_id = ownership_key.account_id();

    let minimum = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x44);

    let mut state = stake_test_state(funding_id, 3 * minimum);
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        2 * minimum,
    );
    state
        .transition_from_public_transaction(&stake, 1, 0)
        .expect("Stake should succeed");

    // Partial release, leaving exactly the minimum staked.
    let request = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        minimum,
        funding_id,
    );
    state
        .transition_from_public_transaction(&request, 2, 0)
        .expect("partial UnstakeRequest should succeed");

    let top_up = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        minimum,
    );
    state
        .transition_from_public_transaction(&top_up, 3, 0)
        .expect_err("a top up must be rejected while an unstake request is pending");
}

#[test]
fn a_finalize_unstake_is_built_only_for_a_creditable_destination() {
    let funding_key = TestSigner::new(23);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(24);
    let ownership_id = ownership_key.account_id();
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x43);

    for (destination, built) in [
        (funding_id, 1),
        (system_accounts::fee_inbox_account_id(), 0),
        (AccountId::new([0x99; 32]), 0),
    ] {
        let mut state = stake_test_state(funding_id, amount);
        let stake = stake_transaction(
            &state,
            (funding_id, &funding_key),
            (ownership_id, &ownership_key),
            sequencer_key,
            amount,
        );
        state
            .transition_from_public_transaction(&stake, 1, 0)
            .unwrap();
        let request = unstake_request_transaction(
            &state,
            (ownership_id, &ownership_key),
            sequencer_key,
            0,
            destination,
        );
        state
            .transition_from_public_transaction(&request, 2, 0)
            .unwrap();

        assert_eq!(
            build_finalize_unstake_txs(&state, &BTreeSet::new()).len(),
            built,
            "destination {destination}"
        );
    }
}

#[test]
fn a_new_key_without_approvals_is_refused_after_the_genesis_block() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let funding_key = TestSigner::new(92);
    let funding_id = funding_key.account_id();
    let mut state = stake_test_state(funding_id, amount);
    let (ownership_id, ownership_key) = committee_ownership(0x48);
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        test_sequencer_key(0x48),
        amount,
    );

    let err = state
        .transition_from_public_transaction(&stake, GENESIS_BLOCK_ID + 1, 0)
        .expect_err("a new key needs approvals after the genesis block");
    assert!(
        format!("{err:?}").contains("OutOfValidityWindow"),
        "refused for the wrong reason: {err:?}"
    );
    assert_eq!(stake_entry(&state, test_sequencer_key(0x48)), None);
}

/// `FinalizeUnstake` drops a fully drained key's config entry, and the same
/// ownership account can stake again against it.
#[test]
fn a_fully_exited_ownership_account_can_stake_again() {
    let funding_key = TestSigner::new(21);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(22);
    let ownership_id = ownership_key.account_id();

    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x42);

    let mut state = V03State::new()
        .with_programs_at([(
            programs::sequencer_stake_account_id(),
            programs::sequencer_stake(),
            true,
        )])
        .with_public_accounts([
            (funding_id, Account::funded(amount)),
            (
                system_accounts::sequencer_stake_config_account_id(),
                system_accounts::sequencer_stake_config_account(
                    Some(crate::config::default_channel_params()),
                    Some(TEST_CHANNEL_ID),
                ),
            ),
        ]);

    // Founders that stay to admit the key again.
    stake_founders(&mut state, &[0x45, 0x46]);

    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );
    state
        .transition_from_public_transaction(&stake, 1, 0)
        .expect("initial Stake should succeed");
    assert_eq!(
        stake_entry(&state, sequencer_key).map(|entry| entry.total_staked),
        Some(amount)
    );

    // Full exit, releasing back to the (now drained) funding account.
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message::try_new(
        ownership,
        lee::test_utils::signed_by(
            vec![
                ownership,
                Actor::new(
                    system_accounts::sequencer_stake_config_account_id(),
                    sequencer_stake_program_id,
                ),
            ],
            [ownership_id],
        ),
        BTreeMap::from([(ownership_id, state.get_account_by_id(ownership_id).nonce)]),
        sequencer_stake_core::Message::UnstakeRequest {
            sequencer_key,
            amount,
            destination: funding_id,
        },
    )
    .unwrap();
    let witness_set = witness_for(&message, &[&ownership_key]);
    state
        .transition_from_public_transaction(&PublicTransaction::new(message, witness_set), 2, 0)
        .expect("UnstakeRequest should succeed");

    let finalize =
        build_finalize_unstake_tx(&state, ownership_id, sequencer_key, funding_id).unwrap();
    let LeeTransaction::Public(finalize) = finalize else {
        panic!("FinalizeUnstake should be a public transaction");
    };
    let released_at = 3;
    state
        .transition_from_public_transaction(&finalize, released_at, 0)
        .expect("FinalizeUnstake should succeed");

    assert_eq!(stake_entry(&state, sequencer_key), None, "key fully exited");
    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);
    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        0,
        "the funds PDA is drained"
    );
    assert_eq!(
        state
            .get_account_by_id(funding_id)
            .data
            .native_balance()
            .unwrap(),
        amount,
        "the destination received the released stake"
    );
    assert_eq!(
        state
            .get_account_by_id(ownership_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert!(
        !state
            .get_account_by_id(ownership_id)
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .is_empty(),
        "the ownership account keeps sequencer_stake's record after a full exit"
    );

    // Reuse the ownership account and funds PDA after a full exit.
    let restake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );
    state
        .transition_from_public_transaction(&restake, released_at.saturating_add(1), 0)
        .expect("a fully exited account should be able to stake again");

    let entry = stake_entry(&state, sequencer_key).expect("key is registered again");
    assert_eq!(entry.account_id, ownership_id);
    assert_eq!(entry.total_staked, amount);
    assert_eq!(entry.pending_unstake, None);
    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(
        state
            .get_account_by_id(ownership_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
}

#[test]
fn genesis_stakes_the_bootstrap_sequencer_at_the_configured_account() {
    let config = setup_sequencer_config();
    let bootstrap_sequencer_key = test_bootstrap_sequencer_key(&config);
    let (state, _genesis_txs, _) = sequencer_genesis::build_genesis_state(
        &config.genesis_spec(Some(bootstrap_sequencer_key)).unwrap(),
    );

    let stake_account = state.get_account_by_id(bootstrap_stake_account_id(&config));
    assert!(
        !stake_account
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .is_empty()
    );
    assert_eq!(
        state
            .get_account_by_id(system_accounts::stake_funds_account_id(
                &bootstrap_stake_account_id(&config)
            ))
            .data
            .native_balance()
            .unwrap(),
        system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE
    );

    let stake_config = sequencer_stake_core::SequencerStakeConfig::from_bytes(
        state
            .get_account_by_id(system_accounts::sequencer_stake_config_account_id())
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .as_ref(),
    )
    .expect("genesis config account should decode");
    assert_eq!(
        stake_config.entries[&bootstrap_sequencer_key].account_id,
        bootstrap_stake_account_id(&config)
    );
}

/// The genesis stake account must be one the operator can sign for, so the
/// bootstrap sequencer can top up and exit like any self-joined staker.
#[test]
fn the_bootstrap_sequencer_can_request_an_unstake_of_its_genesis_stake() {
    let config = setup_sequencer_config();
    let bootstrap_sequencer_key = test_bootstrap_sequencer_key(&config);
    let (mut state, _genesis_txs, _) = sequencer_genesis::build_genesis_state(
        &config.genesis_spec(Some(bootstrap_sequencer_key)).unwrap(),
    );

    let stake_id = bootstrap_stake_account_id(&config);
    let destination = TestSigner::new(56).account_id();

    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let ownership = Actor::new(stake_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message::try_new(
        ownership,
        lee::test_utils::signed_by(
            vec![
                ownership,
                Actor::new(
                    system_accounts::sequencer_stake_config_account_id(),
                    sequencer_stake_program_id,
                ),
            ], // The genesis Stake transaction already signed once with this account.
            signer_nonces(&[&bootstrap_stake_key(&config)], vec![Nonce(1)])
                .keys()
                .copied(),
        ),
        // The genesis Stake transaction already signed once with this account.
        signer_nonces(&[&bootstrap_stake_key(&config)], vec![Nonce(1)]),
        sequencer_stake_core::Message::UnstakeRequest {
            sequencer_key: bootstrap_sequencer_key,
            amount: system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
            destination,
        },
    )
    .unwrap();
    let witness_set = witness_for_zone(&message, &state.zone(), &[&bootstrap_stake_key(&config)]);
    let tx = PublicTransaction::new(message, witness_set);

    state
        .transition_from_public_transaction(&tx, 1, 0)
        .expect("the bootstrap sequencer should be able to request an unstake");

    assert_eq!(
        stake_entry(&state, bootstrap_sequencer_key)
            .and_then(|entry| entry.pending_unstake)
            .map(|pending| pending.amount),
        Some(system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE)
    );
}

/// The sink burned stakes land in.
fn slash_sink_id() -> AccountId {
    sequencer_stake_core::slash_sink_account_id(programs::sequencer_stake_account_id())
}

/// Stakes `amount` for a fresh key and returns everything a slash test needs.
fn slashable_state(
    amount: u128,
) -> (
    V03State,
    sequencer_stake_core::SequencerKey,
    AccountId,
    TestSigner,
) {
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(42);
    let ownership_id = ownership_key.account_id();
    let sequencer_key = test_sequencer_key(0x44);

    // Two peers alongside the offender: no single key can clear the threshold,
    // so a burn takes approvals the offender cannot supply for itself.
    let mut state = stake_test_state(funding_id, amount.saturating_mul(3));
    let stake = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
    );
    state
        .transition_from_public_transaction(&stake, 1, 0)
        .expect("Stake should succeed");

    // Staked in the genesis block.
    for seed in [0x45, 0x46] {
        let (peer_id, peer_key) = committee_ownership(seed);
        let stake = stake_transaction(
            &state,
            (funding_id, &funding_key),
            (peer_id, &peer_key),
            test_sequencer_key(seed),
            amount,
        );
        state
            .transition_from_public_transaction(&stake, GENESIS_BLOCK_ID, 0)
            .expect("Stake should succeed");
    }

    (state, sequencer_key, ownership_id, ownership_key)
}

/// An approval signed by `seed`'s channel signing key.
fn test_approval(
    state: &V03State,
    seed: u8,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> sequencer_stake_core::SlashApproval {
    let serial = stake_entry(state, sequencer_key).map_or(0, |entry| entry.serial);
    test_approval_on(
        TEST_CHANNEL_ID,
        TEST_STAKE_SALT,
        serial,
        seed,
        sequencer_key,
    )
}

/// The same, over `channel_id` and `salt` instead of the chain's own.
fn test_approval_on(
    channel_id: [u8; 32],
    salt: [u8; 32],
    serial: u64,
    seed: u8,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> sequencer_stake_core::SlashApproval {
    let key = Ed25519Key::from_bytes(&[seed; 32]);
    let message = sequencer_stake_core::slash_approval_message(
        channel_id,
        salt,
        sequencer_key,
        serial,
        TEST_INSCRIPTION,
    );
    sequencer_stake_core::SlashApproval {
        signer: sequencer_stake_core::SequencerKey::new(key.public_key().to_bytes())
            .expect("a channel signing public key is a valid Ed25519 public key"),
        signature: key.sign_payload(&message).to_bytes().to_vec(),
    }
}

fn slash_transaction(
    ownership_id: AccountId,
    sequencer_key: sequencer_stake_core::SequencerKey,
    approvals: Vec<sequencer_stake_core::SlashApproval>,
) -> PublicTransaction {
    let LeeTransaction::Public(tx) = sequencer_slasher_actor::build_slash_tx(
        ownership_id,
        &sequencer_slasher_actor::protocol::Offence {
            offender: sequencer_key,
            inscription: TEST_INSCRIPTION,
        },
        approvals,
    )
    .expect("Slash tx should build") else {
        unreachable!("build_slash_tx builds a public transaction")
    };
    tx
}

#[test]
fn a_slash_burns_the_tracked_stake_to_the_sink() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, _ownership_key) = slashable_state(amount);

    let slash = slash_transaction(
        ownership_id,
        sequencer_key,
        vec![
            test_approval(&state, 0x45, sequencer_key),
            test_approval(&state, 0x46, sequencer_key),
        ],
    );
    state
        .transition_from_public_transaction(&slash, 4, 0)
        .expect("Slash should succeed");

    assert_eq!(
        state
            .get_account_by_id(system_accounts::stake_funds_account_id(&ownership_id))
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(stake_entry(&state, sequencer_key), None);

    // A replay has no entry left to burn.
    assert!(
        state
            .transition_from_public_transaction(&slash, 3, 0)
            .is_err()
    );
}

fn write_stranger_actor_state_on_stake_funds(
    state: &mut V03State,
    ownership_id: AccountId,
) -> AccountId {
    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);
    let mut funds = state.get_account_by_id(funds_id);
    funds
        .data
        .set_actor_state(AccountId::new([66; 32]), vec![1].into());
    state.force_insert_account(funds_id, funds);
    funds_id
}

#[test]
fn a_slash_burns_from_funds_carrying_a_stranger_actor_state() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, _ownership_key) = slashable_state(amount);
    let funds_id = write_stranger_actor_state_on_stake_funds(&mut state, ownership_id);

    let slash = slash_transaction(
        ownership_id,
        sequencer_key,
        vec![
            test_approval(&state, 0x45, sequencer_key),
            test_approval(&state, 0x46, sequencer_key),
        ],
    );
    state
        .transition_from_public_transaction(&slash, 4, 0)
        .expect("a stranger record does not block the burn");

    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert!(
        !state
            .get_account_by_id(funds_id)
            .data
            .actor_state(AccountId::new([66; 32]))
            .is_empty(),
        "the stranger record is left untouched"
    );
}

#[test]
fn a_finalize_unstake_releases_from_funds_carrying_a_stranger_actor_state() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, ownership_key) = slashable_state(amount);
    let destination = signed_destination(&mut state, 67);
    let request = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        destination,
    );
    state
        .transition_from_public_transaction(&request, 2, 0)
        .expect("UnstakeRequest should succeed");
    let funds_id = write_stranger_actor_state_on_stake_funds(&mut state, ownership_id);

    let finalize =
        build_finalize_unstake_tx(&state, ownership_id, sequencer_key, destination).unwrap();
    let LeeTransaction::Public(finalize) = finalize else {
        panic!("FinalizeUnstake should be a public transaction");
    };
    state
        .transition_from_public_transaction(&finalize, 3, 0)
        .expect("a stranger record does not block the release");

    assert_eq!(
        state
            .get_account_by_id(funds_id)
            .data
            .native_balance()
            .unwrap(),
        0
    );
    assert_eq!(
        state
            .get_account_by_id(destination)
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(stake_entry(&state, sequencer_key), None);
}

#[test]
fn a_top_up_must_add_at_least_the_minimum() {
    let funding_key = TestSigner::new(35);
    let funding_id = funding_key.account_id();
    let ownership_key = TestSigner::new(36);
    let ownership_id = ownership_key.account_id();
    let minimum = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x47);

    let mut state = stake_test_state(funding_id, minimum.saturating_mul(3));
    let stake = |state: &V03State, amount| {
        stake_transaction(
            state,
            (funding_id, &funding_key),
            (ownership_id, &ownership_key),
            sequencer_key,
            amount,
        )
    };
    state
        .transition_from_public_transaction(&stake(&state, minimum), 1, 0)
        .expect("Stake should succeed");

    assert!(
        state
            .clone()
            .transition_from_public_transaction(&stake(&state, minimum.saturating_sub(1)), 2, 0)
            .is_err(),
        "a top-up below the minimum must be rejected"
    );
    state
        .transition_from_public_transaction(&stake(&state, minimum), 2, 0)
        .expect("a top-up of the minimum should succeed");
    assert_eq!(
        stake_entry(&state, sequencer_key).map(|entry| entry.total_staked),
        Some(minimum.saturating_mul(2))
    );
}

#[test]
fn a_slash_claws_back_a_pending_unstake() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    // Two peers that are staying: the exiting offender approves nothing, and
    // the two left still clear the threshold between them.
    let mut state = committee_state(&[0x44, 0x45, 0x46], amount);
    let sequencer_key = test_sequencer_key(0x44);
    let (ownership_id, ownership_key) = committee_ownership(0x44);
    let destination = AccountId::new([77; 32]);

    let unstake = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        destination,
    );
    state
        .transition_from_public_transaction(&unstake, 4, 0)
        .expect("UnstakeRequest should succeed");

    let slash = slash_transaction(
        ownership_id,
        sequencer_key,
        vec![
            test_approval(&state, 0x45, sequencer_key),
            test_approval(&state, 0x46, sequencer_key),
        ],
    );
    state
        .transition_from_public_transaction(&slash, 5, 0)
        .expect("Slash should succeed");

    // The pending release burned with the rest; nothing is left to finalize.
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(
        state
            .get_account_by_id(system_accounts::stake_funds_account_id(&ownership_id))
            .data
            .native_balance()
            .unwrap(),
        0
    );
    let LeeTransaction::Public(finalize) =
        build_finalize_unstake_tx(&state, ownership_id, sequencer_key, destination).unwrap()
    else {
        unreachable!("build_finalize_unstake_tx builds a public transaction")
    };
    assert!(
        state
            .transition_from_public_transaction(&finalize, 5, 0)
            .is_err()
    );
}

fn balance_of(state: &V03State, account_id: AccountId) -> u128 {
    state
        .get_account_by_id(account_id)
        .data
        .native_balance()
        .unwrap()
}

fn restake(
    state: &mut V03State,
    ownership: (AccountId, &TestSigner),
    sequencer_key: sequencer_stake_core::SequencerKey,
    amount: u128,
    block_id: u64,
) -> Result<(), lee::error::LeeError> {
    let funding_key = TestSigner::new(43);
    let funding_id = funding_key.account_id();
    state.force_insert_account(funding_id, Account::funded(amount));
    let stake = stake_transaction(
        state,
        (funding_id, &funding_key),
        ownership,
        sequencer_key,
        amount,
    );
    state
        .transition_from_public_transaction(&stake, block_id, 0)
        .map(|_events| ())
}

#[test]
fn a_slashed_key_cannot_stake_again_nor_release_an_old_unstake_request() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, ownership_key) = slashable_state(amount);
    let destination = signed_destination(&mut state, 79);
    let request = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        destination,
    );
    state
        .transition_from_public_transaction(&request, 4, 0)
        .expect("UnstakeRequest should succeed");
    let LeeTransaction::Public(finalize) =
        build_finalize_unstake_tx(&state, ownership_id, sequencer_key, destination).unwrap()
    else {
        unreachable!("build_finalize_unstake_tx builds a public transaction")
    };

    let slash = slash_transaction(
        ownership_id,
        sequencer_key,
        vec![
            test_approval(&state, 0x45, sequencer_key),
            test_approval(&state, 0x46, sequencer_key),
        ],
    );
    state
        .transition_from_public_transaction(&slash, 5, 0)
        .expect("Slash should succeed");
    // With an entry again, the same approvals would slash the key a second time.
    let err = restake(
        &mut state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        6,
    )
    .expect_err("a slashed key must not stake again");
    assert!(
        format!("{err:?}").contains("a slashed sequencer key cannot stake again"),
        "rejected for the wrong reason: {err:?}"
    );

    state
        .transition_from_public_transaction(&finalize, 6, 0)
        .expect_err("the request died with the slashed entry");
    assert_eq!(
        balance_of(
            &state,
            system_accounts::stake_funds_account_id(&ownership_id)
        ),
        0
    );
    assert_eq!(stake_entry(&state, sequencer_key), None);
    assert_eq!(balance_of(&state, destination), 0);
}

#[test]
fn a_released_unstake_request_never_releases_a_restake() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, ownership_key) = slashable_state(amount);
    let first_serial = stake_entry(&state, sequencer_key)
        .expect("the key is staked")
        .serial;
    let destination = signed_destination(&mut state, 80);
    let request = unstake_request_transaction(
        &state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        destination,
    );
    state
        .transition_from_public_transaction(&request, 4, 0)
        .expect("UnstakeRequest should succeed");
    let LeeTransaction::Public(finalize) =
        build_finalize_unstake_tx(&state, ownership_id, sequencer_key, destination).unwrap()
    else {
        unreachable!("build_finalize_unstake_tx builds a public transaction")
    };
    state
        .transition_from_public_transaction(&finalize, 5, 0)
        .expect("FinalizeUnstake should succeed");
    assert_eq!(balance_of(&state, destination), amount);
    assert_eq!(stake_entry(&state, sequencer_key), None);

    restake(
        &mut state,
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        6,
    )
    .expect("the same ownership account should stake again");

    let err = state
        .transition_from_public_transaction(&finalize, 7, 0)
        .expect_err("a replayed release has no request behind it");
    assert!(
        format!("{err:?}").contains("no unstake request pending for this key"),
        "rejected for the wrong reason: {err:?}"
    );
    assert_eq!(
        balance_of(
            &state,
            system_accounts::stake_funds_account_id(&ownership_id)
        ),
        amount
    );
    let restaked = stake_entry(&state, sequencer_key).expect("the key staked again");
    assert_ne!(
        restaked.serial, first_serial,
        "a new stake takes a new serial"
    );
    assert_eq!(
        Some(restaked),
        Some(sequencer_stake_core::SequencerEntry {
            serial: restaked.serial,
            account_id: ownership_id,
            total_staked: amount,
            pending_unstake: None,
        })
    );
    assert_eq!(balance_of(&state, destination), amount);
}

fn private_keys(seed: u8) -> TestPrivateKeys {
    TestPrivateKeys {
        ask: lee_core::AuthorizationSecretKey([seed; 32]),
        d: [seed.wrapping_add(1); 32],
        z: [seed.wrapping_add(2); 32],
    }
}

fn update_witness(
    state: &V03State,
    keys: &TestPrivateKeys,
    account: Account,
) -> lee_core::PrivateWitness {
    let membership_proof = state
        .get_proof_for_commitment(&lee_core::Commitment::new(&keys.account_id(), &account))
        .expect("the account's commitment should be in state");
    lee::test_utils::update_witness(keys, account, membership_proof)
}

fn prove_and_settle(
    state: &mut V03State,
    root: TransactionEntry<lee::MessageWitness>,
    public_actors: Vec<Actor>,
    private_witnesses: Vec<lee_core::PrivateWitness>,
    recoveries: Vec<lee::RecipientEncryption>,
    admission_evidence: Vec<lee::PublicAccountEvidence>,
    block_id: u64,
) -> lee::PrivacyPreservingTransaction {
    let public_actor_states = public_actors
        .iter()
        .map(|actor| {
            (
                *actor,
                state
                    .get_account_by_id(actor.account_id)
                    .data
                    .actor_state(actor.program_account_id)
                    .clone(),
            )
        })
        .collect();
    let (output, proof) = lee::execute_and_prove(
        lee::ProvingInput {
            claims: Vec::new(),
            root,
            public_context: lee::PublicExecutionContext::new(
                lee::test_utils::signed_by(public_actors, []),
                [],
            ),
            private_witnesses,
            dummy_inputs: Vec::new(),
            ciphertext_padding: None,
            recoveries,
            private_promotions: BTreeSet::new(),
            fee: None,
        },
        &lee::Simulation {
            public_actor_states,
            admitted_accounts: None,
        },
        &lee::privacy_preserving_transaction::circuit::ProgramCatalog::from([(
            programs::sequencer_stake_account_id(),
            programs::sequencer_stake(),
        )]),
        |_| lee::SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .expect("the private transaction should prove");
    let tx = lee::PrivacyPreservingTransaction::new(
        lee::privacy_preserving_transaction::Message {
            admission_evidence,
            ..lee::privacy_preserving_transaction::Message::from_circuit_output(
                BTreeMap::new(),
                output,
            )
        },
        lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(vec![], proof),
    );
    state
        .transition_from_privacy_preserving_transaction(&tx, block_id, 0)
        .expect("the private transaction should settle");
    tx
}

fn receive_privately(
    state: &mut V03State,
    keys: &TestPrivateKeys,
    position: u64,
    body: lee_core::program::MessageBody,
    block_id: u64,
) -> lee::PrivacyPreservingTransaction {
    let membership_proof = state
        .get_proof_for_position(position)
        .expect("the message should have a membership path");
    prove_and_settle(
        state,
        TransactionEntry::Async(lee::MessageWitness {
            body,
            rho: None,
            membership_proof,
            filler: lee::DummyOutput::default(),
        }),
        Vec::new(),
        vec![lee_core::PrivateWitness {
            kind: lee_core::WitnessKind::Regular(lee_core::RegularKey::Nullifying(keys.nsk())),
            ..init_witness(keys)
        }],
        Vec::new(),
        Vec::new(),
        block_id,
    )
}

// Two public peers, and `sequencer_key` staked in the genesis block by a private owner paying from
// a private funding account, which binds the owner's address when `bound`.
fn privately_staked_state(
    amount: u128,
    sequencer_key: sequencer_stake_core::SequencerKey,
    bound: bool,
) -> (V03State, TestPrivateKeys) {
    let program_id = programs::sequencer_stake_account_id();
    let ownership = private_keys(0x61);
    let funding = private_keys(0x64);
    let funding_account = Account::funded(amount);
    let mut state = committee_state(&[0x45, 0x46], amount).with_private_accounts([(
        lee_core::Commitment::new(&funding.account_id(), &funding_account),
        lee_core::Nullifier::for_account_initialization(&funding.account_id(), &funding.nsk()),
    )]);
    let private_witnesses = vec![
        init_witness(&ownership).with_signer_programs([program_id]),
        update_witness(&state, &funding, funding_account),
    ];
    let admission = test_admission(&state, sequencer_key, ownership.account_id());
    prove_and_settle(
        &mut state,
        TransactionEntry::Sync(RootCall {
            to: Actor::new(ownership.account_id(), program_id),
            message: borsh::to_vec(&sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                has_record: false,
                funding: funding.account_id(),
                admission: Some(admission),
            })
            .unwrap(),
        }),
        vec![
            Actor::native_balance(system_accounts::stake_funds_account_id(
                &ownership.account_id(),
            )),
            Actor::new(
                system_accounts::sequencer_stake_config_account_id(),
                program_id,
            ),
        ],
        private_witnesses,
        if bound {
            vec![recovery(&ownership)]
        } else {
            Vec::new()
        },
        vec![stake_funds_evidence(&ownership.account_id())],
        GENESIS_BLOCK_ID,
    );
    (state, ownership)
}

fn recovery(keys: &TestPrivateKeys) -> lee::RecipientEncryption {
    lee::RecipientEncryption {
        recipient: lee::Recipient {
            npk: keys.npk(),
            vpk: keys.vpk(),
            kind: lee_core::PrivateAccountKind::Regular,
            opening: None,
        },
        esk: lee_core::EphemeralSecretKey([9; 32]),
    }
}

#[test]
fn a_privately_owned_and_funded_stake_is_slashed_without_its_owners_witness() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let offender = test_sequencer_key(0x44);
    let (mut state, ownership) = privately_staked_state(amount, offender, false);
    let ownership_id = ownership.account_id();
    let funds_id = system_accounts::stake_funds_account_id(&ownership_id);

    assert_eq!(
        stake_entry(&state, offender),
        Some(sequencer_stake_core::SequencerEntry {
            serial: stake_entry(&state, offender).map_or(0, |entry| entry.serial),
            account_id: ownership_id,
            total_staked: amount,
            pending_unstake: None,
        })
    );
    assert_eq!(balance_of(&state, funds_id), amount);
    assert!(state.get_account_by_id_ref(ownership_id).is_none());

    let slash = slash_transaction(
        ownership_id,
        offender,
        vec![
            test_approval(&state, 0x45, offender),
            test_approval(&state, 0x46, offender),
        ],
    );
    // Nothing the owner holds is read or signed.
    assert!(!slash.affected_public_account_ids().contains(&ownership_id));
    assert!(slash.witness_set().entries().is_empty());
    state
        .transition_from_public_transaction(&slash, 4, 0)
        .expect("the peers' approvals alone should slash a private stake");

    assert_eq!(balance_of(&state, funds_id), 0);
    assert_eq!(balance_of(&state, slash_sink_id()), amount);
    assert_eq!(stake_entry(&state, offender), None);
}

// `state` with `TIPS` waiting in the fee inbox and the fee program to distribute them.
fn tipped(state: V03State) -> V03State {
    state
        .with_programs_at([(programs::fee_account_id(), programs::fee(), true)])
        .with_public_accounts([
            (
                system_accounts::fee_state_account_id(),
                system_accounts::fee_state_account(),
            ),
            (system_accounts::fee_escrow_account_id(), Account::default()),
            (
                system_accounts::fee_inbox_account_id(),
                Account::funded(TIPS),
            ),
        ])
}

// Distributes the tips to `sequencer_key`'s reward account, the way block production does.
fn distribute_tips(
    state: &mut V03State,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> FeePayee {
    let summary = fee_core::BlockFeeSummary {
        revenue_tip: TIPS,
        ..fee_core::BlockFeeSummary::default()
    };
    let payout =
        chain_state::apply::block_payout(&chain_state::apply::opening_fee_state(state), &summary);
    let payee = crate::reward_payee(state, sequencer_key).expect("the reward account can be paid");
    state
        .transition_from_public_transaction(&fee_invocation(summary, payout, payee), 4, 0)
        .expect("the fee transaction should apply");
    payee
}

#[test]
fn production_is_refused_while_a_private_owners_reward_account_cannot_be_paid() {
    let sequencer_key = test_sequencer_key(0x44);
    let (state, ownership) = privately_staked_state(
        system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
        sequencer_key,
        false,
    );

    let refusal = crate::reward_payee(&state, sequencer_key)
        .expect_err("an unbound private owner cannot be paid")
        .to_string();

    assert!(refusal.contains(&ownership.account_id().to_string()));
    assert!(refusal.contains("bound to a recovery note"));
}

#[test]
fn a_private_owners_fee_revenue_is_published_under_its_recovery_binding() {
    let sequencer_key = test_sequencer_key(0x44);
    let (state, ownership) = privately_staked_state(
        system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
        sequencer_key,
        true,
    );
    let mut state = tipped(state);

    assert_eq!(
        distribute_tips(&mut state, sequencer_key),
        FeePayee::Bound(ownership.account_id())
    );
    let [(position, lee_core::native_token::Message::Credit(TIPS))] =
        pending_payouts(&state, ownership.account_id())[..]
    else {
        panic!("exactly the tips should be pending for the owner");
    };
    let Some((_, lee::Publication::Clear(_))) = state.publications_from(position).next() else {
        panic!("the tips should be published clear");
    };
    assert!(state.recovery_binding(ownership.account_id()).is_some());
    assert!(
        state
            .get_account_by_id_ref(ownership.account_id())
            .is_none()
    );
}

#[test]
fn a_private_withdrawal_to_a_private_destination_is_received_only_by_proof() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let sequencer_key = test_sequencer_key(0x44);
    let program_id = programs::sequencer_stake_account_id();
    let (mut state, ownership) = privately_staked_state(amount, sequencer_key, false);
    let destination = private_keys(0x67);

    // The ownership account as the private Stake committed it.
    let staked_ownership = Account {
        nonce: Nonce::default().private_account_nonce_increment(&ownership.nsk()),
        ..Account::default().with_actor_state(
            program_id,
            sequencer_stake_core::StakeRecord { sequencer_key }
                .to_bytes()
                .into(),
        )
    };
    let request_block = 4;
    let private_witnesses = vec![
        update_witness(&state, &ownership, staked_ownership)
            .with_signer_programs([programs::sequencer_stake_account_id()]),
    ];
    // The request proves the destination's recovery binding, which the keeper's release reuses.
    prove_and_settle(
        &mut state,
        TransactionEntry::Sync(RootCall {
            to: Actor::new(ownership.account_id(), program_id),
            message: borsh::to_vec(&sequencer_stake_core::Message::UnstakeRequest {
                sequencer_key,
                amount,
                destination: destination.account_id(),
            })
            .unwrap(),
        }),
        vec![Actor::new(
            system_accounts::sequencer_stake_config_account_id(),
            program_id,
        )],
        private_witnesses,
        vec![recovery(&destination)],
        Vec::new(),
        request_block,
    );

    assert_eq!(
        build_finalize_unstake_txs(&state, &BTreeSet::from([sequencer_key])).len(),
        1,
        "a bound private destination is creditable"
    );
    let LeeTransaction::Public(finalize) = build_finalize_unstake_tx(
        &state,
        ownership.account_id(),
        sequencer_key,
        destination.account_id(),
    )
    .unwrap() else {
        unreachable!("build_finalize_unstake_tx builds a public transaction")
    };
    let released_at = request_block + 1;
    state
        .transition_from_public_transaction(&finalize, released_at, 0)
        .expect("the release should need no witness from the owner");
    assert_eq!(
        balance_of(
            &state,
            system_accounts::stake_funds_account_id(&ownership.account_id())
        ),
        0
    );
    assert_eq!(stake_entry(&state, sequencer_key), None);
    assert!(
        state
            .get_account_by_id_ref(destination.account_id())
            .is_none()
    );
    let [(position, lee_core::native_token::Message::Credit(paid))] =
        pending_payouts(&state, destination.account_id())[..]
    else {
        panic!("exactly one native credit should be pending for the destination");
    };
    assert_eq!(paid, amount);
    // The keeper knows no key or opening: its release relies on the binding the request proved.
    let lee::Publication::Clear(body) = state
        .publications_from(position)
        .next()
        .expect("the payout should be published")
        .1
    else {
        panic!("a public keeper publishes the payout clear");
    };
    assert!(state.recovery_binding(destination.account_id()).is_some());

    let nsk = destination.nsk();
    let commitment = lee_core::Commitment::for_message(&body);
    receive_privately(
        &mut state,
        &destination,
        position,
        body,
        released_at.saturating_add(2),
    );
    assert!(state.is_spent(&lee_core::Nullifier::for_message(
        &nsk,
        &commitment,
        position
    )));
    assert!(
        state
            .get_proof_for_commitment(&lee_core::Commitment::new(
                &destination.account_id(),
                &Account {
                    nonce: Nonce::default().private_account_nonce_increment(&nsk),
                    ..Account::funded(amount)
                },
            ))
            .is_some()
    );
}

#[tokio::test]
async fn a_slash_lands_over_a_pending_partial_unstake() {
    // The release is due in the block the slash is proposed for; it must not pre-empt it.
    let mut sequencer = common_setup_with_config(setup_sequencer_config()).await;
    let amount = 2 * system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let offender = test_sequencer_key(0x44);
    let (offender_id, offender_key) = committee_ownership(0x44);
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();

    let config = {
        let chain = sequencer.chain();
        let mut chain = chain.lock().await;
        let state = chain.head_state_mut();
        state.force_insert_account(funding_id, Account::funded(2 * amount));
        for seed in [0x44, 0x45] {
            let (ownership_id, ownership_key) = committee_ownership(seed);
            let stake = stake_transaction(
                state,
                (funding_id, &funding_key),
                (ownership_id, &ownership_key),
                test_sequencer_key(seed),
                amount,
            );
            state
                .transition_from_public_transaction(&stake, 1, 0)
                .expect("Stake should succeed");
        }
        let unstake = unstake_request_transaction(
            state,
            (offender_id, &offender_key),
            offender,
            1,
            offender_id,
        );
        state
            .transition_from_public_transaction(&unstake, 1, 0)
            .expect("UnstakeRequest should succeed");
        crate::committee_discovery::read_config(state).expect("genesis writes the stake config")
    };
    let channel_id = config.channel_id.expect("genesis sets the channel id");
    let serial = config.entries[&offender].serial;
    let approval = test_approval_on(channel_id, config.salt, serial, 0x45, offender);

    let slasher = sequencer.slasher_ref.clone();
    slasher
        .ask(sequencer_slasher_actor::protocol::SetCommittee(config))
        .await
        .unwrap();
    slasher
        .ask(sequencer_slasher_actor::protocol::Report {
            offences: vec![sequencer_slasher_actor::protocol::ReportedOffence {
                signer: offender.to_bytes(),
                inscription: TEST_INSCRIPTION,
                fault: sequencer_slasher_actor::protocol::Fault::NotABlock,
            }],
        })
        .await
        .unwrap();
    slasher
        .ask(sequencer_slasher_actor::protocol::Approval {
            serial,
            offence: sequencer_slasher_actor::protocol::Offence {
                offender,
                inscription: TEST_INSCRIPTION,
            },
            signer: approval.signer,
            signature: approval.signature.try_into().unwrap(),
        })
        .await
        .unwrap();

    let block = sequencer.build_block_from_mempool().await.unwrap().block;
    let stake_program_id = programs::sequencer_stake_account_id();
    let stake_instruction = |tx: &LeeTransaction| {
        let LeeTransaction::Public(tx) = tx else {
            return None;
        };
        let lee::RootCall { to, message } = &tx.message().execution.root;
        (to.program_account_id == stake_program_id)
            .then(|| borsh::from_slice(message).ok())
            .flatten()
    };
    assert!(block.body.transactions.iter().any(|tx| {
        matches!(
            stake_instruction(tx),
            Some(sequencer_stake_core::Message::Slash { sequencer_key, .. })
                if sequencer_key == offender
        )
    }));
    assert!(!block.body.transactions.iter().any(|tx| {
        matches!(
            stake_instruction(tx),
            Some(sequencer_stake_core::Message::FinalizeUnstake { sequencer_key })
                if sequencer_key == offender
        )
    }));
}

/// A sequencer on `channel` whose head holds `seed`'s key with its whole stake pending release.
async fn sequencer_with_a_full_exit(
    channel: CannedChannel,
    seed: u8,
) -> SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>> {
    let sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;
    set_up_a_full_exit(&sequencer, seed).await;
    sequencer
}

/// Gives the head `seed`'s key with its whole stake pending release.
async fn set_up_a_full_exit(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    seed: u8,
) {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (ownership_id, ownership_key) = committee_ownership(seed);
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();
    {
        let chain = sequencer.chain();
        let mut chain = chain.lock().await;
        let state = chain.head_state_mut();
        state.force_insert_account(funding_id, Account::funded(amount));
        let stake = stake_transaction(
            state,
            (funding_id, &funding_key),
            (ownership_id, &ownership_key),
            test_sequencer_key(seed),
            amount,
        );
        state
            .transition_from_public_transaction(&stake, 1, 0)
            .expect("Stake should succeed");
        let unstake = unstake_request_transaction(
            state,
            (ownership_id, &ownership_key),
            test_sequencer_key(seed),
            amount,
            ownership_id,
        );
        state
            .transition_from_public_transaction(&unstake, 1, 0)
            .expect("UnstakeRequest should succeed");
    }
}

#[tokio::test]
async fn a_full_exit_is_left_out_until_its_removal_is_final() {
    let channel = CannedChannel {
        pending_removals: [test_sequencer_key(0x46)].into(),
        ..CannedChannel::empty()
    };
    let mut sequencer = sequencer_with_a_full_exit(channel, 0x46).await;

    let built = sequencer.build_block_from_mempool().await.unwrap();

    assert!(
        !chain_state::full_stake_releases::finalize_unstake_keys(&built.block)
            .contains(&test_sequencer_key(0x46))
    );
}

#[tokio::test]
async fn a_left_out_stake_release_frees_its_signers_pending_slots() {
    let channel = CannedChannel {
        pending_removals: [test_sequencer_key(0x46)].into(),
        ..CannedChannel::empty()
    };
    let mut sequencer = sequencer_with_a_full_exit(channel, 0x46).await;
    let zone = head_zone(&sequencer).await;
    let payer = &initial_pub_accounts_private_keys()[0];
    let payer_signer = TestSigner::from(&payer.secret);
    let (ownership_id, _) = committee_ownership(0x46);
    // A user's FinalizeUnstake before the removal is final, paid by a signer: it holds the payer's
    // slot at nonce 0 and is left out at build.
    let config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    let message = lee::public_transaction::Message::try_new_with_fees(
        config,
        lee::test_utils::signed_by(
            vec![
                config,
                Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                Actor::native_balance(ownership_id),
                Actor::native_balance(payer.account_id),
            ],
            [payer_signer.account_id()],
        ),
        signer_nonces(&[&payer_signer], vec![Nonce(0)]),
        sequencer_stake_core::Message::FinalizeUnstake {
            sequencer_key: test_sequencer_key(0x46),
        },
        common::test_utils::test_fee_declaration(payer.account_id),
    )
    .unwrap();
    let witness_set = witness_for_zone(&message, &zone, &[&payer_signer]);
    let early = LeeTransaction::Public(PublicTransaction::new(message, witness_set));
    assert_eq!(
        sequencer.admit(&early).await.unwrap(),
        crate::pending::Admission::New
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, early.clone()))
        .unwrap();

    let built = sequencer.build_block_from_mempool().await.unwrap();

    assert!(!built.block.body.transactions.contains(&early));
    let retry = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        payer.account_id,
        0,
        initial_pub_accounts_private_keys()[1].account_id,
        1,
        &payer_signer,
    );
    assert_eq!(
        sequencer.admit(&retry).await.unwrap(),
        crate::pending::Admission::New,
        "the left-out transaction's slot is free again"
    );
}

#[tokio::test]
async fn a_submitted_stake_is_included_only_when_it_pays_its_fee() {
    type Core = SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>;

    let sequencer = start_sequencer(setup_sequencer_config()).await;
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let funded = amount + u128::from(u64::MAX);
    let (ownership_id, ownership_key) = committee_ownership(0x46);
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();
    let mut state = sequencer.chain().lock().await.head_state().clone();
    state.force_insert_account(funding_id, Account::funded(funded));

    let fee_less = stake_transaction(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        test_sequencer_key(0x46),
        amount,
    );
    let message = lee::public_transaction::Message {
        fee: Some(common::test_utils::test_fee_declaration(funding_id)),
        ..fee_less.message().clone()
    };
    let witness_set = witness_for_zone(&message, &state.zone(), &[&funding_key, &ownership_key]);
    let paying = PublicTransaction::new(message, witness_set);

    let opening = chain_state::apply::opening_fee_state(&state);
    let mut apply = |tx: PublicTransaction| {
        Core::apply_mempool_transaction(
            &mut state,
            TransactionOrigin::User,
            &LeeTransaction::Public(tx),
            // A new key stakes without approvals only in the genesis block.
            GENESIS_BLOCK_ID,
            0,
            &mut Vec::new(),
            &opening,
            0,
            &mut fee_core::BlockFeeSummary::default(),
            lee::DevProofs::Allowed,
        )
    };

    assert_eq!(
        apply(fee_less).unwrap().err(),
        Some(crate::Skipped::FeeScreen)
    );
    let receipt = apply(paying)
        .unwrap()
        .expect("a fee-paying stake is included");
    assert!(receipt.success);
    let balance = state
        .get_account_by_id(funding_id)
        .data
        .native_balance()
        .unwrap();
    assert!(
        balance < funded - amount,
        "the funder pays the stake and the fee"
    );
}

#[tokio::test]
async fn a_submitted_fee_exempt_stake_release_is_dropped_by_the_builder() {
    type Core = SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>;

    let sequencer = sequencer_with_a_full_exit(CannedChannel::empty(), 0x46).await;
    let state = sequencer.chain().lock().await.head_state().clone();
    let (ownership_id, _) = committee_ownership(0x46);
    let release =
        build_finalize_unstake_tx(&state, ownership_id, test_sequencer_key(0x46), ownership_id)
            .unwrap();
    let opening = chain_state::apply::opening_fee_state(&state);
    let apply = |origin| {
        Core::apply_mempool_transaction(
            &mut state.clone(),
            origin,
            &release,
            2,
            0,
            &mut Vec::new(),
            &opening,
            0,
            &mut fee_core::BlockFeeSummary::default(),
            lee::DevProofs::Allowed,
        )
    };

    assert_eq!(
        apply(TransactionOrigin::User).unwrap().err(),
        Some(crate::Skipped::Invalid)
    );
    assert_eq!(
        apply(TransactionOrigin::Gossip).unwrap().err(),
        Some(crate::Skipped::Invalid)
    );
    assert!(apply(TransactionOrigin::Sequencer).unwrap().is_ok());
}

#[tokio::test]
async fn a_full_exit_lands_once_its_removal_is_final() {
    let mut sequencer = sequencer_with_a_full_exit(CannedChannel::empty(), 0x46).await;

    let built = sequencer.build_block_from_mempool().await.unwrap();

    let leaving = test_sequencer_key(0x46);
    assert!(
        chain_state::full_stake_releases::finalize_unstake_keys(&built.block).contains(&leaving)
    );
}

#[tokio::test]
async fn a_block_releasing_a_stake_before_its_removal_is_final_is_invalid() {
    let mut sequencer = sequencer_with_a_full_exit(CannedChannel::empty(), 0x46).await;
    let built = sequencer.build_block_from_mempool().await.unwrap();
    let mut state = sequencer.chain().lock().await.head_state().clone();

    let err = chain_state::apply_judged_block_to_state(
        &built.block,
        &mut state.clone(),
        Some(&BTreeSet::new()),
        lee::DevProofs::Allowed,
    )
    .expect_err("a release before its removal is final is refused");
    assert!(matches!(
        err,
        chain_state::BlockIngestError::UnfinalizedRelease { .. }
    ));
    assert!(err.is_invalid_block());

    chain_state::apply_judged_block_to_state(
        &built.block,
        &mut state,
        Some(&BTreeSet::from([test_sequencer_key(0x46)])),
        lee::DevProofs::Allowed,
    )
    .expect("a release whose removal is final applies");
}

#[tokio::test]
async fn a_held_block_finalized_by_its_child_is_judged_from_final_blocks() {
    let leaving = test_sequencer_key(0x46);
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
    // Finalized first, so the stake below is on the final state too.
    let bootstrap = sequencer.chain().lock().await.view().to_vec();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: bootstrap,
            ..empty_channel_update()
        })
        .await;
    assert!(
        sequencer.chain().lock().await.view().is_empty(),
        "the bootstrap entries should be final"
    );
    set_up_a_full_exit(&sequencer, 0x46).await;
    let releasing = sequencer.run_production_turn().await.unwrap();
    let child = sequencer.run_production_turn().await.unwrap();
    let releasing_block = block_at(&sequencer, releasing).await.unwrap();
    assert!(
        chain_state::full_stake_releases::finalize_unstake_keys(&releasing_block)
            .contains(&leaving)
    );

    // The release looked final when it was produced; read from final blocks, it is not.
    channel.serve(CannedChannel {
        pending_removals: [leaving].into(),
        ..CannedChannel::empty()
    });
    let child_block = block_at(&sequencer, child).await.unwrap();
    let finalized = finalized_as_held(&sequencer.chain(), &child_block).await;
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: vec![finalized],
            ..empty_channel_update()
        })
        .await;

    let final_tip = sequencer.chain().lock().await.final_tip();
    assert!(
        final_tip.is_none_or(|tip| tip.block_id < releasing),
        "the releasing block should not reach the final tier"
    );
}

/// A sequencer with `seed`'s whole stake pending release, and a block releasing it.
async fn a_built_full_exit(
    channel: SharedChannel,
    seed: u8,
) -> (
    SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    Block,
) {
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel).await;
    let bootstrap = sequencer.chain().lock().await.view().to_vec();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: bootstrap,
            ..empty_channel_update()
        })
        .await;
    set_up_a_full_exit(&sequencer, seed).await;
    let block = sequencer.build_block_from_mempool().await.unwrap().block;
    assert!(
        chain_state::full_stake_releases::finalize_unstake_keys(&block)
            .contains(&test_sequencer_key(seed))
    );
    (sequencer, block)
}

#[tokio::test]
async fn a_recovered_peer_release_is_judged() {
    let leaving = test_sequencer_key(0x46);
    let channel = CannedChannel::empty().share();
    let (sequencer, block) = a_built_full_exit(channel.clone(), 0x46).await;
    channel.serve(CannedChannel {
        pending_removals: [leaving].into(),
        ..CannedChannel::empty()
    });

    let chain = sequencer.chain();
    let mut chain = chain.lock().await;
    let head_before = chain.head_tip();
    let msg = MsgId::from([0x77; 32]);
    let peer_block = sequencer_bedrock_actor::protocol::PendingBlock {
        block: Some(block),
        outcome: PublishOutcome {
            this_msg: msg,
            parent: chain.pin(),
            released_notes: Vec::new(),
            pinned_notes: Vec::new(),
        },
        signer: Some(Ed25519Key::from_bytes(&[9; 32]).public_key()),
    };
    crate::recovery::recover_pending_blocks(
        &mut chain,
        &sequencer.storage_ref,
        &sequencer.bedrock_pool_ref,
        sequencer.channel_id,
        &sequencer.channel_signing_key.public_key(),
        vec![peer_block],
    )
    .await
    .unwrap();

    let held = chain.view().last().expect("the peer's block is held");
    assert_eq!(held.msg, msg);
    assert!(held.finally_absent_keys.is_empty());
    assert_eq!(chain.head_tip(), head_before, "the release must not apply");
}

/// Whether the store holds a withdrawal intent for `note`.
async fn holds_withdrawal_intent(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    note: &NoteId,
) -> bool {
    sequencer
        .storage_ref
        .ask(Get::<crate::storage::bridge::PendingWithdrawalRecord>::new(
            crate::withdrawal_reconciliation_key(note),
        ))
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn only_a_recovered_block_of_ours_raises_withdrawal_intents() {
    let mut sequencer =
        start_sequencer_on(setup_sequencer_config(), CannedChannel::empty().share()).await;
    let block = sequencer.build_block_from_mempool().await.unwrap().block;
    let (peer_note, own_note) = (channel_note(1), channel_note(2));
    let chain = sequencer.chain();
    let mut chain = chain.lock().await;
    let (peer_msg, own_msg) = (MsgId::from([0x71; 32]), MsgId::from([0x72; 32]));
    let pending = |msg, parent, note, signer| sequencer_bedrock_actor::protocol::PendingBlock {
        block: Some(block.clone()),
        outcome: PublishOutcome {
            this_msg: msg,
            parent,
            released_notes: vec![note],
            pinned_notes: Vec::new(),
        },
        signer: Some(signer),
    };
    let own_key = sequencer.channel_signing_key.public_key();
    let recovered = vec![
        pending(own_msg, peer_msg, own_note, own_key),
        pending(
            peer_msg,
            chain.pin(),
            peer_note,
            Ed25519Key::from_bytes(&[9; 32]).public_key(),
        ),
    ];
    crate::recovery::recover_pending_blocks(
        &mut chain,
        &sequencer.storage_ref,
        &sequencer.bedrock_pool_ref,
        sequencer.channel_id,
        &own_key,
        recovered,
    )
    .await
    .unwrap();
    drop(chain);

    assert!(holds_withdrawal_intent(&sequencer, &own_note).await);
    assert!(!holds_withdrawal_intent(&sequencer, &peer_note).await);
}

#[tokio::test]
async fn a_re_reported_release_refolds_with_judged_keys() {
    let leaving = test_sequencer_key(0x46);
    let (sequencer, block) = a_built_full_exit(CannedChannel::empty().share(), 0x46).await;
    let chain = sequencer.chain();
    let mut chain = chain.lock().await;
    let head_before = chain.head_tip();
    let outcome = PublishOutcome {
        this_msg: mock_msg_of(&block),
        parent: chain.pin(),
        released_notes: Vec::new(),
        pinned_notes: Vec::new(),
    };
    let mut reported = entry_of(&block, outcome.parent);
    crate::record_published_block(
        &mut chain,
        &sequencer.storage_ref,
        outcome,
        block,
        [leaving].into(),
    )
    .await
    .unwrap();
    assert_ne!(
        chain.head_tip(),
        head_before,
        "trusted, the release applies"
    );

    reported.finally_absent_keys = BTreeSet::new();
    chain.apply_extension(vec![reported]);

    assert!(chain.view()[0].finally_absent_keys.is_empty());
    assert_eq!(
        chain.head_tip(),
        head_before,
        "judged, the release does not"
    );
}

/// A sequencer over a final bootstrap, with the entry of a block it produced that releases a full
/// stake and is not final yet, and no L1 evidence for any release.
async fn sequencer_holding_a_release() -> (
    SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    SharedChannel,
    ChannelEntry,
) {
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
    let bootstrap = sequencer.chain().lock().await.view().to_vec();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: bootstrap,
            ..empty_channel_update()
        })
        .await;
    set_up_a_full_exit(&sequencer, 0x46).await;
    let releasing = sequencer.run_production_turn().await.unwrap();
    let block = block_at(&sequencer, releasing).await.unwrap();
    assert!(
        chain_state::full_stake_releases::finalize_unstake_keys(&block)
            .contains(&test_sequencer_key(0x46))
    );
    let entry = finalized_as_held(&sequencer.chain(), &block).await;
    channel.set_removal_evidence(RemovalEvidence::Missing);
    (sequencer, channel, entry)
}

async fn final_height(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
) -> Option<u64> {
    let tip = sequencer.chain().lock().await.final_tip();
    tip.map(|tip| tip.block_id)
}

/// Whether `update` is taken in while L1 has no evidence for a release.
async fn is_taken_in(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    update: &ChannelUpdate,
) -> bool {
    tokio::time::timeout(TWO_VERDICT_READS, sequencer.on_channel_update(update))
        .await
        .is_ok()
}

fn finalizing(entries: Vec<ChannelEntry>) -> ChannelUpdate {
    ChannelUpdate {
        finalized: entries,
        ..empty_channel_update()
    }
}

#[tokio::test]
async fn a_final_release_waits_for_missing_evidence_then_applies() {
    let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
    let block_id = entry.block.as_ref().unwrap().header.block_id;
    let before = final_height(&sequencer).await;
    let chain = sequencer.chain();
    let update = finalizing(vec![entry]);

    tokio::join!(sequencer.on_channel_update(&update), async {
        tokio::time::sleep(TWO_VERDICT_READS).await;
        assert!(channel.removal_reads() > 1, "the evidence is read again");
        assert_eq!(
            chain.lock().await.final_tip().map(|tip| tip.block_id),
            before,
            "neither applied nor refused without evidence"
        );
        channel.set_removal_evidence(RemovalEvidence::Served);
    });

    assert_eq!(final_height(&sequencer).await, Some(block_id));
}

#[tokio::test]
async fn a_final_release_waits_for_missing_evidence_then_is_refused() {
    let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
    let before = final_height(&sequencer).await;
    let update = finalizing(vec![entry]);

    tokio::join!(sequencer.on_channel_update(&update), async {
        tokio::time::sleep(TWO_VERDICT_READS).await;
        channel.serve(CannedChannel {
            pending_removals: [test_sequencer_key(0x46)].into(),
            ..CannedChannel::empty()
        });
    });

    assert_eq!(final_height(&sequencer).await, before);
}

#[tokio::test]
async fn a_duplicate_final_release_needs_no_evidence() {
    let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
    let block_id = entry.block.as_ref().unwrap().header.block_id;
    channel.set_removal_evidence(RemovalEvidence::Served);
    sequencer
        .on_channel_update(&finalizing(vec![entry.clone()]))
        .await;
    assert_eq!(final_height(&sequencer).await, Some(block_id));
    channel.set_removal_evidence(RemovalEvidence::Missing);
    let mut next = entry.clone();
    next.msg = MsgId::from([0xd1; 32]);
    next.parent = entry.msg;

    for duplicate in [entry, next] {
        assert!(is_taken_in(&mut sequencer, &finalizing(vec![duplicate])).await);
        assert_eq!(final_height(&sequencer).await, Some(block_id));
    }
}

#[tokio::test]
async fn an_invalid_final_release_needs_no_evidence() {
    let (mut sequencer, _channel, entry) = sequencer_holding_a_release().await;
    let before = final_height(&sequencer).await;
    let valid = entry.block.clone().unwrap();
    // Misplaced, then one whose hash is right over a body that does not apply.
    let mut misplaced = valid.clone();
    misplaced.header.prev_block_hash = HashType([7; 32]);
    let mut unfunded = valid.clone();
    let release = unfunded
        .body
        .transactions
        .iter()
        .find(|tx| chain_state::full_stake_releases::finalize_unstake_key(tx).is_some())
        .cloned()
        .unwrap();
    unfunded.body.transactions.insert(0, release);
    unfunded.header.hash = unfunded.recompute_hash();

    let mut parent = entry.parent;
    for (n, block) in [misplaced, unfunded].into_iter().enumerate() {
        let msg = MsgId::from([0xe0 + u8::try_from(n).unwrap(); 32]);
        let invalid = ChannelEntry {
            msg,
            parent,
            block: Some(block),
            ..entry.clone()
        };
        assert!(
            is_taken_in(&mut sequencer, &finalizing(vec![invalid])).await,
            "invalid release {n} should not wait for evidence"
        );
        assert_eq!(final_height(&sequencer).await, before);
        assert_eq!(sequencer.chain().lock().await.final_msg(), msg);
        parent = msg;
    }
}

#[tokio::test]
async fn a_release_final_off_the_lineage_needs_no_evidence() {
    let (mut sequencer, _channel, entry) = sequencer_holding_a_release().await;
    let before = final_height(&sequencer).await;
    let stray = ChannelEntry {
        msg: MsgId::from([0xd2; 32]),
        parent: MsgId::from([0xd3; 32]),
        ..entry
    };

    assert!(is_taken_in(&mut sequencer, &finalizing(vec![stray])).await);
    assert_eq!(final_height(&sequencer).await, before);
}

#[tokio::test]
async fn view_entries_that_cannot_extend_the_head_need_no_evidence() {
    let (mut sequencer, _channel, entry) = sequencer_holding_a_release().await;
    let head = sequencer.chain().lock().await.head_tip().unwrap();
    // Its block is in the head already.
    let duplicate = ChannelEntry {
        msg: MsgId::from([0xd4; 32]),
        parent: entry.msg,
        ..entry
    };

    // Held once taken in, it still does not.
    for view in [vec![duplicate.clone()], vec![duplicate]] {
        let update = ChannelUpdate {
            view: ViewChange::Extension(view),
            ..empty_channel_update()
        };
        assert!(is_taken_in(&mut sequencer, &update).await);
        assert_eq!(
            sequencer.chain().lock().await.head_tip().unwrap().block_id,
            head.block_id
        );
    }
}

/// Reporting a held release again can only take its block out of the head, which L1 decides.
#[tokio::test]
async fn a_held_release_reported_again_waits_for_missing_evidence_then_is_judged() {
    for is_final in [true, false] {
        let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
        let release = entry.block.as_ref().unwrap().header.block_id;
        let update = ChannelUpdate {
            view: ViewChange::Extension(vec![entry]),
            ..empty_channel_update()
        };
        let chain = sequencer.chain();

        tokio::join!(sequencer.on_channel_update(&update), async {
            tokio::time::sleep(TWO_VERDICT_READS).await;
            assert!(channel.removal_reads() > 1, "the evidence is read again");
            let head = chain.lock().await.head_tip().unwrap();
            assert_eq!(head.block_id, release, "kept without evidence");
            channel.serve(CannedChannel {
                pending_removals: (!is_final)
                    .then(|| test_sequencer_key(0x46))
                    .into_iter()
                    .collect(),
                ..CannedChannel::empty()
            });
        });

        let head = chain.lock().await.head_tip().unwrap();
        assert_eq!(head.block_id == release, is_final, "final: {is_final}");
    }
}

/// A sequencer over a final bootstrap, with a block it built that mints an observed deposit and
/// releases a full stake, on the pin it was built on.
async fn a_built_mint_and_release() -> (
    SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    SharedChannel,
    DepositInfo,
    ChannelEntry,
) {
    let note = channel_note(1);
    let canned = || CannedChannel {
        channel_notes: HashSet::from([note]),
        ..CannedChannel::empty()
    };
    let channel = canned().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
    let bootstrap = sequencer.chain().lock().await.view().to_vec();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized: bootstrap,
            ..empty_channel_update()
        })
        .await;
    set_up_a_full_exit(&sequencer, 0x46).await;
    let deposit = deposit_info([0x5d; 32], 5, &[note]);
    sequencer
        .on_observed_deposits(std::slice::from_ref(&deposit))
        .await;
    let block = sequencer.build_block_from_mempool().await.unwrap().block;
    assert_eq!(mint_count(&block, [0x5d; 32], 5), 1);
    assert!(
        chain_state::full_stake_releases::finalize_unstake_keys(&block)
            .contains(&test_sequencer_key(0x46))
    );
    let entry = entry_of(&block, sequencer.chain().lock().await.pin());
    (sequencer, channel, deposit, entry)
}

/// Whether the head holds the block of `entry`.
async fn heads(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    entry: &ChannelEntry,
) -> bool {
    let hash = entry.block.as_ref().unwrap().header.hash;
    let chain = sequencer.chain();
    let chain = chain.lock().await;
    chain.head_blocks().any(|block| block.header.hash == hash)
}

fn extending(entries: Vec<ChannelEntry>) -> ChannelUpdate {
    ChannelUpdate {
        view: ViewChange::Extension(entries),
        ..empty_channel_update()
    }
}

fn pending_removals(channel: &SharedChannel, seeds: &[u8]) {
    channel.serve(CannedChannel {
        channel_notes: HashSet::from([channel_note(1)]),
        pending_removals: seeds.iter().map(|&seed| test_sequencer_key(seed)).collect(),
        ..CannedChannel::empty()
    });
}

/// A release out of the head when it is reported again is applied by a later deposit only as L1
/// judged it, not as it was trusted at publish.
#[tokio::test]
async fn a_deposit_applies_a_held_release_only_as_judged() {
    for is_final in [true, false] {
        let (mut sequencer, channel, deposit, entry) = a_built_mint_and_release().await;
        // A reorg drops the deposit between the build and the record of the publish.
        sequencer.observed_deposits.clear();
        {
            let chain = sequencer.chain();
            let mut chain = chain.lock().await;
            chain.retain_unfinal_l1_deposits(|_| false);
            let outcome = PublishOutcome {
                this_msg: entry.msg,
                parent: entry.parent,
                released_notes: Vec::new(),
                pinned_notes: vec![channel_note(1)],
            };
            crate::record_published_block(
                &mut chain,
                &sequencer.storage_ref,
                outcome,
                entry.block.clone().unwrap(),
                [test_sequencer_key(0x46)].into(),
            )
            .await
            .unwrap();
        }
        assert!(!heads(&sequencer, &entry).await, "its mint is not backed");
        pending_removals(&channel, if is_final { &[] } else { &[0x46] });
        sequencer
            .on_channel_update(&extending(vec![entry.clone()]))
            .await;

        sequencer.on_observed_deposits(&[deposit]).await;

        assert_eq!(
            heads(&sequencer, &entry).await,
            is_final,
            "final: {is_final}"
        );
    }
}

/// A peer's release seen before the deposit its block mints is final enters the head with it.
#[tokio::test]
async fn a_release_reported_before_its_deposit_is_final_enters_the_head_once_it_is() {
    for is_final in [true, false] {
        let (mut sequencer, channel, deposit, entry) = a_built_mint_and_release().await;
        pending_removals(&channel, if is_final { &[] } else { &[0x46] });
        sequencer
            .on_channel_update(&extending(vec![entry.clone()]))
            .await;
        assert!(!heads(&sequencer, &entry).await, "its mint is not backed");

        sequencer
            .on_channel_update(&ChannelUpdate {
                deposits: vec![(EARLY, deposit)],
                ..empty_channel_update()
            })
            .await;

        assert_eq!(
            heads(&sequencer, &entry).await,
            is_final,
            "final: {is_final}"
        );
    }
}

/// A release whose parent leaves the head and comes back, once final, comes back only as judged.
#[tokio::test]
async fn a_release_follows_its_parent_back_into_the_head_only_as_judged() {
    for is_final in [true, false] {
        let channel = CannedChannel::empty().share();
        let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
        let bootstrap = sequencer.chain().lock().await.view().to_vec();
        sequencer
            .on_channel_update(&ChannelUpdate {
                finalized: bootstrap,
                ..empty_channel_update()
            })
            .await;
        let mut entries = Vec::new();
        set_up_a_full_exit(&sequencer, 0x46).await;
        set_up_a_full_exit(&sequencer, 0x47).await;
        // The parent releases the first key, the child the second.
        for not_yet in [&[0x47][..], &[]] {
            pending_removals(&channel, not_yet);
            let id = sequencer.run_production_turn().await.unwrap();
            let block = block_at(&sequencer, id).await.unwrap();
            entries.push(finalized_as_held(&sequencer.chain(), &block).await);
        }
        let [parent, child] = <[ChannelEntry; 2]>::try_from(entries).unwrap();
        let releases = |entry: &ChannelEntry| {
            chain_state::full_stake_releases::finalize_unstake_keys(entry.block.as_ref().unwrap())
        };
        assert_eq!(releases(&parent), [test_sequencer_key(0x46)].into());
        assert_eq!(releases(&child), [test_sequencer_key(0x47)].into());
        assert!(heads(&sequencer, &child).await);

        // The parent's removal is not final where it is judged now.
        let child_pending: &[u8] = if is_final { &[] } else { &[0x47] };
        pending_removals(&channel, &[&[0x46], child_pending].concat());
        sequencer
            .on_channel_update(&extending(vec![parent.clone(), child.clone()]))
            .await;
        assert!(!heads(&sequencer, &parent).await);
        assert!(!heads(&sequencer, &child).await);

        // It is where the parent becomes final.
        pending_removals(&channel, child_pending);
        sequencer.on_channel_update(&finalizing(vec![parent])).await;

        assert_eq!(
            heads(&sequencer, &child).await,
            is_final,
            "final: {is_final}"
        );
    }
}

/// Missing evidence neither holds up a release that can't enter the head yet nor lets it in later.
#[tokio::test]
async fn a_release_reported_before_its_deposit_is_final_needs_evidence_to_enter_the_head() {
    let (mut sequencer, channel, deposit, entry) = a_built_mint_and_release().await;
    channel.set_removal_evidence(RemovalEvidence::Missing);
    let reads = channel.removal_reads();
    assert!(is_taken_in(&mut sequencer, &extending(vec![entry.clone()])).await);
    assert_eq!(
        channel.removal_reads(),
        reads.saturating_add(1),
        "read once, not waited for"
    );

    let backing = ChannelUpdate {
        deposits: vec![(EARLY, deposit)],
        ..empty_channel_update()
    };
    assert!(is_taken_in(&mut sequencer, &backing).await);

    assert!(!heads(&sequencer, &entry).await);
}

#[tokio::test]
async fn a_view_release_waits_for_missing_evidence() {
    let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
    let block_id = entry.block.as_ref().unwrap().header.block_id;
    let update = ChannelUpdate {
        view: ViewChange::Conflict {
            canonical: vec![entry.clone()],
            orphaned: Vec::new(),
        },
        ..empty_channel_update()
    };
    let chain = sequencer.chain();

    tokio::join!(sequencer.on_channel_update(&update), async {
        tokio::time::sleep(TWO_VERDICT_READS).await;
        assert!(channel.removal_reads() > 1, "the evidence is read again");
        channel.set_removal_evidence(RemovalEvidence::Served);
    });

    let head = chain.lock().await.head_tip().unwrap();
    assert_eq!(head.block_id, block_id);
}

/// A child finalizing the release along with it, a duplicate after it in the same update.
#[tokio::test]
async fn a_held_release_finalized_by_its_child_waits_for_missing_evidence() {
    let (mut sequencer, channel, entry) = sequencer_holding_a_release().await;
    let before = final_height(&sequencer).await;
    let child_id = sequencer.run_production_turn().await.unwrap();
    let child = block_at(&sequencer, child_id).await.unwrap();
    let child = finalized_as_held(&sequencer.chain(), &child).await;
    let duplicate = ChannelEntry {
        msg: MsgId::from([0xd5; 32]),
        parent: child.msg,
        ..entry
    };
    let update = finalizing(vec![child, duplicate]);
    let chain = sequencer.chain();
    let reads = std::cell::Cell::new(0);

    tokio::join!(sequencer.on_channel_update(&update), async {
        tokio::time::sleep(TWO_VERDICT_READS).await;
        assert_eq!(
            chain.lock().await.final_tip().map(|tip| tip.block_id),
            before
        );
        reads.set(channel.removal_reads());
        channel.set_removal_evidence(RemovalEvidence::Served);
    });

    assert_eq!(final_height(&sequencer).await, Some(child_id));
    assert_eq!(
        channel.removal_reads(),
        reads.get().saturating_add(1),
        "only the held release is asked about"
    );
}

#[tokio::test]
async fn a_slash_of_a_fully_pending_stake_is_not_a_release() {
    let channel = CannedChannel {
        pending_removals: [test_sequencer_key(0x44)].into(),
        ..CannedChannel::empty()
    };
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.share()).await;
    let amount = 2 * system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let offender = test_sequencer_key(0x44);
    let (offender_id, offender_key) = committee_ownership(0x44);
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();

    let config = {
        let chain = sequencer.chain();
        let mut chain = chain.lock().await;
        let state = chain.head_state_mut();
        state.force_insert_account(funding_id, Account::funded(2 * amount));
        for seed in [0x44, 0x45] {
            let (ownership_id, ownership_key) = committee_ownership(seed);
            let stake = stake_transaction(
                state,
                (funding_id, &funding_key),
                (ownership_id, &ownership_key),
                test_sequencer_key(seed),
                amount,
            );
            state
                .transition_from_public_transaction(&stake, 1, 0)
                .expect("Stake should succeed");
        }
        let unstake = unstake_request_transaction(
            state,
            (offender_id, &offender_key),
            offender,
            amount,
            offender_id,
        );
        state
            .transition_from_public_transaction(&unstake, 1, 0)
            .expect("UnstakeRequest should succeed");
        crate::committee_discovery::read_config(state).expect("genesis writes the stake config")
    };
    let channel_id = config.channel_id.expect("genesis sets the channel id");
    let serial = config.entries[&offender].serial;
    let approval = test_approval_on(channel_id, config.salt, serial, 0x45, offender);

    let slasher = sequencer.slasher_ref.clone();
    slasher
        .ask(sequencer_slasher_actor::protocol::SetCommittee(config))
        .await
        .unwrap();
    slasher
        .ask(sequencer_slasher_actor::protocol::Report {
            offences: vec![sequencer_slasher_actor::protocol::ReportedOffence {
                signer: offender.to_bytes(),
                inscription: TEST_INSCRIPTION,
                fault: sequencer_slasher_actor::protocol::Fault::NotABlock,
            }],
        })
        .await
        .unwrap();
    slasher
        .ask(sequencer_slasher_actor::protocol::Approval {
            serial,
            offence: sequencer_slasher_actor::protocol::Offence {
                offender,
                inscription: TEST_INSCRIPTION,
            },
            signer: approval.signer,
            signature: approval.signature.try_into().unwrap(),
        })
        .await
        .unwrap();

    let block = sequencer.build_block_from_mempool().await.unwrap().block;
    let slashed = block.body.transactions.iter().any(|tx| {
        let Some((to, message)) = tx.public_call() else {
            return false;
        };
        to.program_account_id == programs::sequencer_stake_account_id()
            && matches!(
                borsh::from_slice(message),
                Ok(sequencer_stake_core::Message::Slash { sequencer_key, .. })
                    if sequencer_key == offender
            )
    });
    assert!(
        slashed,
        "the slash burns the stake rather than releasing it"
    );
}

/// The account backing `seed`'s stake, and the key that owns it.
fn committee_ownership(seed: u8) -> (AccountId, TestSigner) {
    let key = TestSigner::new(seed.wrapping_add(0x50));
    (key.account_id(), key)
}

/// A state staking one sequencer per seed, the first of which is the offender.
fn committee_state(seeds: &[u8], amount: u128) -> V03State {
    let funding_key = TestSigner::new(41);
    let funding_id = funding_key.account_id();
    let mut state = stake_test_state(
        funding_id,
        amount.saturating_mul(u128::try_from(seeds.len()).expect("committee fits a u128")),
    );

    // Staked in the genesis block.
    for seed in seeds {
        let (ownership_id, ownership_key) = committee_ownership(*seed);
        let stake = stake_transaction(
            &state,
            (funding_id, &funding_key),
            (ownership_id, &ownership_key),
            test_sequencer_key(*seed),
            amount,
        );
        state
            .transition_from_public_transaction(&stake, GENESIS_BLOCK_ID, 0)
            .expect("Stake should succeed");
    }

    state
}

#[test]
fn a_committee_of_three_takes_two_approvals_to_slash() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let seeds = [0x44, 0x45, 0x46];
    let mut state = committee_state(&seeds, amount);
    let ownership_id = committee_ownership(seeds[0]).0;
    let offender = test_sequencer_key(seeds[0]);

    let one = slash_transaction(
        ownership_id,
        offender,
        vec![test_approval(&state, 0x45, offender)],
    );
    assert!(
        state
            .transition_from_public_transaction(&one, 4, 0)
            .is_err(),
        "one of three approvals is under the threshold"
    );

    let two = slash_transaction(
        ownership_id,
        offender,
        vec![
            test_approval(&state, 0x45, offender),
            test_approval(&state, 0x46, offender),
        ],
    );
    state
        .transition_from_public_transaction(&two, 4, 0)
        .expect("two of three approvals should slash");

    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(stake_entry(&state, offender), None);
}

#[test]
fn admission_into_the_largest_committee_fits_the_gas_cap() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let founders: Vec<u8> = (0x44..)
        .take(sequencer_stake_core::MAX_ENTRIES - 1)
        .collect();
    let mut state = committee_state(&founders, amount);
    let funding_key = TestSigner::new(92);
    let funding_id = funding_key.account_id();
    state.force_insert_account(funding_id, Account::funded(amount));
    let seed = 0x44 + u8::try_from(founders.len()).unwrap();
    let sequencer_key = test_sequencer_key(seed);
    let (ownership_id, ownership_key) = committee_ownership(seed);
    let mut admission = test_admission(&state, sequencer_key, ownership_id);
    admission
        .approvals
        .truncate(sequencer_stake_core::slash_approval_threshold(
            founders.len(),
        ));
    let stake = stake_transaction_with(
        &state,
        (funding_id, &funding_key),
        (ownership_id, &ownership_key),
        sequencer_key,
        amount,
        Some(admission),
    );

    let (charge, diff) = lee::ValidatedStateDiff::from_public_transaction_metered(
        &stake,
        &state,
        GENESIS_BLOCK_ID + 1,
        0,
        fee_core::market::MAX_GAS_EXEC,
    );
    assert_eq!(charge.revert, None, "used {} cycles", charge.cycles);
    state.apply_state_diff(diff.unwrap()).unwrap();
    assert!(stake_entry(&state, sequencer_key).is_some());
}

/// Two zones can accredit the same keys, and approvals travel in the clear
/// inside the `Slash` they authorize, so anyone could lift a bundle off one
/// chain and replay it on the other.
#[test]
fn an_approval_signed_over_another_channel_does_not_slash() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let seeds = [0x44, 0x45, 0x46];
    let mut state = committee_state(&seeds, amount);
    let ownership_id = committee_ownership(seeds[0]).0;
    let offender = test_sequencer_key(seeds[0]);
    let other_channel = [0xC2; 32];
    let other_salt = [0x5A; 32];

    // Another channel, and another genesis on this channel.
    for (channel_id, salt) in [
        (other_channel, TEST_STAKE_SALT),
        (TEST_CHANNEL_ID, other_salt),
    ] {
        let replayed = slash_transaction(
            ownership_id,
            offender,
            vec![
                test_approval_on(
                    channel_id,
                    salt,
                    stake_entry(&state, offender).map_or(0, |entry| entry.serial),
                    0x45,
                    offender,
                ),
                test_approval_on(
                    channel_id,
                    salt,
                    stake_entry(&state, offender).map_or(0, |entry| entry.serial),
                    0x46,
                    offender,
                ),
            ],
        );
        assert!(
            state
                .transition_from_public_transaction(&replayed, 4, 0)
                .is_err(),
            "an approval for another zone must not burn stake here"
        );
    }
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        0
    );

    // The same signers over this chain's channel and salt, so those are the
    // only things that stood in the way.
    let here = slash_transaction(
        ownership_id,
        offender,
        vec![
            test_approval(&state, 0x45, offender),
            test_approval(&state, 0x46, offender),
        ],
    );
    state
        .transition_from_public_transaction(&here, 4, 0)
        .expect("the same approvals over this channel should slash");
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
}

#[test]
fn a_sequencer_on_its_way_out_neither_approves_nor_raises_the_threshold() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let seeds = [0x44, 0x45, 0x46, 0x47];
    let mut state = committee_state(&seeds, amount);
    let ownership_id = committee_ownership(seeds[0]).0;
    let offender = test_sequencer_key(seeds[0]);

    // 0x47 releases its whole stake, leaving nothing behind its key.
    let (leaving_id, leaving_key) = committee_ownership(seeds[3]);
    let exit = unstake_request_transaction(
        &state,
        (leaving_id, &leaving_key),
        test_sequencer_key(seeds[3]),
        amount,
        AccountId::new([78; 32]),
    );
    state
        .transition_from_public_transaction(&exit, 5, 0)
        .expect("UnstakeRequest should succeed");

    let by_leaver = slash_transaction(
        ownership_id,
        offender,
        vec![test_approval(&state, 0x47, offender)],
    );
    assert!(
        state
            .transition_from_public_transaction(&by_leaver, 6, 0)
            .is_err(),
        "a key with nothing left staked must not approve a burn"
    );

    let by_one_peer = slash_transaction(
        ownership_id,
        offender,
        vec![test_approval(&state, 0x45, offender)],
    );
    assert!(
        state
            .transition_from_public_transaction(&by_one_peer, 6, 0)
            .is_err(),
        "one key must never burn a peer's stake on its own"
    );

    // Three entries remain accredited, so two approvals clear the bar. Counting
    // the leaver would put it at three and ask for one no one could give.
    let by_two_peers = slash_transaction(
        ownership_id,
        offender,
        vec![
            test_approval(&state, 0x45, offender),
            test_approval(&state, 0x46, offender),
        ],
    );
    state
        .transition_from_public_transaction(&by_two_peers, 6, 0)
        .expect("the two remaining peers should be enough to slash");

    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        amount
    );
}

#[test]
fn a_slash_without_enough_approvals_is_rejected() {
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let (mut state, sequencer_key, ownership_id, _ownership_key) = slashable_state(amount);

    // No signatures, no authorization.
    let unapproved = slash_transaction(ownership_id, sequencer_key, Vec::new());
    assert!(
        state
            .transition_from_public_transaction(&unapproved, 2, 0)
            .is_err()
    );

    // An unaccredited signer counts for nothing.
    let outsider = slash_transaction(
        ownership_id,
        sequencer_key,
        vec![test_approval(&state, 0x55, sequencer_key)],
    );
    assert!(
        state
            .transition_from_public_transaction(&outsider, 2, 0)
            .is_err()
    );

    // Nor an accredited signer over a different inscription.
    let mut wrong_inscription = test_approval(&state, 0x44, sequencer_key);
    wrong_inscription.signature = {
        let key = Ed25519Key::from_bytes(&[0x44; 32]);
        let message = sequencer_stake_core::slash_approval_message(
            TEST_CHANNEL_ID,
            TEST_STAKE_SALT,
            sequencer_key,
            stake_entry(&state, sequencer_key).map_or(0, |entry| entry.serial),
            [0xFF; 32],
        );
        key.sign_payload(&message).to_bytes().to_vec()
    };
    let mismatched = slash_transaction(ownership_id, sequencer_key, vec![wrong_inscription]);
    assert!(
        state
            .transition_from_public_transaction(&mismatched, 2, 0)
            .is_err()
    );

    assert_eq!(
        state
            .get_account_by_id(system_accounts::stake_funds_account_id(&ownership_id))
            .data
            .native_balance()
            .unwrap(),
        amount
    );
    assert_eq!(
        state
            .get_account_by_id(slash_sink_id())
            .data
            .native_balance()
            .unwrap(),
        0
    );
}

/// Whether the slasher has recorded any offence.
async fn slash_recorded(
    sequencer: &SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
) -> bool {
    sequencer
        .storage_ref
        .ask(sequencer_storage_actor::protocol::Get::<
            sequencer_slasher_actor::storage::SlashRecord,
        >::default())
        .await
        .expect("Failed to read the slash record")
        .is_some()
}

/// Finalizes `entry`, signed by a key this node does not hold.
async fn finalize_signed(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    entry: ChannelEntry,
) {
    let signer = Ed25519Key::from_bytes(&[5; 32]).public_key();
    sequencer
        .on_channel_update(&ChannelUpdate {
            finalized_signers: vec![(entry.msg, signer)],
            finalized: vec![entry],
            ..empty_channel_update()
        })
        .await;
}

/// Finalizes the stored genesis, so later entries are judged against it.
async fn finalize_genesis(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
) -> (Block, ChannelEntry) {
    let genesis = block_at(sequencer, GENESIS_BLOCK_ID).await.unwrap();
    let entry = finalized_as_held(&sequencer.chain(), &genesis).await;
    finalize_signed(sequencer, entry.clone()).await;
    (genesis, entry)
}

#[tokio::test]
async fn a_finalized_block_that_does_not_apply_is_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let (genesis, genesis_entry) = finalize_genesis(&mut sequencer).await;

    // The final tip again is a re-delivery, not an offence.
    finalize_signed(&mut sequencer, genesis_entry.clone()).await;
    assert!(!slash_recorded(&sequencer).await);

    // Chains on the tip, but its transaction omits its fee.
    let invalid = common::test_utils::produce_dummy_block(
        genesis.header.block_id + 1,
        Some(genesis.header.hash),
        vec![common::test_utils::produce_dummy_empty_transaction()],
    );
    finalize_signed(&mut sequencer, entry_of(&invalid, genesis_entry.msg)).await;
    assert!(slash_recorded(&sequencer).await);
}

#[tokio::test]
async fn a_finalized_block_with_a_wrong_id_is_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let (genesis, genesis_entry) = finalize_genesis(&mut sequencer).await;

    let skips_ahead = common::test_utils::produce_dummy_block(
        genesis.header.block_id + 2,
        Some(genesis.header.hash),
        vec![],
    );
    finalize_signed(&mut sequencer, entry_of(&skips_ahead, genesis_entry.msg)).await;
    assert!(slash_recorded(&sequencer).await);
}

#[tokio::test]
async fn a_finalized_block_off_the_lineage_is_not_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let (genesis, _) = finalize_genesis(&mut sequencer).await;

    // Chained on an entry that is neither final nor held: a re-delivery.
    let stray = common::test_utils::produce_dummy_block(
        genesis.header.block_id + 2,
        Some(genesis.header.hash),
        vec![],
    );
    finalize_signed(&mut sequencer, entry_of(&stray, MsgId::from([0xEE; 32]))).await;
    assert!(!slash_recorded(&sequencer).await);
}

/// Adopts `entry`, as the sdk reports it entering the view.
async fn adopt(
    sequencer: &mut SequencerCore<StorageActor, MockBedrockActor, SlasherActor<StorageActor>>,
    entry: ChannelEntry,
) {
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry]),
            ..empty_channel_update()
        })
        .await;
}

#[tokio::test]
async fn a_stale_adopted_entry_finalized_below_the_tier_is_not_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let (_, genesis_entry) = finalize_genesis(&mut sequencer).await;
    sequencer.run_production_turn().await.unwrap();
    let block2 = block_at(&sequencer, 2).await.unwrap();
    let block2_entry = finalized_as_held(&sequencer.chain(), &block2).await;
    finalize_signed(&mut sequencer, block2_entry.clone()).await;

    // Queued before a reconstruction finalized past it: adopted, then finalized.
    adopt(&mut sequencer, genesis_entry.clone()).await;
    finalize_signed(&mut sequencer, genesis_entry).await;

    assert!(!slash_recorded(&sequencer).await);
    let chain = sequencer.chain();
    let chain = chain.lock().await;
    assert_eq!(chain.final_msg(), block2_entry.msg);
    assert_eq!(chain.pin(), block2_entry.msg);
    assert!(chain.view().is_empty());
}

#[tokio::test]
async fn a_held_finalized_block_with_a_wrong_id_is_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;
    let (genesis, genesis_entry) = finalize_genesis(&mut sequencer).await;

    let skips_ahead = common::test_utils::produce_dummy_block(
        genesis.header.block_id + 2,
        Some(genesis.header.hash),
        vec![],
    );
    let entry = entry_of(&skips_ahead, genesis_entry.msg);
    adopt(&mut sequencer, entry.clone()).await;
    finalize_signed(&mut sequencer, entry).await;
    assert!(slash_recorded(&sequencer).await);
}

#[tokio::test]
async fn the_first_finalized_block_is_not_reported() {
    let mut sequencer = start_sequencer(setup_sequencer_config()).await;

    // Nothing is final yet, so there is no tip it failed to follow.
    let invalid = common::test_utils::produce_dummy_block(
        GENESIS_BLOCK_ID,
        None,
        vec![common::test_utils::produce_dummy_empty_transaction()],
    );
    finalize_signed(&mut sequencer, entry_of(&invalid, MsgId::root())).await;
    assert!(!slash_recorded(&sequencer).await);
}

#[test]
fn a_genesis_stake_carries_the_evidence_of_the_funds_it_credits() {
    let ownership_id = AccountId::new([5; 32]);
    let message = sequencer_genesis::genesis_stake_message(
        0,
        test_sequencer_key(1),
        ownership_id,
        100,
        sequencer_genesis::sign_possession(&[1; 32], &TEST_CHANNEL_ID, ownership_id),
    );

    let funds = Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id));
    assert!(message.public_context.runs_publicly(funds));
    assert!(
        matches!(
            &*message.admission_evidence,
            [evidence @ lee::PublicAccountEvidence::Pda { program, .. }]
                if *program == programs::sequencer_stake_account_id()
                    && evidence.account_id() == Some(funds.account_id)
        ),
        "{:?}",
        message.admission_evidence
    );
}

#[test]
fn a_bridge_deposit_carries_its_receipts_and_its_recipients_evidence() {
    let op_id = [0x7d; 32];
    for recipient in [
        DepositRecipient::Identified(TestSigner::new(3).evidence()),
        DepositRecipient::Identified(lee::PublicAccountEvidence::Pda {
            program: AccountId::new([4; 32]),
            seed: lee_core::program::PdaSeed::new([6; 32]),
        }),
    ] {
        let LeeTransaction::Public(event) =
            build_bridge_deposit_tx_from_event(&PendingDepositEventRecord {
                deposit_op_id: HashType(op_id),
                source_tx_hash: HashType([1; 32]),
                amount: 1,
                metadata: borsh::to_vec(&DepositMetadata {
                    recipient: recipient.clone(),
                })
                .unwrap(),
            })
            .expect("bridge deposit tx builds")
        else {
            panic!("a bridge deposit is a public transaction");
        };
        let genesis = sequencer_bridge::deposit_tx(op_id, recipient.evidence(), 1).unwrap();

        for tx in [event, genesis] {
            let receipt = tx.message.execution.root.to.account_id;
            assert_eq!(
                tx.message
                    .admission_evidence
                    .iter()
                    .map(lee::PublicAccountEvidence::account_id)
                    .collect::<Vec<_>>(),
                [Some(receipt), recipient.account_id()],
                "{recipient:?}"
            );
        }
    }
}

#[test]
fn a_bridge_deposit_credits_a_recipient_absent_from_public_state() {
    let config = setup_sequencer_config();
    let (mut state, _, _) = sequencer_genesis::build_genesis_state(
        &config
            .genesis_spec(Some(test_bootstrap_sequencer_key(&config)))
            .unwrap(),
    );
    let recipient = DepositRecipient::Identified(TestSigner::new(3).evidence());
    let recipient_id = recipient
        .account_id()
        .expect("a key's evidence names its account");
    assert!(state.get_account_by_id_ref(recipient_id).is_none());

    let op_id = [0x7e; 32];
    let LeeTransaction::Public(deposit) =
        build_bridge_deposit_tx_from_event(&PendingDepositEventRecord {
            deposit_op_id: HashType(op_id),
            source_tx_hash: HashType([1; 32]),
            amount: 9,
            metadata: borsh::to_vec(&DepositMetadata { recipient }).unwrap(),
        })
        .expect("bridge deposit tx builds")
    else {
        panic!("a bridge deposit is a public transaction");
    };
    assert!(deposit.witness_set.entries().is_empty());
    assert!(deposit.message.nonces.is_empty());
    assert!(
        !deposit
            .message
            .public_context
            .authorized_accounts
            .contains(&recipient_id)
    );

    state
        .transition_from_public_transaction(&deposit, 2, 0)
        .expect("a deposit to an absent recipient settles");

    assert_eq!(
        state
            .get_account_by_id(recipient_id)
            .data
            .native_balance()
            .unwrap(),
        9
    );
    assert!(deposit_already_minted(&state, HashType(op_id)));
}

#[test]
fn a_deposit_recipient_reads_only_as_key_or_pda_evidence() {
    let account_id = AccountId::new([4; 32]);
    let key = lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([3; 32]));
    let seed: [u8; 32] = [6; 32];
    assert!(
        serde_json::from_value::<DepositRecipient>(
            serde_json::json!({ "existing": account_id.to_string() })
        )
        .is_err()
    );
    for (json, recipient) in [
        (
            serde_json::json!({ "identified": { "key": key.to_string() } }),
            DepositRecipient::Identified(lee::PublicAccountEvidence::Key(key)),
        ),
        (
            serde_json::json!({
                "identified": { "pda": { "program": account_id.to_string(), "seed": seed } }
            }),
            DepositRecipient::Identified(lee::PublicAccountEvidence::Pda {
                program: account_id,
                seed: lee_core::program::PdaSeed::new(seed),
            }),
        ),
    ] {
        assert_eq!(
            serde_json::from_value::<DepositRecipient>(json.clone()).unwrap(),
            recipient
        );
        assert_eq!(serde_json::to_value(&recipient).unwrap(), json);
    }
}

#[test]
fn a_genesis_supply_names_its_recipient_in_the_deposit_form() {
    let key = lee::signature::initial_key(&lee::signature::PublicAccountSecret::new([3; 32]));

    let action: config::GenesisAction = serde_json::from_value(serde_json::json!({
        "supply_account": {
            "recipient": { "identified": { "key": key.to_string() } },
            "balance": 5
        }
    }))
    .unwrap();

    assert!(matches!(
        action,
        config::GenesisAction::SupplyAccount {
            recipient: DepositRecipient::Identified(lee::PublicAccountEvidence::Key(supplied)),
            balance: 5,
        } if supplied == key
    ));
}

/// The sdk delivered block 3 without block 2's entry, as on 2026-10-07: a
/// block built now would carry height 2 on block 3's entry.
#[tokio::test]
async fn a_turn_on_a_view_with_a_hole_is_skipped() {
    let config = setup_sequencer_config();
    let mut sequencer = start_sequencer(config.clone()).await;
    let genesis_meta = sequencer
        .storage_ref
        .ask(GetLast::<BlockRecord>::new())
        .await
        .unwrap()
        .map(|(_block_id, record)| BlockMeta::from(&record.block))
        .expect("genesis meta is set");
    let producer = bootstrap_stake_account_id(&config);
    let mut state = sequencer.with_state(Clone::clone, None).await;
    let block2 = settled_peer_block(&state, 2, genesis_meta.hash, vec![], producer);
    chain_state::apply_block_to_state(&block2, &mut state, lee::DevProofs::Allowed).unwrap();
    let block3 = settled_peer_block(&state, 3, block2.header.hash, vec![], producer);
    sequencer
        .on_channel_update(&ChannelUpdate {
            view: ViewChange::Extension(vec![entry_of(&block3, mock_msg_of(&block2))]),
            ..empty_channel_update()
        })
        .await;
    let pin = sequencer.chain().lock().await.pin();
    sequencer
        .mempool
        .insert((
            TransactionOrigin::User,
            common::test_utils::create_transaction_native_token_transfer(
                initial_public_user_accounts()[0].account_id,
                0,
                initial_public_user_accounts()[1].account_id,
                10,
                &create_signing_key_for_account1(),
            ),
        ))
        .unwrap();

    let skipped = sequencer.run_production_turn().await;
    assert!(
        skipped.is_err(),
        "a turn on a view with a hole must not publish"
    );
    assert_eq!(sequencer.chain_height().await.unwrap_or(0), 1);
    assert_eq!(sequencer.chain().lock().await.pin(), pin);
    assert_eq!(sequencer.mempool.len(), 1, "the user transaction is kept");
}

/// Genesis, with `clock`'s upgrade to the chain at `[0x51; 32]` due in block `activation_height`.
fn state_with_clock_upgrade_due_at(activation_height: lee_core::BlockId) -> lee::V03State {
    use lee_core::program::SYSTEM_UPGRADER_ACCOUNT_ID;
    use system_upgrader_core::{Registry, ScheduledUpgrade, registry_account_id};

    let genesis = testnet_initial_state::initial_state();
    let mut registry = common::system_upgrades::registry(&genesis).unwrap();
    registry.programs.insert(
        programs::CLOCK_NAME,
        Some(ScheduledUpgrade {
            first_segment: AccountId::new([0x51; 32]),
            image_id: [0; 8],
            immutable: false,
            activation_height,
        }),
    );
    genesis.with_public_accounts([(
        registry_account_id(),
        lee::Account::default().with_actor_state(
            SYSTEM_UPGRADER_ACCOUNT_ID,
            Registry::to_bytes(&registry).into(),
        ),
    )])
}

/// An unsigned `system_upgrader` transaction to its registry, as a producer builds it.
fn system_upgrader_tx(message: &system_upgrader_core::Message) -> LeeTransaction {
    let registry = system_upgrader_core::registry_actor();
    LeeTransaction::Public(PublicTransaction::new(
        lee::public_transaction::Message::try_new(
            registry,
            lee::test_utils::signed_by([registry], []),
            BTreeMap::new(),
            message,
        )
        .unwrap(),
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    ))
}

#[test]
fn a_due_system_upgrade_gets_an_apply() {
    use system_upgrader_core::{loader_actor, registry_actor};

    let state = state_with_clock_upgrade_due_at(5);

    assert_eq!(
        super::build_due_apply_tx(&state, 4),
        Ok(None),
        "nothing is due before the upgrade's height"
    );
    let expected = LeeTransaction::Public(lee::PublicTransaction::new(
        lee::public_transaction::Message::try_new(
            registry_actor(),
            lee::test_utils::signed_by([registry_actor(), loader_actor(&programs::CLOCK_NAME)], []),
            BTreeMap::new(),
            system_upgrader_core::Message::Apply {
                name: programs::CLOCK_NAME,
                activation_height: 5,
            },
        )
        .unwrap(),
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    ));
    assert_eq!(super::build_due_apply_tx(&state, 5), Ok(Some(expected)));
    assert_eq!(
        super::build_due_apply_tx(&state, 6),
        Ok(None),
        "an upgrade activates only at its height"
    );
}

#[test]
fn an_approved_change_is_built_with_its_approvals_and_actors() {
    let proposal = system_upgrader_core::Proposal::Cancel {
        name: programs::CLOCK_NAME,
        first_segment: AccountId::new([1; 32]),
        activation_height: 5,
    };
    let approvals = vec![system_upgrader_core::Approval {
        signer: sequencer_stake_core::SequencerKey::new(
            sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap(),
        valid_until: 4,
        signature: vec![0; 64],
    }];

    let built = super::build_approved_txs(vec![common::system_upgrades::ProposalApprovals {
        proposal,
        approvals: approvals.clone(),
    }]);
    let [(TransactionOrigin::Sequencer, tx, Some(built_proposal))] = built.as_slice() else {
        panic!("expected one sequencer-built change, got {}", built.len());
    };
    assert_eq!(*built_proposal, proposal);
    let message = system_upgrader_core::Message::approved(proposal, approvals);
    let expected = LeeTransaction::Public(PublicTransaction::new(
        lee::public_transaction::Message::try_new(
            system_upgrader_core::registry_actor(),
            lee::test_utils::signed_by(
                [
                    system_upgrader_core::registry_actor(),
                    system_upgrader_core::committee_actor(),
                ],
                [],
            ),
            BTreeMap::new(),
            message,
        )
        .unwrap(),
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    ));
    assert_eq!(*tx, expected);
}

/// However full the mempool, a ready approved change keeps its room in the block.
#[tokio::test]
async fn an_approved_change_has_room_in_a_full_block() {
    use lee_core::program::SYSTEM_UPGRADER_ACCOUNT_ID;
    use system_upgrader_core::{
        Approval, Proposal, Registry, ScheduledUpgrade, SignedApproval, registry_account_id,
    };

    const ACTIVATION_HEIGHT: lee_core::BlockId = 1000;

    let mut config = setup_sequencer_config();
    config.max_num_tx_in_block = 1000;
    config
        .genesis
        .as_mut()
        .unwrap()
        .channel_params
        .max_block_size = sequencer_stake_core::MIN_MAX_BLOCK_SIZE;
    let mut sequencer = common_setup_with_config(config).await;
    let zone = head_zone(&sequencer).await;

    // `clock`'s upgrade is pending, so a Cancel of it applies; a second accredited member joins
    // the node, since a threshold is at least two approvals.
    let first_segment = AccountId::new([0x51; 32]);
    let peer = sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
    let peer_key =
        sequencer_stake_core::SequencerKey::new(peer.verifying_key().to_bytes()).unwrap();
    {
        let chain = sequencer.chain();
        let mut chain = chain.lock().await;
        let state = chain.head_state_mut();
        let config_id = system_accounts::sequencer_stake_config_account_id();
        let mut config_account = state.get_account_by_id(config_id);
        let mut committee = sequencer_stake_core::SequencerStakeConfig::from_bytes(
            config_account
                .data
                .actor_state(programs::sequencer_stake_account_id()),
        )
        .unwrap();
        let minimum_stake = committee
            .channel_params
            .expect("genesis sets the channel params")
            .minimum_sequencer_stake;
        committee.entries.insert(
            peer_key,
            sequencer_stake_core::SequencerEntry {
                serial: 0,
                account_id: AccountId::new([0x52; 32]),
                total_staked: minimum_stake,
                pending_unstake: None,
            },
        );
        config_account.data.set_actor_state(
            programs::sequencer_stake_account_id(),
            committee.to_bytes().into(),
        );
        state.force_insert_account(config_id, config_account);
        let mut registry = common::system_upgrades::registry(state).expect("the registry decodes");
        registry.programs.insert(
            programs::CLOCK_NAME,
            Some(ScheduledUpgrade {
                first_segment,
                image_id: [0; 8],
                immutable: false,
                activation_height: ACTIVATION_HEIGHT,
            }),
        );
        state.force_insert_account(
            registry_account_id(),
            Account::default().with_actor_state(
                SYSTEM_UPGRADER_ACCOUNT_ID,
                Registry::to_bytes(&registry).into(),
            ),
        );
    }

    let (channel_id, salt) = sequencer
        .with_state(crate::committee_discovery::read_config, None)
        .await
        .and_then(|committee| Some((committee.channel_id?, committee.salt)))
        .expect("genesis sets the channel id");
    assert_eq!(salt, [7; 32], "genesis records the configured salt");
    let proposal = Proposal::Cancel {
        name: programs::CLOCK_NAME,
        first_segment,
        activation_height: ACTIVATION_HEIGHT,
    };
    let valid_until = ACTIVATION_HEIGHT - 1;
    let message = system_upgrader_core::approval_message(channel_id, salt, &proposal, valid_until);
    let own = Approval {
        signer: sequencer_stake_core::SequencerKey::new(
            sequencer.channel_signing_key.public_key().to_bytes(),
        )
        .unwrap(),
        valid_until,
        signature: sequencer
            .channel_signing_key
            .sign_payload(&message)
            .to_bytes()
            .to_vec(),
    };
    let peers = Approval {
        signer: peer_key,
        valid_until,
        signature: {
            use sequencer_stake_core::ed25519_dalek::Signer as _;
            peer.sign(&message).to_bytes().to_vec()
        },
    };
    for approval in [own, peers] {
        sequencer
            .submit_system_approval(SignedApproval { proposal, approval })
            .await
            .unwrap();
    }

    // More transfers than one block holds.
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let sign_key = create_signing_key_for_account1();
    let transfers: Vec<_> = (0..40_u128)
        .map(|nonce| {
            common::test_utils::create_transaction_native_token_transfer_in(
                &zone, acc1, nonce, acc2, 10, &sign_key,
            )
        })
        .collect();
    for tx in &transfers {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
    }

    let block_id = sequencer.run_production_turn().await.unwrap();
    let block = sequencer
        .storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await
        .unwrap()
        .map(|record| record.block)
        .unwrap();
    let txs = &block.body.transactions;
    let included = txs.iter().filter(|tx| transfers.contains(tx)).count();
    assert!(
        included > 0 && included < transfers.len(),
        "transfers fill the block and the rest wait, got {included}"
    );
    assert!(
        txs.iter()
            .any(common::system_upgrades::is_system_upgrader_tx),
        "the approved Cancel has its room"
    );
    assert_eq!(
        sequencer
            .with_state(
                |state| common::system_upgrades::scheduled_upgrade(state, &programs::CLOCK_NAME),
                None
            )
            .await,
        Ok(None)
    );
}

#[tokio::test]
async fn a_transaction_dropped_at_build_time_frees_its_nonce() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let transfer_at = |nonce, amount| {
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            accounts[0].account_id,
            nonce,
            accounts[1].account_id,
            amount,
            &signer,
        )
    };
    // A bad signature fails at build; inserted past admission, which would refuse it.
    let LeeTransaction::Public(tx) = transfer_at(0, 1) else {
        unreachable!("a transfer is public");
    };
    let mut entries = tx.witness_set().clone().into_raw_parts();
    let auth_data = &mut entries[0].auth_data;
    let last_signature_byte = auth_data
        .len()
        .checked_sub(33)
        .expect("an entry ends with a signature and a 32-byte key");
    auth_data[last_signature_byte] ^= 1;
    let forged = LeeTransaction::Public(PublicTransaction::new(
        tx.message().clone(),
        lee::public_transaction::WitnessSet::from_raw_parts(entries),
    ));
    sequencer
        .mempool
        .insert((TransactionOrigin::User, forged))
        .unwrap();
    assert!(matches!(
        sequencer.admit(&transfer_at(0, 2)).await,
        Err(crate::AdmissionError::Pending(
            crate::pending::PendingRefusal::NoncePending { .. }
        ))
    ));

    sequencer.build_block_from_mempool().await.unwrap();
    assert_eq!(
        sequencer.admit(&transfer_at(0, 2)).await.unwrap(),
        crate::pending::Admission::New
    );
}

#[tokio::test]
async fn an_orphaned_transaction_holds_its_nonce_again() {
    let channel = CannedChannel::empty().share();
    let mut sequencer = start_sequencer_on(setup_sequencer_config(), channel.clone()).await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let transfer_at = |nonce, amount| {
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            accounts[0].account_id,
            nonce,
            accounts[1].account_id,
            amount,
            &signer,
        )
    };
    let included = transfer_at(0, 1);
    assert_eq!(
        sequencer.admit(&included).await.unwrap(),
        crate::pending::Admission::New
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, included.clone()))
        .unwrap();
    sequencer.run_production_turn().await.unwrap();
    // The next build frees the slot the included transaction filled.
    sequencer.run_production_turn().await.unwrap();

    reorg_to_genesis(&mut sequencer, &channel, CannedChannel::empty()).await;

    assert!(matches!(
        sequencer.admit(&transfer_at(0, 2)).await,
        Err(crate::AdmissionError::Pending(
            crate::pending::PendingRefusal::NoncePending { .. }
        ))
    ));
    assert_eq!(
        sequencer.admit(&transfer_at(1, 1)).await.unwrap(),
        crate::pending::Admission::New,
        "the next transaction is authenticated on top of the resubmitted one"
    );
}

#[tokio::test]
async fn an_orphaned_transaction_that_finds_the_mempool_full_keeps_its_nonce() {
    let channel = CannedChannel::empty().share();
    let config = SequencerConfig {
        mempool_max_size: 1,
        ..setup_sequencer_config()
    };
    let mut sequencer = start_sequencer_on(config, channel.clone()).await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let transfer_at = |nonce, amount| {
        common::test_utils::create_transaction_native_token_transfer_in(
            &zone,
            accounts[0].account_id,
            nonce,
            accounts[1].account_id,
            amount,
            &signer,
        )
    };
    let included = transfer_at(0, 1);
    assert_eq!(
        sequencer.admit(&included).await.unwrap(),
        crate::pending::Admission::New
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, included.clone()))
        .unwrap();
    // Its slot is not pruned until the next build.
    sequencer.run_production_turn().await.unwrap();

    // Another account's transaction fills the mempool; the orphan goes back past the bound.
    let other = TestSigner::from(&accounts[1].secret);
    let filler = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        accounts[1].account_id,
        0,
        accounts[0].account_id,
        1,
        &other,
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, filler))
        .unwrap();
    reorg_to_genesis(&mut sequencer, &channel, CannedChannel::empty()).await;

    assert_eq!(sequencer.mempool.len(), 2);
    assert!(
        matches!(
            sequencer.admit(&transfer_at(0, 2)).await,
            Err(crate::AdmissionError::Pending(
                crate::pending::PendingRefusal::NoncePending { .. }
            ))
        ),
        "the requeued orphan keeps its nonce"
    );
}

#[tokio::test]
async fn a_failed_block_build_returns_its_transactions_to_the_mempool() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        accounts[0].account_id,
        0,
        accounts[1].account_id,
        1,
        &signer,
    );
    assert_eq!(
        sequencer.admit(&tx).await.unwrap(),
        crate::pending::Admission::New
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();

    sequencer.fail_build = true;
    assert!(sequencer.build_block_from_mempool().await.is_err());
    sequencer.fail_build = false;

    // Still pending, and still in the mempool for the next block.
    assert_eq!(
        sequencer.admit(&tx).await.unwrap(),
        crate::pending::Admission::Duplicate
    );
    let built = sequencer.build_block_from_mempool().await.unwrap();
    assert!(
        built
            .mempool_transactions
            .iter()
            .any(|(_, included)| included.hash() == tx.hash()),
        "the next block includes the transaction"
    );
}

#[tokio::test]
async fn a_host_failure_skips_the_turn_and_keeps_its_transactions() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let txs: Vec<_> = [(0, 1), (1, 0)]
        .into_iter()
        .map(|(from, to)| {
            common::test_utils::create_transaction_native_token_transfer_in(
                &zone,
                accounts[from].account_id,
                0,
                accounts[to].account_id,
                1,
                &TestSigner::from(&accounts[from].secret),
            )
        })
        .collect();
    for tx in &txs {
        assert_eq!(
            sequencer.admit(tx).await.unwrap(),
            crate::pending::Admission::New
        );
        sequencer
            .mempool
            .insert((TransactionOrigin::User, tx.clone()))
            .unwrap();
    }

    sequencer.host_failure_on = Some(txs[1].hash());
    assert!(sequencer.build_block_from_mempool().await.is_err());
    sequencer.host_failure_on = None;

    for tx in &txs {
        assert_eq!(
            sequencer.admit(tx).await.unwrap(),
            crate::pending::Admission::Duplicate
        );
    }
    let built = sequencer.build_block_from_mempool().await.unwrap();
    let included: Vec<_> = built
        .mempool_transactions
        .iter()
        .map(|(_, tx)| tx.hash())
        .collect();
    assert_eq!(
        included,
        txs.iter().map(LeeTransaction::hash).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn the_build_loop_takes_no_candidate_past_its_deadline() {
    let mut config = setup_sequencer_config();
    config.block_create_timeout = Duration::ZERO;
    let mut sequencer = common_setup_with_config(config).await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let tx = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        accounts[0].account_id,
        0,
        accounts[1].account_id,
        1,
        &TestSigner::from(&accounts[0].secret),
    );
    sequencer
        .mempool
        .insert((TransactionOrigin::User, tx.clone()))
        .unwrap();

    let built = sequencer.build_block_from_mempool().await.unwrap();
    assert!(built.mempool_transactions.is_empty());

    sequencer.sequencer_config.block_create_timeout = Duration::from_secs(1);
    let built = sequencer.build_block_from_mempool().await.unwrap();
    assert!(
        built
            .mempool_transactions
            .iter()
            .any(|(_, included)| included.hash() == tx.hash()),
        "the transaction waits in the mempool for the next block"
    );
}

#[tokio::test]
async fn a_privacy_transaction_under_a_root_the_head_lacks_reaches_its_proof() {
    let sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let account_id = accounts[0].account_id;
    let message = lee::privacy_preserving_transaction::Message {
        public_context: lee::PublicExecutionContext::new(vec![], [account_id]),
        execution: lee_core::ProvenExecution {
            private_actions: vec![lee_core::PrivateAction::default()],
            ..lee_core::ProvenExecution::default()
        },
        fee: Some(lee::FeeDeclaration::new(
            account_id,
            fee_core::market::PRIVATE_VERIFY_GAS,
            0,
            u128::MAX >> 1,
        )),
        nonces: BTreeMap::from([(account_id, lee_core::account::Nonce(0))]),
        ..lee::privacy_preserving_transaction::Message::default()
    };
    let tx = LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
        message.clone(),
        lee::test_utils::privacy_witness_for_zone(
            &message,
            lee::privacy_preserving_transaction::circuit::Proof::from_inner(vec![1, 2, 3]),
            &zone,
            &[&signer],
        ),
    ));

    let refused = sequencer.admit(&tx).await;
    assert!(
        matches!(&refused, Err(crate::AdmissionError::InvalidProof)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_replayed_privacy_transaction_is_refused_as_seen_before_its_fee() {
    let sequencer = common_setup().await;
    let binding = lee::RecoveryBinding {
        address: lee::AccountId::new([7; 32]),
        note: lee::EncryptedNote::default(),
    };
    {
        let mut chain = sequencer.chain.lock().await;
        let head = chain.head_state_mut();
        *head = std::mem::take(head).with_recovery_bindings([binding.clone()]);
    }
    // No fee and no proof: the fee screen would refuse it too, but a replay is reported as one.
    let message = lee::privacy_preserving_transaction::Message {
        execution: lee_core::ProvenExecution {
            recovery_bindings: vec![binding],
            ..lee_core::ProvenExecution::default()
        },
        ..lee::privacy_preserving_transaction::Message::default()
    };
    let tx = LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
        message,
        lee::privacy_preserving_transaction::WitnessSet::from_raw_parts(
            vec![],
            lee::privacy_preserving_transaction::circuit::Proof::from_inner(vec![]),
        ),
    ));

    let refused = sequencer.admit(&tx).await;
    assert!(
        matches!(&refused, Err(crate::AdmissionError::AlreadySeen(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_privacy_transaction_with_an_invalid_proof_takes_no_slot() {
    let mut sequencer = common_setup().await;
    let zone = head_zone(&sequencer).await;
    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let account_id = accounts[0].account_id;
    // Signed by its funded payer, but with a proof that does not verify: the signatures do not
    // cover it, so anyone could have swapped it in.
    let message = lee::privacy_preserving_transaction::Message {
        public_context: lee::PublicExecutionContext::new(vec![], [account_id]),
        fee: Some(lee::FeeDeclaration::new(
            account_id,
            fee_core::market::PRIVATE_VERIFY_GAS,
            0,
            u128::MAX >> 1,
        )),
        nonces: BTreeMap::from([(account_id, lee_core::account::Nonce(0))]),
        ..lee::privacy_preserving_transaction::Message::default()
    };
    let junk = LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
        message.clone(),
        lee::test_utils::privacy_witness_for_zone(
            &message,
            lee::privacy_preserving_transaction::circuit::Proof::from_inner(vec![1, 2, 3]),
            &zone,
            &[&signer],
        ),
    ));

    let refused = sequencer.admit(&junk).await;
    if matches!(refused, Ok(crate::pending::Admission::New)) {
        sequencer
            .mempool
            .insert((TransactionOrigin::User, junk.clone()))
            .unwrap();
    }
    assert!(
        matches!(refused, Err(crate::AdmissionError::InvalidProof)),
        "{refused:?}"
    );

    let transfer = common::test_utils::create_transaction_native_token_transfer_in(
        &zone,
        account_id,
        0,
        accounts[1].account_id,
        1,
        &signer,
    );
    assert_eq!(
        sequencer.admit(&transfer).await.unwrap(),
        crate::pending::Admission::New,
        "the signer's nonce is still free"
    );
}

#[test]
fn tip_per_gas_ranks_by_tip_over_declared_gas() {
    use crate::{STOR_GAS_WEIGHT, tip_per_gas};

    // 3 over 100k gas outbids 5 over 10M gas
    assert!(tip_per_gas(3, 100_000, 0) > tip_per_gas(5, 10_000_000, 0));
    assert_eq!(tip_per_gas(1, 2, 0), tip_per_gas(2, 4, 0));
    // a large tx loses to a small one with the same tip and execution gas
    assert!(tip_per_gas(5, 100_000, 100) > tip_per_gas(5, 100_000, 100_000));
    // a storage byte weighs the cap ratio in execution gas
    assert_eq!(STOR_GAS_WEIGHT, 10);
    assert_eq!(tip_per_gas(5, 1_000, 0), tip_per_gas(5, 0, 100));
    // a zero gas limit does not divide by zero
    assert_eq!(tip_per_gas(7, 0, 0), tip_per_gas(7, 1, 0));
}

#[tokio::test]
async fn the_config_decides_whether_admission_takes_a_fake_proof() {
    let dev_mode = std::env::var("RISC0_DEV_MODE")
        .is_ok_and(|value| ["1", "true", "yes"].contains(&value.to_lowercase().as_str()));
    let mut refusing = setup_sequencer_config();
    refusing.insecure_dev_proofs = false;
    let mut allowing = setup_sequencer_config();
    allowing.insecure_dev_proofs = true;
    let refusing = common_setup_with_config(refusing).await;
    let allowing = common_setup_with_config(allowing).await;

    let accounts = initial_pub_accounts_private_keys();
    let signer = TestSigner::from(&accounts[0].secret);
    let account_id = accounts[0].account_id;
    let message = lee::privacy_preserving_transaction::Message {
        public_context: lee::PublicExecutionContext::new(vec![], [account_id]),
        fee: Some(lee::FeeDeclaration::new(
            account_id,
            fee_core::market::PRIVATE_VERIFY_GAS,
            0,
            u128::MAX >> 1,
        )),
        nonces: BTreeMap::from([(account_id, lee_core::account::Nonce(0))]),
        ..lee::privacy_preserving_transaction::Message::default()
    };
    let claim = risc0_zkvm::ReceiptClaim::ok(
        lee::PRIVACY_PRESERVING_CIRCUIT_ID,
        lee_core::to_borsh_frame(&(&message.public_context, &message.execution)),
    );
    let fake =
        risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(risc0_zkvm::MaybePruned::<
            risc0_zkvm::ReceiptClaim,
        >::Pruned(
            risc0_zkvm::sha::Digestible::digest(&claim),
        )));
    let signed_in = |zone| {
        LeeTransaction::PrivacyPreserving(lee::PrivacyPreservingTransaction::new(
            message.clone(),
            lee::test_utils::privacy_witness_for_zone(
                &message,
                lee::privacy_preserving_transaction::circuit::Proof::from_inner(
                    borsh::to_vec(&fake).unwrap(),
                ),
                &zone,
                &[&signer],
            ),
        ))
    };

    let refused = refusing.admit(&signed_in(head_zone(&refusing).await)).await;
    assert!(
        matches!(refused, Err(crate::AdmissionError::InvalidProof)),
        "{refused:?}"
    );
    let admitted = allowing.admit(&signed_in(head_zone(&allowing).await)).await;
    if dev_mode {
        assert!(
            matches!(admitted, Ok(crate::pending::Admission::New)),
            "{admitted:?}"
        );
    } else {
        assert!(
            matches!(admitted, Err(crate::AdmissionError::InvalidProof)),
            "{admitted:?}"
        );
    }
}
