use std::{
    convert::Infallible,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use common::transaction::LeeTransaction;
use kameo::{
    Actor,
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use lee::test_utils::TestSigner;
use logos_blockchain_zone_sdk::{
    core::proofs::channel_multi_sig_proof::IndexedSignature,
    key_management_system_service::keys::{Ed25519Key, Ed25519PublicKey},
};
use mempool::{MemPool, MemPoolHandle};
use sequencer_channel_signing_actor::protocol::{Signature, Wire};
use sequencer_core::{TransactionOrigin, config::GossipConfig};
use sequencer_slasher_actor::protocol::{Approval, Offence};
use sequencer_stake_core::SequencerKey;
use system_upgrader_core::SignedApproval;
use testnet_initial_state::{initial_pub_accounts_private_keys, initial_public_user_accounts};
use tokio::sync::{Notify, mpsc};

use super::{
    GossipActor, IngestSubmit, IngestVerdict, MAILBOX_CAPACITY, OUTAGE_WARN_INTERVAL,
    SystemApprovalSubmit, peer_id_from_ed25519, transaction_message_id,
};
use crate::protocol::{GetConnectedPeers, Publish, PublishConfig};

const CHANNEL: [u8; 32] = [1; 32];
const SALT: [u8; 32] = [2; 32];

/// A spawned gossip actor plus the identity captured before spawning.
struct TestNode {
    actor_ref: ActorRef<GossipActor>,
    listen_addrs: Vec<libp2p::Multiaddr>,
    local_peer_id: libp2p::PeerId,
}

/// The mempool and the gossip receivers a started node feeds.
struct NodeSinks {
    mempool: MemPool<(TransactionOrigin, LeeTransaction)>,
    approvals: mpsc::UnboundedReceiver<Approval>,
    configs: mpsc::UnboundedReceiver<Wire>,
    system_approvals: mpsc::UnboundedReceiver<SignedApproval>,
}

/// Forwards every approval the gossip actor delivers into a channel the
/// test can assert on; stands in for the slasher.
struct ApprovalSink(mpsc::UnboundedSender<Approval>);

impl Actor for ApprovalSink {
    type Args = Self;
    type Error = Infallible;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Infallible> {
        Ok(args)
    }
}

impl Message<Approval> for ApprovalSink {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Approval,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        _ = self.0.send(msg);
    }
}

/// Forwards every channel-config message the gossip actor delivers into a
/// channel the test can assert on; stands in for the channel-signing actor.
struct ConfigSink(mpsc::UnboundedSender<Wire>);

impl Actor for ConfigSink {
    type Args = Self;
    type Error = Infallible;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Infallible> {
        Ok(args)
    }
}

impl Message<Wire> for ConfigSink {
    type Reply = ();

    async fn handle(&mut self, msg: Wire, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        _ = self.0.send(msg);
    }
}

impl TestNode {
    async fn connected_peers(&self) -> Vec<Ed25519PublicKey> {
        self.actor_ref
            .ask(GetConnectedPeers)
            .await
            .expect("gossip actor should be alive")
    }

    fn publish(&self, tx: LeeTransaction) {
        self.actor_ref
            .tell(Publish::Transaction(Box::new(tx)))
            .try_send()
            .expect("gossip mailbox should accept the publish");
    }

    fn publish_approval(&self, approval: Approval) {
        self.actor_ref
            .tell(approval)
            .try_send()
            .expect("gossip mailbox should accept the approval publish");
    }

    fn publish_system_approval(&self, signed: SignedApproval) {
        self.actor_ref
            .tell(Publish::SystemApproval(signed))
            .try_send()
            .expect("gossip mailbox should accept the system approval publish");
    }

    fn publish_config(&self, message: Wire) {
        self.actor_ref
            .tell(PublishConfig(message))
            .try_send()
            .expect("gossip mailbox should accept the channel-config publish");
    }
}

/// An approval a peer would accept, signed by `secret` over `inscription`.
fn approval(secret: [u8; 32], inscription: [u8; 32]) -> Approval {
    let key = Ed25519Key::from_bytes(&secret);
    let signer = SequencerKey::new(key.public_key().to_bytes()).expect("valid key");
    let offence = Offence {
        offender: SequencerKey::new(pubkey([99; 32]).to_bytes()).expect("valid key"),
        inscription,
    };
    let message = sequencer_stake_core::slash_approval_message(
        CHANNEL,
        SALT,
        offence.offender,
        offence.inscription,
    );

    Approval {
        offence,
        signer,
        signature: key.sign_payload(&message).to_bytes(),
    }
}

fn pubkey(secret: [u8; 32]) -> Ed25519PublicKey {
    Ed25519Key::from_bytes(&secret).public_key()
}

/// An [`IngestSubmit`] that pushes straight into `mempool` unscreened.
/// Forwards every `system_upgrader` approval the gossip actor accepts into a channel; stands in for
/// the executor's approval pool.
fn channel_system_approval_submit(
    sink: mpsc::UnboundedSender<SignedApproval>,
) -> SystemApprovalSubmit {
    Arc::new(move |signed| {
        let sink = sink.clone();
        Box::pin(async move { sink.send(signed).context("the test dropped its receiver") })
    })
}

fn unscreened_mempool_submit(
    mempool: MemPoolHandle<(TransactionOrigin, LeeTransaction)>,
) -> IngestSubmit {
    Arc::new(move |tx| {
        let mempool = mempool.clone();
        Box::pin(async move {
            match mempool.try_push((TransactionOrigin::Gossip, tx)) {
                Ok(()) => IngestVerdict::Admitted,
                Err(_) => IngestVerdict::Refused("mempool is full".to_owned()),
            }
        })
    })
}

/// An [`IngestSubmit`] that reports each call on `entered`, then waits for `release` before
/// pushing into `mempool`.
fn held_mempool_submit(
    mempool: MemPoolHandle<(TransactionOrigin, LeeTransaction)>,
    entered: mpsc::UnboundedSender<()>,
    release: Arc<Notify>,
) -> IngestSubmit {
    Arc::new(move |tx| {
        let mempool = mempool.clone();
        let entered = entered.clone();
        let release = Arc::clone(&release);
        Box::pin(async move {
            _ = entered.send(());
            release.notified().await;
            match mempool.try_push((TransactionOrigin::Gossip, tx)) {
                Ok(()) => IngestVerdict::Admitted,
                Err(_) => IngestVerdict::Refused("mempool is full".to_owned()),
            }
        })
    })
}

fn spawn(actor: GossipActor) -> ActorRef<GossipActor> {
    GossipActor::spawn_with_mailbox(actor, kameo::mailbox::bounded(MAILBOX_CAPACITY))
}

fn test_config() -> GossipConfig {
    GossipConfig {
        listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
        bootstrap_peers: vec![],
    }
}

fn test_mempool_handle() -> MemPoolHandle<(TransactionOrigin, LeeTransaction)> {
    MemPool::new(1000).handle().clone()
}

fn test_approval_sink() -> kameo::actor::Recipient<Approval> {
    ApprovalSink::spawn(ApprovalSink(mpsc::unbounded_channel().0)).recipient()
}

fn test_config_sink() -> kameo::actor::Recipient<Wire> {
    ConfigSink::spawn(ConfigSink(mpsc::unbounded_channel().0)).recipient()
}

/// A real, validly-signed transfer, reusing the same helper the RPC-side
/// admission tests use.
fn valid_transaction() -> LeeTransaction {
    let acc1 = initial_public_user_accounts()[0].account_id;
    let acc2 = initial_public_user_accounts()[1].account_id;
    let signer1 = TestSigner::from(&initial_pub_accounts_private_keys()[0].secret);
    common::test_utils::create_transaction_native_token_transfer(acc1, 0, acc2, 10, &signer1)
}

/// Structurally well-formed but with no witness entry for its signer, so it decodes but fails
/// the stateless witness check; used to exercise rejection through the real gossip pipeline
/// rather than `evaluate_transaction` directly.
fn invalidly_signed_transaction() -> LeeTransaction {
    let LeeTransaction::Public(mut tx) = valid_transaction() else {
        unreachable!("valid_transaction always builds a Public transaction");
    };
    tx.witness_set = lee::public_transaction::WitnessSet::from_raw_parts(vec![]);
    LeeTransaction::Public(tx)
}

async fn start_node(secret: [u8; 32], bootstrap: Vec<libp2p::Multiaddr>) -> (TestNode, NodeSinks) {
    start_node_with_submit(secret, bootstrap, unscreened_mempool_submit).await
}

/// Starts a node whose gossiped transactions go through `submit`, built over the node's mempool.
async fn start_node_with_submit(
    secret: [u8; 32],
    bootstrap: Vec<libp2p::Multiaddr>,
    submit: impl FnOnce(MemPoolHandle<(TransactionOrigin, LeeTransaction)>) -> IngestSubmit,
) -> (TestNode, NodeSinks) {
    let config = GossipConfig {
        listen_addr: "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
        bootstrap_peers: bootstrap,
    };
    let mempool = MemPool::new(1000);
    let mempool_handle = mempool.handle().clone();
    let (approval_tx, approvals) = mpsc::unbounded_channel();
    let (config_tx, configs) = mpsc::unbounded_channel();
    let (system_approval_tx, system_approvals) = mpsc::unbounded_channel();
    let sink_ref = ApprovalSink::spawn(ApprovalSink(approval_tx));
    let config_sink_ref = ConfigSink::spawn(ConfigSink(config_tx));
    let actor = GossipActor::new(
        config,
        CHANNEL,
        Ed25519Key::from_bytes(&secret),
        sink_ref.recipient(),
        submit(mempool_handle),
        config_sink_ref.recipient(),
        channel_system_approval_submit(system_approval_tx),
    )
    .await
    .expect("node should start");
    let listen_addrs = actor.listen_addrs();
    let local_peer_id = actor.local_peer_id();
    let actor_ref = spawn(actor);
    (
        TestNode {
            actor_ref,
            listen_addrs,
            local_peer_id,
        },
        NodeSinks {
            mempool,
            approvals,
            configs,
            system_approvals,
        },
    )
}

async fn wait_for(timeout: Duration, mut condition: impl AsyncFnMut() -> bool) -> bool {
    let deadline = Instant::now()
        .checked_add(timeout)
        .expect("deadline within Instant range");
    while Instant::now() < deadline {
        if condition().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

#[test]
fn a_peer_id_yields_the_channel_signing_key_it_was_derived_from() {
    let key = Ed25519Key::from_bytes(&[9; 32]);
    let mut secret = key.clone().into_unsecured().to_bytes();
    let peer_id = libp2p::identity::Keypair::ed25519_from_bytes(&mut *secret)
        .unwrap()
        .public()
        .to_peer_id();

    assert_eq!(
        super::inlined_ed25519_key(&peer_id),
        Some(key.public_key().to_bytes())
    );
}

#[test]
fn libp2p_identity_matches_kms_public_key() {
    // The PeerId derived from an Ed25519 public key must equal the
    // PeerId the same secret produces as a libp2p identity.
    let secret = [9; 32];
    let kms_pubkey = Ed25519Key::from_bytes(&secret).public_key().to_bytes();
    let mut secret_for_libp2p = secret;
    let keypair = libp2p::identity::Keypair::ed25519_from_bytes(&mut secret_for_libp2p).unwrap();
    assert_eq!(
        peer_id_from_ed25519(&kms_pubkey).unwrap(),
        keypair.public().to_peer_id()
    );
}

#[tokio::test]
async fn new_binds_and_reports_listen_addr() {
    let actor = GossipActor::new(
        test_config(),
        [1; 32],
        Ed25519Key::from_bytes(&[9; 32]),
        test_approval_sink(),
        unscreened_mempool_submit(test_mempool_handle()),
        test_config_sink(),
        channel_system_approval_submit(mpsc::unbounded_channel().0),
    )
    .await
    .unwrap();
    let addrs = actor.listen_addrs();
    assert!(!addrs.is_empty());
    assert!(addrs[0].to_string().contains("/udp/"));
    assert!(actor.connected_pubkeys().is_empty());
}

#[tokio::test]
async fn kill_stops_the_swarm_and_frees_the_socket() {
    let actor = GossipActor::new(
        test_config(),
        [1; 32],
        Ed25519Key::from_bytes(&[9; 32]),
        test_approval_sink(),
        unscreened_mempool_submit(test_mempool_handle()),
        test_config_sink(),
        channel_system_approval_submit(mpsc::unbounded_channel().0),
    )
    .await
    .unwrap();
    let bound_addr = actor.listen_addrs()[0].clone();
    let actor_ref = spawn(actor);
    actor_ref.kill();
    // `wait_for_shutdown_result` (unlike `wait_for_shutdown`) resolves only
    // after `on_stop` has run, i.e. after the swarm released its sockets.
    tokio::time::timeout(Duration::from_secs(5), actor_ref.wait_for_shutdown_result())
        .await
        .expect("actor should stop when killed")
        .expect("kill is a clean stop");

    // Rebinding the exact freed address proves `on_stop` released it.
    let rebound = GossipActor::new(
        GossipConfig {
            listen_addr: bound_addr.clone(),
            bootstrap_peers: vec![],
        },
        [1; 32],
        Ed25519Key::from_bytes(&[10; 32]),
        test_approval_sink(),
        unscreened_mempool_submit(test_mempool_handle()),
        test_config_sink(),
        channel_system_approval_submit(mpsc::unbounded_channel().0),
    )
    .await
    .expect("freed listen address should be rebindable");
    assert_eq!(rebound.listen_addrs()[0], bound_addr);
}

async fn unspawned_actor(bootstrap_peers: Vec<libp2p::Multiaddr>) -> GossipActor {
    GossipActor::new(
        GossipConfig {
            bootstrap_peers,
            ..test_config()
        },
        CHANNEL,
        Ed25519Key::from_bytes(&[13; 32]),
        test_approval_sink(),
        unscreened_mempool_submit(test_mempool_handle()),
        test_config_sink(),
        channel_system_approval_submit(mpsc::unbounded_channel().0),
    )
    .await
    .expect("node should start")
}

#[tokio::test]
async fn an_isolated_node_warns_once_per_interval() {
    let mut actor = unspawned_actor(vec!["/ip4/127.0.0.1/udp/1/quic-v1".parse().unwrap()]).await;
    let start = Instant::now();
    let soon = start.checked_add(Duration::from_secs(30)).unwrap();
    let later = start.checked_add(OUTAGE_WARN_INTERVAL).unwrap();

    actor.warn_if_isolated(start);
    actor.warn_if_isolated(soon);
    assert_eq!(actor.isolation_warned_at, Some(start));
    actor.warn_if_isolated(later);
    assert_eq!(actor.isolation_warned_at, Some(later));
}

#[tokio::test]
async fn a_node_without_bootstrap_peers_warns_only_once_it_lost_a_peer() {
    let mut actor = unspawned_actor(vec![]).await;
    let now = Instant::now();
    actor.warn_if_isolated(now);
    assert_eq!(actor.isolation_warned_at, None);

    actor.had_channel_peer = true;
    actor.warn_if_isolated(now);
    assert_eq!(actor.isolation_warned_at, Some(now));
}

#[tokio::test]
async fn nodes_discover_each_other_via_bootstrap() {
    let secrets = [[10; 32], [11; 32], [12; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    // B bootstraps with a `/p2p/`-suffixed address (the Kademlia-seeded
    // branch operators configure), C with a plain one (the direct-dial
    // branch), covering both paths in `GossipActor::new`.
    let a_addr_with_peer_id = a_addr
        .clone()
        .with(libp2p::multiaddr::Protocol::P2p(node_a.local_peer_id));
    let (node_b, _sinks_b) = start_node(secrets[1], vec![a_addr_with_peer_id]).await;
    let (node_c, _sinks_c) = start_node(secrets[2], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            let peers = node_a.connected_peers().await;
            peers.contains(&pubkey(secrets[1])) && peers.contains(&pubkey(secrets[2]))
        })
        .await,
        "A never connected to both B and C; A sees {:?}",
        node_a
            .connected_peers()
            .await
            .iter()
            .map(Ed25519PublicKey::to_bytes)
            .collect::<Vec<_>>()
    );
    drop((node_a, node_b, node_c));
}

#[tokio::test]
async fn transaction_submitted_to_one_node_reaches_others() {
    let secrets = [[20; 32], [21; 32], [22; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![a_addr.clone()]).await;
    let (node_c, mut sinks_c) = start_node(secrets[2], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            let peers = node_a.connected_peers().await;
            peers.contains(&pubkey(secrets[1])) && peers.contains(&pubkey(secrets[2]))
        })
        .await,
        "A never connected to both B and C"
    );

    let tx = valid_transaction();
    let expected_hash = tx.hash();
    node_a.publish(tx.clone());

    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b
                .mempool
                .pop()
                .is_some_and(|(_, received)| received.hash() == expected_hash)
        })
        .await,
        "B never received the gossiped transaction"
    );
    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_c
                .mempool
                .pop()
                .is_some_and(|(_, received)| received.hash() == expected_hash)
        })
        .await,
        "C never received the gossiped transaction"
    );
    drop((node_a, node_b, node_c));
}

#[tokio::test]
async fn invalid_transaction_is_not_propagated() {
    // `Publish::Transaction` only carries a `LeeTransaction`, so genuinely
    // undecodable bytes are not reachable through the public API; instead we
    // publish a structurally well-formed transaction with an invalid
    // signature, which still exercises the real gossip pipeline's rejection
    // path (`evaluate_transaction`'s stateless check, then
    // `MessageAcceptance::Reject`) end-to-end.
    let secrets = [[30; 32], [31; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            node_a.connected_peers().await.contains(&pubkey(secrets[1]))
        })
        .await,
        "A never connected to B"
    );

    // Publish a valid transaction first and wait for it to arrive: swarm
    // connectivity alone does not mean the gossipsub mesh has grafted, and
    // without proof the link is live the absence assertion below would pass
    // vacuously.
    let valid_tx = valid_transaction();
    let valid_hash = valid_tx.hash();
    node_a.publish(valid_tx);
    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b
                .mempool
                .pop()
                .is_some_and(|(_, received)| received.hash() == valid_hash)
        })
        .await,
        "B never received the valid transaction; gossip link not live"
    );

    node_a.publish(invalidly_signed_transaction());

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        sinks_b.mempool.pop().is_none(),
        "an invalidly-signed transaction must not reach the mempool"
    );
    drop((node_a, node_b));
}

#[tokio::test]
async fn slash_approval_published_by_one_node_reaches_others() {
    let secrets = [[40; 32], [41; 32], [42; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![a_addr.clone()]).await;
    let (node_c, mut sinks_c) = start_node(secrets[2], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            let peers = node_a.connected_peers().await;
            peers.contains(&pubkey(secrets[1])) && peers.contains(&pubkey(secrets[2]))
        })
        .await,
        "A never connected to both B and C"
    );

    let sent = approval(secrets[0], [7; 32]);
    node_a.publish_approval(sent.clone());

    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b.approvals.try_recv().is_ok_and(|got| got == sent)
        })
        .await,
        "B never received the gossiped approval"
    );
    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_c.approvals.try_recv().is_ok_and(|got| got == sent)
        })
        .await,
        "C never received the gossiped approval"
    );
    drop((node_a, node_b, node_c));
}

#[tokio::test]
async fn a_system_approval_published_by_one_node_reaches_the_others() {
    use sequencer_stake_core::ed25519_dalek::{Signer as _, SigningKey};
    use system_upgrader_core::{Approval, Proposal, SystemProgramName, approval_message};

    let secrets = [[60; 32], [61; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![node_a.listen_addrs[0].clone()]).await;
    assert!(
        wait_for(Duration::from_secs(30), async || {
            node_a.connected_peers().await.contains(&pubkey(secrets[1]))
        })
        .await,
        "A never connected to B"
    );

    let proposal = Proposal::Schedule {
        name: SystemProgramName::new(b"clock"),
        first_segment: lee::AccountId::new([9; 32]),
        image_id: [7; 8],
        immutable: false,
        activation_height: 50,
    };
    let key = SigningKey::from_bytes(&[62; 32]);
    let sent = SignedApproval {
        proposal,
        approval: Approval {
            signer: SequencerKey::new(key.verifying_key().to_bytes()).expect("valid key"),
            valid_until: 40,
            signature: key
                .sign(&approval_message(CHANNEL, SALT, &proposal, 40))
                .to_bytes()
                .to_vec(),
        },
    };
    node_a.publish_system_approval(sent.clone());

    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b
                .system_approvals
                .try_recv()
                .is_ok_and(|got| got == sent)
        })
        .await,
        "B never received the gossiped system approval"
    );
    drop((node_a, node_b));
}

#[tokio::test]
async fn a_channel_config_signature_reaches_the_other_nodes() {
    let secrets = [[50; 32], [51; 32], [52; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![a_addr.clone()]).await;
    let (node_c, mut sinks_c) = start_node(secrets[2], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            let peers = node_a.connected_peers().await;
            peers.contains(&pubkey(secrets[1])) && peers.contains(&pubkey(secrets[2]))
        })
        .await,
        "A never connected to both B and C"
    );

    let key = Ed25519Key::from_bytes(&secrets[0]);
    let sent = Wire::Signature(Signature {
        tx_hash: [7; 32],
        signature: IndexedSignature::new(0, key.sign_payload(&[7; 32])),
    });
    node_a.publish_config(sent.clone());

    for (name, sink) in [("B", &mut sinks_b.configs), ("C", &mut sinks_c.configs)] {
        assert!(
            wait_for(Duration::from_secs(30), async || {
                sink.try_recv()
                    .is_ok_and(|got| got.encode() == sent.encode())
            })
            .await,
            "{name} never received the gossiped channel-config message"
        );
    }
    drop((node_a, node_b, node_c));
}

/// The channel-signing actor re-announces the same draft byte-identically, so
/// a verbatim re-announcement has to reach peers rather than count as a
/// duplicate.
#[tokio::test]
async fn a_re_announced_channel_config_message_reaches_the_other_node_again() {
    let secrets = [[60; 32], [61; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let a_addr = node_a.listen_addrs[0].clone();
    let (node_b, mut sinks_b) = start_node(secrets[1], vec![a_addr]).await;

    assert!(
        wait_for(Duration::from_secs(30), async || {
            node_a.connected_peers().await.contains(&pubkey(secrets[1]))
        })
        .await,
        "A never connected to B"
    );

    let key = Ed25519Key::from_bytes(&secrets[0]);
    let sent = Wire::Signature(Signature {
        tx_hash: [7; 32],
        signature: IndexedSignature::new(0, key.sign_payload(&[7; 32])),
    });

    for attempt in 1..=2 {
        node_a.publish_config(sent.clone());
        assert!(
            wait_for(Duration::from_secs(30), async || {
                sinks_b
                    .configs
                    .try_recv()
                    .is_ok_and(|got| got.encode() == sent.encode())
            })
            .await,
            "B never received channel-config announcement {attempt}"
        );
    }
    assert!(
        sinks_b.configs.try_recv().is_err(),
        "two publishes should deliver exactly twice"
    );
    drop((node_a, node_b));
}

/// A held admission stands in for a node busy producing a block.
#[tokio::test]
async fn a_transaction_awaiting_admission_does_not_hold_up_other_gossip() {
    let secrets = [[70; 32], [71; 32]];
    let (node_a, _sinks_a) = start_node(secrets[0], vec![]).await;
    let (entered_tx, mut entered) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let (node_b, mut sinks_b) = start_node_with_submit(
        secrets[1],
        vec![node_a.listen_addrs[0].clone()],
        |mempool| held_mempool_submit(mempool, entered_tx, Arc::clone(&release)),
    )
    .await;
    assert!(
        wait_for(Duration::from_secs(30), async || {
            node_a.connected_peers().await.contains(&pubkey(secrets[1]))
        })
        .await,
        "A never connected to B"
    );

    let tx = valid_transaction();
    let expected_hash = tx.hash();
    node_a.publish(tx);
    assert!(
        wait_for(Duration::from_secs(30), async || entered.try_recv().is_ok()).await,
        "B never submitted the gossiped transaction"
    );

    let key = Ed25519Key::from_bytes(&secrets[0]);
    let sent = Wire::Signature(Signature {
        tx_hash: [7; 32],
        signature: IndexedSignature::new(0, key.sign_payload(&[7; 32])),
    });
    node_a.publish_config(sent.clone());
    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b
                .configs
                .try_recv()
                .is_ok_and(|got| got.encode() == sent.encode())
        })
        .await,
        "B never received the channel-config message while an admission was pending"
    );
    assert!(
        sinks_b.mempool.pop().is_none(),
        "the transaction was admitted before its submission was released"
    );

    release.notify_one();
    assert!(
        wait_for(Duration::from_secs(30), async || {
            sinks_b
                .mempool
                .pop()
                .is_some_and(|(_, received)| received.hash() == expected_hash)
        })
        .await,
        "B never admitted the transaction once released"
    );
    drop((node_a, node_b));
}

#[test]
fn an_invalid_verdict_is_rejected_and_never_submitted_again() {
    assert!(matches!(
        IngestVerdict::Invalid("bad signature".to_owned()).mesh_handling(),
        (libp2p::gossipsub::MessageAcceptance::Reject, true)
    ));
}

#[test]
fn an_already_seen_verdict_is_neither_forwarded_nor_penalized() {
    assert!(matches!(
        IngestVerdict::AlreadySeen("nullifier already seen".to_owned()).mesh_handling(),
        (libp2p::gossipsub::MessageAcceptance::Ignore, false)
    ));
}

#[test]
fn a_refused_verdict_is_forwarded_and_may_be_retried() {
    assert!(matches!(
        IngestVerdict::Refused("payer cannot fund".to_owned()).mesh_handling(),
        (libp2p::gossipsub::MessageAcceptance::Accept, false)
    ));
    assert!(matches!(
        IngestVerdict::Admitted.mesh_handling(),
        (libp2p::gossipsub::MessageAcceptance::Accept, true)
    ));
}

#[test]
fn a_transaction_and_its_payload_without_the_variant_byte_get_different_ids() {
    let payload = borsh::to_vec(&valid_transaction()).unwrap();
    assert_ne!(
        transaction_message_id(&payload),
        transaction_message_id(&payload[1..])
    );
}
