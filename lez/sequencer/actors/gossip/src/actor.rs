use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow};
use common::{HashType, bounded_vec_deque::BoundedVecDeque, transaction::LeeTransaction};
use futures::{StreamExt as _, future::BoxFuture};
use kameo::{
    Actor,
    actor::{ActorRef, Recipient, WeakActorRef},
    error::ActorStopReason,
    mailbox::{MailboxReceiver, Signal},
    message::{Context, Message},
};
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder, gossipsub, identify,
    identity::Keypair,
    kad,
    multiaddr::Protocol,
    swarm::{ConnectionId, DialError, NetworkBehaviour, Swarm, SwarmEvent},
};
#[cfg(feature = "mdns")]
use libp2p::{mdns, swarm::behaviour::toggle::Toggle};
use logos_blockchain_zone_sdk::key_management_system_service::keys::{
    Ed25519Key, Ed25519PublicKey,
};
use sequencer_channel_signing_actor::protocol::Wire;
use sequencer_core::{
    MempoolDropped, StakeConfigUpdate,
    config::{GossipConfig, MAX_BEDROCK_TX_SIZE, MAX_PUBLISHABLE_BLOCK_SIZE},
};
use sequencer_slasher_actor::protocol::Approval;
use system_upgrader_core::SignedApproval;
use tokio::select;

use self::{
    addresses::{LocalScopes, check_external_addr, ip_of, is_reachable, scoped_transport},
    bootstrap::{BootstrapPeers, embedded_peer_id},
    listener::Listener,
    seen_cache::SeenCache,
};
use crate::protocol::{CheckPeers, GetConnectedPeers, Publish, PublishConfig};

mod addresses;
mod bootstrap;
mod listener;
mod seen_cache;
#[cfg(test)]
mod tests;
mod validation;

/// How long to wait for the first listen address before failing startup.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a node without gossip warns that it is L1-only.
const OUTAGE_WARN_INTERVAL: Duration = Duration::from_secs(300);
/// Recently-seen gossiped transaction hashes kept for dedup.
const SEEN_CACHE_CAPACITY: usize = 4096;
/// Mailbox depth to spawn the actor with; sized for local-publish bursts,
/// `try_send` drops on overflow.
pub const MAILBOX_CAPACITY: usize = 1024;
/// Headroom over the largest message for `GossipSub` protobuf framing (signature,
/// source, seqno, topic) so a maximum-size one still fits the transmit limit
/// instead of being dropped at the transport before validation.
const GOSSIP_FRAME_MARGIN: u64 = 4096;
/// How often to check for a peer on this channel.
pub const PEER_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Local transactions whose publish failed (e.g. `InsufficientPeers` while
/// the mesh is still forming), kept for republish once a peer subscribes.
const PENDING_PUBLISH_CAPACITY: usize = 256;
/// Gossiped transactions waiting for the node's verdict; one arriving when this many wait is
/// ignored.
const ADMISSION_QUEUE_CAPACITY: usize = 64;

#[derive(NetworkBehaviour)]
struct GossipBehaviour {
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    kademlia: kad::Behaviour<kad::store::MemoryStore>,
    #[cfg(feature = "mdns")]
    mdns: Toggle<mdns::tokio::Behaviour>,
}

/// The gossip actor. Manages the libp2p swarm.
pub struct GossipActor {
    /// `Some` while the actor runs; released in `on_stop` so the sockets are
    /// freed as soon as the actor is stopped, not when it is dropped.
    swarm: Option<Swarm<GossipBehaviour>>,
    connected: HashSet<PeerId>,
    first_connections: HashMap<PeerId, ConnectionId>,
    /// Peers disconnected only to connect to them again.
    reconnecting: HashSet<PeerId>,
    isolation_warned_at: Option<Instant>,
    had_channel_peer: bool,
    /// This node's channel, which an inbound approval must be signed over.
    channel_id: [u8; 32],
    /// Ed25519 public keys of peers seen via Identify, keyed by `PeerId`.
    pubkeys: HashMap<PeerId, Ed25519PublicKey>,
    topic: gossipsub::IdentTopic,
    /// Slash approvals ride their own topic so the tx wire format is untouched.
    approvals_topic: gossipsub::IdentTopic,
    /// Where verified inbound approvals go; the slasher decides what to keep.
    // TODO: Refeactor sink with a proper actor-style approach
    approval_sink: Recipient<Approval>,
    /// `system_upgrader` approvals ride their own topic too.
    system_approvals_topic: gossipsub::IdentTopic,
    /// Hands a verified inbound `system_upgrader` approval to the node's approval pool.
    submit_system_approval: SystemApprovalSubmit,
    /// The committee the follow path last read; `None` filters nothing.
    accredited_keys: Option<HashSet<[u8; 32]>>,
    /// The genesis salt approvals bind, read with the committee.
    salt: Option<[u8; 32]>,
    /// Keys with stake on record at head.
    staked_keys: Option<HashSet<[u8; 32]>>,
    /// Channel-config candidates and signatures ride their own topic, so the
    /// transaction wire format is untouched.
    config_topic: gossipsub::IdentTopic,
    /// Where inbound channel-config messages go; the actor decides what to
    /// keep, since only it knows the candidate a signature belongs to.
    config_sink: Recipient<Wire>,
    seen: SeenCache,
    /// Hashes of transactions waiting for the node's verdict.
    admitting: HashSet<HashType>,
    /// The chain's `max_block_size` the follow path last read.
    max_block_size: u64,
    submit: IngestSubmit,
    bootstrap: BootstrapPeers,
    listener: Listener,
    local_scopes: LocalScopes,
    remote_ips: HashMap<ConnectionId, IpAddr>,
    /// Local transactions whose publish failed, retried when a peer
    /// subscribes to the topic; the oldest is dropped on overflow.
    pending_publish: BoundedVecDeque<LeeTransaction>,
    /// Same, for this node's own slash approvals.
    pending_approvals: BoundedVecDeque<Approval>,
    /// Same, for `system_upgrader` approvals this node accepted.
    pending_system_approvals: BoundedVecDeque<SignedApproval>,
    /// Same, for this node's own channel-config messages.
    pending_config: BoundedVecDeque<Wire>,
    listen_addrs: Vec<Multiaddr>,
    local_peer_id: PeerId,
}

/// Queues a gossiped transaction at the node's admission door when called, so the node judges
/// transactions in arrival order; the future resolves to the verdict.
pub type IngestSubmit =
    Arc<dyn Fn(LeeTransaction) -> BoxFuture<'static, IngestVerdict> + Send + Sync>;

/// The admission door's verdict on a gossiped transaction.
#[derive(Debug)]
pub enum IngestVerdict {
    Admitted,
    /// Refused off the local head state (fee, pending authentication, mempool room), which drifts,
    /// so peers legitimately disagree: the transaction is still forwarded.
    Refused(String),
    /// Can never be valid, whatever the head: not forwarded, and its sender is penalized.
    Invalid(String),
    /// Refused at the head (`Error::is_refused_at_head`): not forwarded, sender not penalized.
    RefusedAtHead(String),
}

impl IngestVerdict {
    /// The mesh acceptance to report, and whether the transaction is marked seen so a
    /// rebroadcast is not submitted again. An admitted one is marked only if it was still
    /// `awaited`: a mempool drop can overtake its own verdict, and takes it out of `admitting`.
    const fn mesh_handling(&self, awaited: bool) -> (gossipsub::MessageAcceptance, bool) {
        match self {
            Self::Admitted => (gossipsub::MessageAcceptance::Accept, awaited),
            Self::Refused(_) => (gossipsub::MessageAcceptance::Accept, false),
            Self::Invalid(_) => (gossipsub::MessageAcceptance::Reject, true),
            Self::RefusedAtHead(_) => (gossipsub::MessageAcceptance::Ignore, false),
        }
    }
}

/// Queues a gossiped `system_upgrader` approval at the node's approval pool (the executor actor in
/// production) when called; the future resolves to the pool's answer.
pub type SystemApprovalSubmit =
    Arc<dyn Fn(SignedApproval) -> BoxFuture<'static, anyhow::Result<()>> + Send + Sync>;

/// The node's verdict on a gossiped transaction, sent back to the gossip actor.
pub struct AdmissionVerdict {
    source: PeerId,
    message_id: gossipsub::MessageId,
    hash: HashType,
    verdict: IngestVerdict,
}

/// Aborts the watchdog task when dropped, silencing the L1-only warning on
/// node shutdown.
pub struct WatchdogGuard(tokio::task::JoinHandle<()>);

impl GossipActor {
    /// Builds the swarm, binds `listen_addr`, seeds Kademlia and dials
    /// bootstrap peers.
    pub async fn new(
        config: GossipConfig,
        channel_id: [u8; 32],
        signing_key: Ed25519Key,
        approval_sink: Recipient<Approval>,
        submit: IngestSubmit,
        config_sink: Recipient<Wire>,
        submit_system_approval: SystemApprovalSubmit,
    ) -> Result<Self> {
        // Reuse the node's L1 channel signing key as the libp2p identity. The
        // secret stays in a `Zeroizing` buffer that both `ed25519_from_bytes`
        // and drop wipe.
        //
        // FIXME: get rid of `unsecure` here when we introduce accredited key
        // handling, and a separete `Gossip node key -> channel signing key` mapping.
        let mut secret = signing_key.into_unsecured().to_bytes();
        let keypair = Keypair::ed25519_from_bytes(&mut *secret)
            .map_err(|err| anyhow!("Invalid channel signing key for libp2p identity: {err}"))?;
        let local_peer_id = keypair.public().to_peer_id();

        let listen_addr = config.listen_addr;
        let bootstrap = config.bootstrap_peers;
        let external_addr = config
            .external_addr
            .map(|addr| check_external_addr(addr, local_peer_id))
            .transpose()?;

        // An approval and a channel-config message are both re-announced
        // verbatim, so a content digest would make every re-announcement a
        // duplicate the sender itself drops.
        let approvals_topic_hash = Self::get_approvals_topic_for_channel(channel_id).hash();
        let system_approvals_topic_hash =
            Self::get_system_approvals_topic_for_channel(channel_id).hash();
        let config_topic_hash = Self::get_config_topic_for_channel(channel_id).hash();
        let message_id_fn = move |msg: &gossipsub::Message| {
            if msg.topic == approvals_topic_hash
                || msg.topic == system_approvals_topic_hash
                || msg.topic == config_topic_hash
            {
                return default_message_id(msg);
            }
            transaction_message_id(&msg.data)
        };
        // A constant, so no node drops at the codec a frame its peers send, sized
        // for the largest L2 transaction or channel-signing draft (one Bedrock transaction).
        let max_transmit_size = usize::try_from(
            MAX_PUBLISHABLE_BLOCK_SIZE
                .max(MAX_BEDROCK_TX_SIZE)
                .saturating_add(GOSSIP_FRAME_MARGIN),
        )
        .unwrap_or(usize::MAX);
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Strict)
            .message_id_fn(message_id_fn)
            .validate_messages()
            .max_transmit_size(max_transmit_size)
            .build()
            .map_err(|err| anyhow!("Failed to build gossipsub config: {err}"))?;

        let gossipsub_behaviour = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(keypair.clone()),
            gossipsub_config,
        )
        .map_err(|err| anyhow!("Failed to build gossipsub behaviour: {err}"))?;
        let identify_behaviour =
            identify::Behaviour::new(identify::Config::new("/lez/1".to_owned(), keypair.public()));
        let kademlia_behaviour = {
            let store = kad::store::MemoryStore::new(local_peer_id);
            let mut kademlia = kad::Behaviour::new(local_peer_id, store);
            kademlia.set_mode(Some(kad::Mode::Server));
            kademlia
        };
        #[cfg(feature = "mdns")]
        // Off in unit tests, whose nodes would find those of other tests.
        let mdns_behaviour = (!cfg!(test))
            .then(|| mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id))
            .transpose()
            .map_err(|err| anyhow!("Failed to build mdns behaviour: {err}"))?;

        let local_scopes = LocalScopes::default();
        let transport = scoped_transport(&keypair, &bootstrap, &local_scopes)?;
        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_other_transport(|_key| transport)
            .expect("transport constructor is infallible")
            .with_behaviour(|_key| GossipBehaviour {
                gossipsub: gossipsub_behaviour,
                identify: identify_behaviour,
                kademlia: kademlia_behaviour,
                #[cfg(feature = "mdns")]
                mdns: mdns_behaviour.into(),
            })
            .expect("behaviour constructor is infallible")
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        // subscribe to topic for the selected channel
        let topic = Self::get_topic_for_channel(channel_id);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic)
            .context("Failed to subscribe to gossip tx topic")?;

        let approvals_topic = Self::get_approvals_topic_for_channel(channel_id);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&approvals_topic)
            .context("Failed to subscribe to gossip slash approval topic")?;

        let system_approvals_topic = Self::get_system_approvals_topic_for_channel(channel_id);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&system_approvals_topic)
            .context("Failed to subscribe to gossip system_upgrader approval topic")?;

        let config_topic = Self::get_config_topic_for_channel(channel_id);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&config_topic)
            .context("Failed to subscribe to gossip channel-config topic")?;

        let listener_id = swarm
            .listen_on(listen_addr.clone())
            .context("Failed to listen on gossip address")?;

        // Fail fast on bind errors: wait for the first listen address.
        let bound_addr = wait_for_listen_addr(&mut swarm).await?;
        let listener = Listener::new(&listen_addr, &bound_addr, listener_id);
        let listen_addrs = vec![bound_addr];
        tracing::info!(?listen_addrs, peer_id = %local_peer_id, "Gossip listening");

        // Before any dial, since a peer is told only once it connects.
        if let Some(addr) = external_addr {
            if is_reachable(&addr, None) {
                tracing::info!(%addr, "Advertising the configured gossip address");
            } else {
                tracing::warn!(%addr, "The configured gossip address is not public, most peers will ignore it");
            }
            swarm.add_external_address(addr);
        }

        // Kademlia can't route to an address without a known peer id.
        for addr in &bootstrap {
            if let Some(peer_id) = embedded_peer_id(addr) {
                swarm
                    .behaviour_mut()
                    .kademlia
                    .add_address(&peer_id, addr.clone());
            }
        }
        let mut bootstrap = BootstrapPeers::new(bootstrap, Instant::now());
        dial_due_bootstrap_peers(&mut bootstrap, &mut swarm);
        if let Err(err) = swarm.behaviour_mut().kademlia.bootstrap() {
            tracing::debug!(error = %err, "Kademlia bootstrap skipped: no known peers yet");
        }

        Ok(Self {
            swarm: Some(swarm),
            connected: HashSet::new(),
            first_connections: HashMap::new(),
            reconnecting: HashSet::new(),
            isolation_warned_at: None,
            had_channel_peer: false,
            channel_id,
            pubkeys: HashMap::new(),
            topic,
            approvals_topic,
            approval_sink,
            system_approvals_topic,
            submit_system_approval,
            accredited_keys: None,
            salt: None,
            staked_keys: None,
            config_topic,
            config_sink,
            seen: SeenCache::new(SEEN_CACHE_CAPACITY),
            admitting: HashSet::new(),
            max_block_size: MAX_PUBLISHABLE_BLOCK_SIZE,
            submit,
            bootstrap,
            listener,
            local_scopes,
            remote_ips: HashMap::new(),
            pending_publish: BoundedVecDeque::new(PENDING_PUBLISH_CAPACITY),
            pending_approvals: BoundedVecDeque::new(PENDING_PUBLISH_CAPACITY),
            pending_system_approvals: BoundedVecDeque::new(PENDING_PUBLISH_CAPACITY),
            pending_config: BoundedVecDeque::new(PENDING_PUBLISH_CAPACITY),
            listen_addrs,
            local_peer_id,
        })
    }

    #[must_use]
    fn get_config_topic_for_channel(channel_id: [u8; 32]) -> gossipsub::IdentTopic {
        gossipsub::IdentTopic::new(format!(
            "/lez/{}/v1/channel-config",
            hex::encode(channel_id)
        ))
    }

    #[must_use]
    pub fn get_topic_for_channel(channel_id: [u8; 32]) -> gossipsub::IdentTopic {
        gossipsub::IdentTopic::new(format!("/lez/{}/v1/txs", hex::encode(channel_id)))
    }

    /// Slash approvals ride their own topic so the tx wire format is untouched.
    fn get_approvals_topic_for_channel(channel_id: [u8; 32]) -> gossipsub::IdentTopic {
        gossipsub::IdentTopic::new(format!(
            "/lez/{}/v1/slash-approvals",
            hex::encode(channel_id)
        ))
    }

    /// `system_upgrader` approvals ride their own topic, like slash approvals.
    fn get_system_approvals_topic_for_channel(channel_id: [u8; 32]) -> gossipsub::IdentTopic {
        gossipsub::IdentTopic::new(format!(
            "/lez/{}/v1/system-approvals",
            hex::encode(channel_id)
        ))
    }

    #[must_use]
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs.clone()
    }

    /// Listen addresses with the `/p2p/` peer id appended — the form other
    /// nodes put in `bootstrap_peers`.
    #[must_use]
    pub fn bootstrap_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs
            .iter()
            .map(|addr| addr.clone().with(Protocol::P2p(self.local_peer_id)))
            .collect()
    }

    #[must_use]
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    const fn swarm_mut(&mut self) -> &mut Swarm<GossipBehaviour> {
        self.swarm
            .as_mut()
            .expect("swarm is present until the actor stops")
    }

    fn record_peer_counts(&self) {
        let mesh_peers = self.swarm.as_ref().map_or(0, |swarm| {
            swarm
                .behaviour()
                .gossipsub
                .mesh_peers(&self.topic.hash())
                .count()
        });
        sequencer_gossip_actor_metrics::record_connected_peers(self.connected.len());
        sequencer_gossip_actor_metrics::record_mesh_peers(mesh_peers);
    }

    /// Asks for a subscriber, not a mesh peer, since a full mesh may leave us out.
    fn has_channel_peer(&self) -> bool {
        let topic = self.topic.hash();
        self.swarm.as_ref().is_some_and(|swarm| {
            swarm
                .behaviour()
                .gossipsub
                .all_peers()
                .any(|(_, topics)| topics.contains(&&topic))
        })
    }

    fn warn_if_isolated(&mut self, now: Instant) {
        if self.has_channel_peer() {
            self.isolation_warned_at = None;
            self.had_channel_peer = true;
            return;
        }
        // Such a node may be alone on purpose.
        if self.bootstrap.is_empty() && !self.had_channel_peer {
            return;
        }
        if self
            .isolation_warned_at
            .is_some_and(|at| now.saturating_duration_since(at) < OUTAGE_WARN_INTERVAL)
        {
            return;
        }
        self.isolation_warned_at = Some(now);
        tracing::warn!(
            connected_peers = self.connected.len(),
            bootstrap_peers = self.bootstrap.len(),
            "No gossip peer on this channel; continuing L1-only until one connects"
        );
    }

    /// Sorted Ed25519 public keys of currently connected, identified peers.
    fn connected_pubkeys(&self) -> Vec<Ed25519PublicKey> {
        let mut peers: Vec<Ed25519PublicKey> = self
            .connected
            .iter()
            .filter_map(|peer_id| self.pubkeys.get(peer_id).copied())
            .collect();
        peers.sort_unstable_by_key(Ed25519PublicKey::to_bytes);
        peers
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "SwarmEvent is non_exhaustive; only connection, listener and behaviour events are \
                  handled"
    )]
    fn on_swarm_event(
        &mut self,
        event: SwarmEvent<GossipBehaviourEvent>,
        gossip: &WeakActorRef<Self>,
    ) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                ..
            } => {
                tracing::debug!(%peer_id, %connection_id, ?endpoint, %num_established, "Gossip connection opened");
                self.listener.on_connected();
                let remote_addr = endpoint.get_remote_address();
                if let Some(ip) = ip_of(remote_addr) {
                    self.local_scopes.allow_ip(ip);
                    self.remote_ips.insert(connection_id, ip);
                }
                self.bootstrap
                    .on_connected(connection_id, peer_id, Instant::now());
                if self.connected.insert(peer_id) {
                    self.first_connections.insert(peer_id, connection_id);
                    tracing::info!(
                        %peer_id,
                        address = %endpoint.get_remote_address(),
                        connected_peers = self.connected.len(),
                        "Gossip peer connected"
                    );
                }
                self.record_peer_counts();
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                cause,
            } => {
                tracing::debug!(%peer_id, %connection_id, ?endpoint, %num_established, ?cause, "Gossip connection closed");
                if let Some(ip) = self.remote_ips.remove(&connection_id)
                    && !self.remote_ips.values().any(|other| *other == ip)
                {
                    self.local_scopes.forget_ip(ip);
                }
                if num_established > 0 {
                    self.on_connection_lost(peer_id, connection_id);
                } else {
                    self.first_connections.remove(&peer_id);
                    self.connected.remove(&peer_id);
                    self.pubkeys.remove(&peer_id);
                    self.bootstrap.on_disconnected(peer_id, Instant::now());
                    tracing::info!(
                        %peer_id,
                        address = %endpoint.get_remote_address(),
                        ?cause,
                        connected_peers = self.connected.len(),
                        "Gossip peer disconnected"
                    );
                    self.reconnect(peer_id);
                }
                self.record_peer_counts();
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id,
                connection_id,
                error,
            } => {
                tracing::debug!(?peer_id, %connection_id, %error, "Failed to connect to gossip peer");
                on_bootstrap_dial_failed(&mut self.bootstrap, connection_id, &error);
                self.replace_silent_listener();
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                tracing::info!(%address, "Gossip listening on a new address");
            }
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                tracing::info!(%address, "Gossip no longer listening on an address");
            }
            SwarmEvent::ListenerError { error, .. } => {
                tracing::warn!(%error, "Gossip listener error");
            }
            SwarmEvent::ListenerClosed {
                listener_id,
                addresses,
                reason,
            } => {
                tracing::warn!(
                    ?addresses,
                    ?reason,
                    "Gossip listener closed, binding it again"
                );
                self.listener.on_closed(listener_id, Instant::now());
            }
            SwarmEvent::Behaviour(behaviour_event) => {
                self.on_behaviour_event(behaviour_event, gossip);
            }
            _ => {}
        }
    }

    // `GossipBehaviourEvent` is generated by `#[derive(NetworkBehaviour)]`;
    // clippy does not flag wildcard matches against macro-generated enums,
    // so no `#[expect(clippy::wildcard_enum_match_arm)]` is needed here.
    fn on_behaviour_event(&mut self, event: GossipBehaviourEvent, gossip: &WeakActorRef<Self>) {
        match event {
            GossipBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            }) => {
                // Each roots the trace of what the message sets off.
                let span = |name: &'static str| {
                    tracing::info_span!(
                        "gossip_message",
                        otel.name = name,
                        peer = %propagation_source,
                    )
                };
                if message.topic == self.approvals_topic.hash() {
                    span("gossip.approval").in_scope(|| {
                        self.on_approval_message(propagation_source, &message_id, &message.data);
                    });
                } else if message.topic == self.system_approvals_topic.hash() {
                    span("gossip.system_approval").in_scope(|| {
                        self.on_system_approval_message(
                            propagation_source,
                            &message_id,
                            &message.data,
                        );
                    });
                } else if message.topic == self.config_topic.hash() {
                    span("gossip.config").in_scope(|| {
                        self.on_config_message(
                            propagation_source,
                            message.source.as_ref(),
                            &message_id,
                            &message.data,
                        );
                    });
                } else {
                    span("gossip.transaction").in_scope(|| {
                        self.on_gossip_message(
                            propagation_source,
                            &message_id,
                            &message.data,
                            gossip,
                        );
                    });
                }
            }
            GossipBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { topic, .. })
                if topic == self.topic.hash() =>
            {
                self.flush_pending_publishes();
            }
            GossipBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { topic, .. })
                if topic == self.approvals_topic.hash() =>
            {
                self.flush_pending_approvals();
            }
            GossipBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { topic, .. })
                if topic == self.system_approvals_topic.hash() =>
            {
                self.flush_pending_system_approvals();
            }
            GossipBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { topic, .. })
                if topic == self.config_topic.hash() =>
            {
                self.flush_pending_configs();
            }
            GossipBehaviourEvent::Identify(identify::Event::Received {
                connection_id,
                peer_id,
                info,
            }) => {
                if let Ok(pubkey) = info.public_key.try_into_ed25519()
                    && let Ok(pubkey) = Ed25519PublicKey::from_bytes(&pubkey.to_bytes())
                {
                    self.pubkeys.insert(peer_id, pubkey);
                }
                let connected_from = self.remote_ips.get(&connection_id).copied();
                for addr in info
                    .listen_addrs
                    .into_iter()
                    .filter(|addr| is_reachable(addr, connected_from))
                {
                    self.swarm_mut()
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr);
                }
            }
            #[cfg(feature = "mdns")]
            GossipBehaviourEvent::Mdns(mdns::Event::Discovered(peers)) => {
                for (peer_id, addr) in peers {
                    self.local_scopes.allow_scope_of(&addr);
                    if let Err(err) = self.swarm_mut().dial(addr) {
                        tracing::debug!(%peer_id, error = %err, "Failed to dial mdns-discovered peer");
                    }
                }
            }
            _ => {}
        }
    }

    /// Validates an inbound gossiped transaction and queues it at the node on first sight; the
    /// mesh acceptance is reported once the node's verdict comes back to `gossip`.
    fn on_gossip_message(
        &mut self,
        source: PeerId,
        message_id: &gossipsub::MessageId,
        data: &[u8],
        gossip: &WeakActorRef<Self>,
    ) {
        use self::validation::{TxEvaluation, evaluate_transaction};

        let acceptance = match evaluate_transaction(data, self.max_block_size) {
            TxEvaluation::Reject(reason) => {
                tracing::debug!(%source, %reason, "Rejecting gossiped tx");
                gossipsub::MessageAcceptance::Reject
            }
            TxEvaluation::Ignore(reason) => {
                tracing::debug!(%source, %reason, "Ignoring gossiped tx");
                gossipsub::MessageAcceptance::Ignore
            }
            TxEvaluation::Accept(tx) => {
                let hash = tx.hash();
                if self.seen.contains(&hash) || self.admitting.contains(&hash) {
                    gossipsub::MessageAcceptance::Ignore
                } else if self.admitting.len() >= ADMISSION_QUEUE_CAPACITY {
                    tracing::debug!(tx_hash = %hash, "Ignoring gossiped tx: too many await the node");
                    sequencer_gossip_actor_metrics::increment_admission_queue_overflow_total();
                    // Not forwarded: the executor hasn't checked its signatures, and forwarding
                    // every tx past the limit would forward any number of unchecked txs.
                    gossipsub::MessageAcceptance::Ignore
                } else {
                    self.admitting.insert(hash);
                    sequencer_gossip_actor_metrics::record_admission_queue_size(
                        self.admitting.len(),
                    );
                    let verdict = (self.submit)(*tx);
                    let message_id = message_id.clone();
                    let gossip = gossip.clone();
                    tokio::spawn(async move {
                        let verdict = AdmissionVerdict {
                            source,
                            message_id,
                            hash,
                            verdict: verdict.await,
                        };
                        if let Some(gossip) = gossip.upgrade() {
                            _ = gossip.tell(verdict).send().await;
                        }
                    });
                    return;
                }
            }
        };

        _ = self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(message_id, &source, acceptance);
    }

    /// Reports the mesh acceptance for a transaction the node has judged. A refusal is advisory:
    /// the tx is forwarded, and stays unseen so a rebroadcast can retry once e.g. its payer is
    /// funded or the mempool has room. A refusal at the head is not forwarded. An invalid tx is
    /// neither forwarded nor checked again.
    fn on_admission_verdict(&mut self, verdict: AdmissionVerdict) {
        let AdmissionVerdict {
            source,
            message_id,
            hash,
            verdict,
        } = verdict;
        let awaited = self.admitting.remove(&hash);
        sequencer_gossip_actor_metrics::record_admission_queue_size(self.admitting.len());
        match &verdict {
            IngestVerdict::Admitted => {}
            IngestVerdict::Refused(reason) | IngestVerdict::RefusedAtHead(reason) => {
                tracing::debug!(tx_hash = %hash, %reason, "Not admitting gossiped tx");
            }
            IngestVerdict::Invalid(reason) => {
                tracing::debug!(tx_hash = %hash, %source, %reason, "Rejecting gossiped tx");
            }
        }
        let (acceptance, seen) = verdict.mesh_handling(awaited);
        if seen {
            self.seen.insert(hash);
        }
        _ = self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(&message_id, &source, acceptance);
    }

    /// Verifies an inbound slash approval and hands it to the slasher.
    fn on_approval_message(
        &mut self,
        source: PeerId,
        message_id: &gossipsub::MessageId,
        data: &[u8],
    ) {
        use self::validation::{ApprovalEvaluation, evaluate_approval};

        let evaluation = {
            evaluate_approval(
                data,
                self.channel_id,
                self.salt,
                self.accredited_keys.as_ref(),
            )
        };
        let acceptance = match evaluation {
            ApprovalEvaluation::Reject(reason) => {
                tracing::debug!(%source, %reason, "Rejecting gossiped slash approval");
                gossipsub::MessageAcceptance::Reject
            }
            ApprovalEvaluation::Ignore(reason) => {
                tracing::debug!(%source, %reason, "Ignoring gossiped slash approval");
                gossipsub::MessageAcceptance::Ignore
            }
            ApprovalEvaluation::Accept(approval) => {
                if let Err(err) = self.approval_sink.tell(approval).try_send() {
                    tracing::debug!(error = %err, "Dropping inbound slash approval");
                }
                gossipsub::MessageAcceptance::Accept
            }
        };

        _ = self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(message_id, &source, acceptance);
    }

    /// Publishes this node's own approval, queued and retried like a transaction.
    fn publish_approval(&mut self, approval: Approval) {
        let bytes = borsh::to_vec(&approval).expect("approval borsh serialization should not fail");
        let approvals_topic = self.approvals_topic.clone();
        match self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .publish(approvals_topic, bytes)
        {
            Ok(_) | Err(gossipsub::PublishError::Duplicate) => {}
            Err(err) => {
                tracing::debug!(error = %err, "Queueing slash approval publish for retry");
                _ = self.pending_approvals.push_back(approval);
            }
        }
    }

    fn flush_pending_approvals(&mut self) {
        for approval in self.pending_approvals.drain_all() {
            self.publish_approval(approval);
        }
    }

    /// Verifies an inbound `system_upgrader` approval and hands it to the approval pool.
    fn on_system_approval_message(
        &mut self,
        source: PeerId,
        message_id: &gossipsub::MessageId,
        data: &[u8],
    ) {
        use self::validation::{SystemApprovalEvaluation, evaluate_system_approval};

        let evaluation = evaluate_system_approval(
            data,
            self.channel_id,
            self.salt,
            self.accredited_keys.as_ref(),
        );
        let acceptance = match evaluation {
            SystemApprovalEvaluation::Reject(reason) => {
                tracing::debug!(%source, %reason, "Rejecting gossiped system_upgrader approval");
                gossipsub::MessageAcceptance::Reject
            }
            SystemApprovalEvaluation::Ignore(reason) => {
                tracing::debug!(%source, %reason, "Ignoring gossiped system_upgrader approval");
                gossipsub::MessageAcceptance::Ignore
            }
            SystemApprovalEvaluation::Accept(signed) => {
                let answer = (self.submit_system_approval)(signed);
                // The pool's answer (e.g. expired at this head) doesn't affect the mesh.
                tokio::spawn(async move {
                    if let Err(err) = answer.await {
                        tracing::debug!(
                            error = format_args!("{err:#}"),
                            "The approval pool refused a gossiped approval"
                        );
                    }
                });
                gossipsub::MessageAcceptance::Accept
            }
        };

        _ = self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(message_id, &source, acceptance);
    }

    /// Publishes a `system_upgrader` approval this node accepted, queued and retried like a
    /// transaction.
    fn publish_system_approval(&mut self, signed: SignedApproval) {
        let bytes = borsh::to_vec(&signed).expect("approval borsh serialization should not fail");
        let topic = self.system_approvals_topic.clone();
        match self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .publish(topic, bytes)
        {
            Ok(_) | Err(gossipsub::PublishError::Duplicate) => {}
            Err(err) => {
                tracing::debug!(error = %err, "Queueing system_upgrader approval publish for retry");
                _ = self.pending_system_approvals.push_back(signed);
            }
        }
    }

    fn flush_pending_system_approvals(&mut self) {
        for signed in self.pending_system_approvals.drain_all() {
            self.publish_system_approval(signed);
        }
    }

    /// Screens an inbound channel-config message by its originator and hands
    /// it to the actor, which is the only thing that can judge the rest: a
    /// signature means nothing without the candidate it was signed over.
    fn on_config_message(
        &mut self,
        source: PeerId,
        origin: Option<&PeerId>,
        message_id: &gossipsub::MessageId,
        data: &[u8],
    ) {
        use self::validation::{ConfigEvaluation, evaluate_config_message};

        let evaluation = {
            evaluate_config_message(
                data,
                origin.and_then(inlined_ed25519_key),
                self.staked_keys.as_ref(),
            )
        };
        let acceptance = match evaluation {
            ConfigEvaluation::Reject(reason) => {
                tracing::debug!(%source, %reason, "Rejecting a channel-config message");
                gossipsub::MessageAcceptance::Reject
            }
            ConfigEvaluation::Ignore(reason) => {
                tracing::debug!(%source, %reason, "Ignoring a channel-config message");
                gossipsub::MessageAcceptance::Ignore
            }
            ConfigEvaluation::Accept(message) => {
                if let Err(err) = self.config_sink.tell(message).try_send() {
                    tracing::debug!(error = %err, "Dropping an inbound channel-config message");
                }
                gossipsub::MessageAcceptance::Accept
            }
        };

        _ = self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(message_id, &source, acceptance);
    }

    /// Publishes one of this node's own channel-config messages, queued and
    /// retried like a transaction: a candidate has to reach every peer that
    /// might sign it.
    fn publish_config(&mut self, message: Wire) {
        let config_topic = self.config_topic.clone();
        match self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .publish(config_topic, message.encode())
        {
            Ok(_) | Err(gossipsub::PublishError::Duplicate) => {}
            Err(err) => {
                tracing::debug!(error = %err, "Queueing a channel-config publish for retry");
                _ = self.pending_config.push_back(message);
            }
        }
    }

    fn flush_pending_configs(&mut self) {
        for message in self.pending_config.drain_all() {
            self.publish_config(message);
        }
    }

    /// Publishes a locally-submitted transaction to the mesh. Marked seen
    /// only once actually published; a failed publish (e.g.
    /// `InsufficientPeers` while the mesh is still forming) is queued and
    /// retried when a peer subscribes to the topic.
    fn publish_transaction(&mut self, tx: LeeTransaction) {
        let hash = tx.hash();
        let bytes = borsh::to_vec(&tx).expect("tx borsh serialization should not fail");
        let topic = self.topic.clone();
        match self
            .swarm_mut()
            .behaviour_mut()
            .gossipsub
            .publish(topic, bytes)
        {
            // Duplicate means the mesh already carries this message.
            Ok(_) | Err(gossipsub::PublishError::Duplicate) => {
                self.seen.insert(hash);
            }
            Err(err) => {
                tracing::debug!(tx_hash = %hash, error = %err, "Queueing local tx publish for retry");
                if let Some(dropped) = self.pending_publish.push_back(tx) {
                    tracing::debug!(
                        tx_hash = %dropped.hash(),
                        "Pending publish queue full, dropping the oldest tx"
                    );
                }
            }
        }
    }

    /// Retries queued local publishes; still-failing ones are re-queued by
    /// `publish_transaction`.
    fn flush_pending_publishes(&mut self) {
        for tx in self.pending_publish.drain_all() {
            self.publish_transaction(tx);
        }
    }

    /// Gossipsub sends its topics only on a peer's first connection.
    fn on_connection_lost(&mut self, peer_id: PeerId, connection_id: ConnectionId) {
        let is_first = self
            .first_connections
            .get(&peer_id)
            .is_none_or(|first| *first == connection_id);
        if is_first {
            self.first_connections.remove(&peer_id);
            self.reconnecting.insert(peer_id);
            _ = self.swarm_mut().disconnect_peer_id(peer_id);
        }
    }

    /// Dials the addresses Kademlia has for the peer, if any.
    fn reconnect(&mut self, peer_id: PeerId) {
        if self.reconnecting.remove(&peer_id)
            && let Err(error) = self.swarm_mut().dial(peer_id)
        {
            tracing::debug!(%peer_id, %error, "Failed to redial a gossip peer");
        }
    }

    /// `ListenerClosed` binds it again. A bootstrap peer that is just down looks the same, so its
    /// outage also closes the port briefly.
    fn replace_silent_listener(&mut self) {
        if !self.connected.is_empty() || !self.bootstrap.is_unanswered() {
            return;
        }
        if let Some(id) = self.listener.take_due(Instant::now()) {
            tracing::warn!(
                address = %self.listener.addr(),
                "No gossip peer answers, replacing the socket in case it is dead"
            );
            self.swarm_mut().remove_listener(id);
        }
    }

    fn rebind_listener(&mut self) {
        let addr = self.listener.addr().clone();
        match self.swarm_mut().listen_on(addr.clone()) {
            Ok(id) => self.listener.on_bound(id),
            Err(error) => {
                if self.listener.on_bind_failed(Instant::now()) {
                    tracing::warn!(%addr, %error, "Still cannot bind the gossip listener again");
                }
            }
        }
    }

    fn next_bootstrap_dial(&self) -> Option<Instant> {
        let swarm = self.swarm.as_ref()?;
        self.bootstrap.next_due(|peer| swarm.is_connected(peer))
    }

    fn dial_bootstrap_peers(&mut self) {
        let swarm = self
            .swarm
            .as_mut()
            .expect("swarm is present until the actor stops");
        dial_due_bootstrap_peers(&mut self.bootstrap, swarm);
    }

    fn rediscover_peers(&mut self) {
        if self.has_channel_peer() {
            return;
        }
        if let Err(err) = self.swarm_mut().behaviour_mut().kademlia.bootstrap() {
            tracing::debug!(error = %err, "Kademlia bootstrap skipped: no known peers");
        }
    }
}

impl Actor for GossipActor {
    type Args = Self;
    type Error = Infallible;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Infallible> {
        sequencer_gossip_actor_metrics::init(ADMISSION_QUEUE_CAPACITY);
        Ok(args)
    }

    /// The swarm drive loop: swarm events, bootstrap redials and rebinds are handled inline; a
    /// mailbox signal (message or stop) is handed back to kameo.
    #[expect(
        clippy::integer_division_remainder_used,
        reason = "Generated by select! macro, can't be easily rewritten to avoid this lint"
    )]
    async fn next(
        &mut self,
        actor_ref: WeakActorRef<Self>,
        mailbox_rx: &mut MailboxReceiver<Self>,
    ) -> Result<Option<Signal<Self>>, Infallible> {
        loop {
            let next_bootstrap_dial = self.next_bootstrap_dial();
            let rebind_at = self.listener.bind_at();
            select! {
                signal = mailbox_rx.recv() => return Ok(signal),
                () = sleep_until(next_bootstrap_dial) => self.dial_bootstrap_peers(),
                () = sleep_until(rebind_at) => self.rebind_listener(),
                event = self.swarm_mut().select_next_some() => self.on_swarm_event(event, &actor_ref),
            }
        }
    }

    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<(), Infallible> {
        // Free the sockets eagerly: kameo reports the actor as stopped before
        // the struct itself is dropped, and an observer of that shutdown must
        // be able to e.g. rebind the listen address immediately.
        drop(self.swarm.take());
        self.connected.clear();
        self.record_peer_counts();
        Ok(())
    }
}

impl Message<AdmissionVerdict> for GossipActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: AdmissionVerdict,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.on_admission_verdict(msg);
    }
}

impl Message<GetConnectedPeers> for GossipActor {
    type Reply = Vec<Ed25519PublicKey>;

    async fn handle(
        &mut self,
        GetConnectedPeers: GetConnectedPeers,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.connected_pubkeys()
    }
}

impl Message<Approval> for GossipActor {
    type Reply = ();

    /// Publish this node's own slash approval to the mesh.
    async fn handle(
        &mut self,
        msg: Approval,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.publish_approval(msg);
    }
}

impl Message<PublishConfig> for GossipActor {
    type Reply = ();

    /// Publish this node's own channel-config draft or signature.
    async fn handle(
        &mut self,
        PublishConfig(message): PublishConfig,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.publish_config(message);
    }
}

impl Message<Publish> for GossipActor {
    type Reply = ();

    async fn handle(&mut self, msg: Publish, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        match msg {
            Publish::Transaction(tx) => self.publish_transaction(*tx),
            Publish::SystemApproval(signed) => self.publish_system_approval(signed),
        }
    }
}

impl Message<CheckPeers> for GossipActor {
    type Reply = ();

    async fn handle(
        &mut self,
        CheckPeers: CheckPeers,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.warn_if_isolated(Instant::now());
        self.record_peer_counts();
        self.rediscover_peers();
    }
}

impl Message<StakeConfigUpdate> for GossipActor {
    type Reply = ();

    async fn handle(
        &mut self,
        StakeConfigUpdate {
            accredited,
            staked,
            max_block_size,
            salt,
        }: StakeConfigUpdate,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.accredited_keys = Some(accredited);
        self.salt = Some(salt);
        self.staked_keys = Some(staked);
        self.max_block_size = max_block_size.unwrap_or(MAX_PUBLISHABLE_BLOCK_SIZE);
    }
}

impl Message<MempoolDropped> for GossipActor {
    type Reply = ();

    async fn handle(
        &mut self,
        MempoolDropped(hashes): MempoolDropped,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        for hash in &hashes {
            // A drop can overtake its own verdict: leaving `admitting` tells the verdict not to
            // mark it.
            self.admitting.remove(hash);
        }
        sequencer_gossip_actor_metrics::record_admission_queue_size(self.admitting.len());
        // nor publish one still queued, which would mark it seen
        self.pending_publish
            .retain(|tx| !hashes.contains(&tx.hash()));
        self.seen.forget(&hashes);
    }
}

impl Drop for WatchdogGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn dial_due_bootstrap_peers(bootstrap: &mut BootstrapPeers, swarm: &mut Swarm<GossipBehaviour>) {
    let now = Instant::now();
    while let Some(opts) = bootstrap.start_due_dial(now, |peer| swarm.is_connected(peer)) {
        let connection_id = opts.connection_id();
        if let Err(error) = swarm.dial(opts) {
            tracing::debug!(%connection_id, %error, "Failed to dial gossip bootstrap peer");
            on_bootstrap_dial_failed(bootstrap, connection_id, &error);
        }
    }
}

fn on_bootstrap_dial_failed(
    bootstrap: &mut BootstrapPeers,
    connection_id: ConnectionId,
    error: &DialError,
) {
    if let Some(addr) = bootstrap.on_dial_failed(connection_id, error, Instant::now()) {
        tracing::warn!(%addr, %error, "Gossip bootstrap peer still missing, redialing it");
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

/// A digest of the whole payload, so no other payload, decodable or not, can take a transaction's
/// id.
fn transaction_message_id(data: &[u8]) -> gossipsub::MessageId {
    gossipsub::MessageId::from(common::block::OwnHasher::hash(data).0.to_vec())
}

/// Gossipsub's own default id: publisher plus a fresh per-publish sequence number.
fn default_message_id(msg: &gossipsub::Message) -> gossipsub::MessageId {
    let mut id = msg.source.map(PeerId::to_base58).unwrap_or_default();
    id.push_str(&msg.sequence_number.unwrap_or_default().to_string());

    gossipsub::MessageId::from(id)
}

/// Derives the libp2p `PeerId` an Ed25519 public key produces.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "unused by the mesh until a later gossip task; exercised by the identity test"
    )
)]
pub(crate) fn peer_id_from_ed25519(
    pubkey: &[u8; 32],
) -> Result<PeerId, libp2p::identity::DecodingError> {
    libp2p::identity::ed25519::PublicKey::try_from_bytes(pubkey)
        .map(|key| libp2p::identity::PublicKey::from(key).to_peer_id())
}

/// The Ed25519 key an Ed25519 peer id carries inline, so an originator several
/// hops away needs no Identify exchange.
///
/// Only an identity-multihash peer id keeps that key readable; any other code
/// hashes it, and this returns `None`.
fn inlined_ed25519_key(peer_id: &PeerId) -> Option<[u8; 32]> {
    /// The identity multihash, which keeps the encoded key verbatim.
    const IDENTITY: u64 = 0;

    let multihash: &libp2p::multihash::Multihash<64> = peer_id.as_ref();
    if multihash.code() != IDENTITY {
        return None;
    }

    libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest())
        .ok()?
        .try_into_ed25519()
        .ok()
        .map(|key| key.to_bytes())
}

/// Warns operators periodically while the gossip actor is down.
///
/// If the actor stops for any reason other than a requested stop or kill,
/// this logs every few minutes that the node is running L1-only — the actor
/// is deliberately outside the service's failure aggregation, so nothing
/// else reports it.
#[must_use]
pub fn spawn_gossip_outage_watchdog(actor_ref: ActorRef<GossipActor>) -> WatchdogGuard {
    WatchdogGuard(tokio::spawn(async move {
        let stopped_cleanly = matches!(
            actor_ref.wait_for_shutdown_result().await,
            Ok(ActorStopReason::Normal | ActorStopReason::Killed)
        );
        if stopped_cleanly {
            return;
        }
        loop {
            tracing::error!(
                "Sequencer gossip network is down; continuing L1-only. \
                 Restart the node to restore p2p."
            );
            tokio::time::sleep(OUTAGE_WARN_INTERVAL).await;
        }
    }))
}

#[expect(
    clippy::integer_division_remainder_used,
    reason = "Generated by select! macro, can't be easily rewritten to avoid this lint"
)]
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "SwarmEvent is non_exhaustive; only startup listener events are handled here"
)]
async fn wait_for_listen_addr(swarm: &mut Swarm<GossipBehaviour>) -> Result<Multiaddr> {
    let deadline = tokio::time::sleep(LISTEN_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { address, .. } => return Ok(address),
                SwarmEvent::ListenerError { error, .. } => {
                    anyhow::bail!("Gossip listener error during startup: {error}");
                }
                SwarmEvent::ListenerClosed { reason, .. } => {
                    anyhow::bail!("Gossip listener closed during startup: {reason:?}");
                }
                _ => {}
            },
            () = &mut deadline => {
                anyhow::bail!("Timed out waiting for gossip listen address");
            }
        }
    }
}
