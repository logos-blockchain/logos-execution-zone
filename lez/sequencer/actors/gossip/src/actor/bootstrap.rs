use std::time::{Duration, Instant};

use libp2p::{
    Multiaddr, PeerId,
    multiaddr::Protocol,
    swarm::{ConnectionId, DialError, dial_opts::DialOpts},
};
use rand::Rng as _;

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection that ends sooner counts as a failure.
const STABLE_AFTER: Duration = Duration::from_secs(60);
/// Dials in a row without an answer after which the listener's socket may be dead.
const SUSPECT_AFTER: u32 = 3;
const WARN_AFTER: u32 = 6;
/// Wait while Kademlia is already dialing the peer.
const BUSY_DELAY: Duration = Duration::from_secs(5);
/// Wait before retrying this node's own address, since a DNS name can change.
const SELF_DELAY: Duration = Duration::from_secs(600);

struct BootstrapPeer {
    addr: Multiaddr,
    configured_id: Option<PeerId>,
    /// Who last answered. Not required of the next dial, as the peer may return with a new key.
    learned_id: Option<PeerId>,
    dialing: Option<ConnectionId>,
    connected_since: Option<Instant>,
    failures: u32,
    failed_dials: u32,
    is_reported: bool,
    next_attempt: Instant,
}

impl BootstrapPeer {
    fn id(&self) -> Option<PeerId> {
        self.configured_id.or(self.learned_id)
    }

    fn fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.wait(now, jittered(backoff(self.failures)));
    }

    fn wait(&mut self, now: Instant, delay: Duration) {
        self.next_attempt = now.checked_add(delay).unwrap_or(now);
    }
}

pub struct BootstrapPeers(Vec<BootstrapPeer>);

impl BootstrapPeers {
    pub fn new(addrs: Vec<Multiaddr>, now: Instant) -> Self {
        Self(
            addrs
                .into_iter()
                .map(|addr| BootstrapPeer {
                    configured_id: embedded_peer_id(&addr),
                    addr,
                    learned_id: None,
                    dialing: None,
                    connected_since: None,
                    failures: 0,
                    failed_dials: 0,
                    is_reported: false,
                    next_attempt: now,
                })
                .collect(),
        )
    }

    pub const fn len(&self) -> usize {
        self.0.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn next_due(&self, is_connected: impl Fn(&PeerId) -> bool) -> Option<Instant> {
        self.0
            .iter()
            .filter(|peer| self.is_missing(peer, &is_connected))
            .map(|peer| peer.next_attempt)
            .min()
    }

    pub fn start_due_dial(
        &mut self,
        now: Instant,
        is_connected: impl Fn(&PeerId) -> bool,
    ) -> Option<DialOpts> {
        let index = self
            .0
            .iter()
            .position(|peer| peer.next_attempt <= now && self.is_missing(peer, &is_connected))?;
        let peer = self.0.get_mut(index)?;
        // Replacing the listener did not help, so its port may be the problem.
        let from_new_port = peer.failed_dials > SUSPECT_AFTER;
        let opts = if let Some(id) = peer.configured_id {
            let opts = DialOpts::peer_id(id).addresses(vec![peer.addr.clone()]);
            if from_new_port {
                opts.allocate_new_port().build()
            } else {
                opts.build()
            }
        } else {
            let opts = DialOpts::unknown_peer_id().address(peer.addr.clone());
            if from_new_port {
                opts.allocate_new_port().build()
            } else {
                opts.build()
            }
        };
        peer.dialing = Some(opts.connection_id());
        Some(opts)
    }

    pub fn on_connected(&mut self, connection_id: ConnectionId, peer_id: PeerId, now: Instant) {
        for peer in &mut self.0 {
            if peer.dialing == Some(connection_id) {
                peer.dialing = None;
                peer.learned_id = Some(peer_id);
            }
            if peer.id() == Some(peer_id) {
                peer.failed_dials = 0;
                peer.connected_since.get_or_insert(now);
            }
        }
    }

    pub fn is_unanswered(&self) -> bool {
        self.0.iter().any(|peer| peer.failed_dials >= SUSPECT_AFTER)
    }

    pub fn on_disconnected(&mut self, peer_id: PeerId, now: Instant) {
        for peer in &mut self.0 {
            if peer.id() != Some(peer_id) {
                continue;
            }
            let was_stable = peer
                .connected_since
                .take()
                .is_some_and(|since| now.saturating_duration_since(since) >= STABLE_AFTER);
            if was_stable {
                peer.failures = 0;
                peer.is_reported = false;
                peer.wait(now, jittered(MIN_BACKOFF));
            } else {
                peer.fail(now);
            }
        }
    }

    /// Returns the peer's address once it has been missing for long.
    pub fn on_dial_failed(
        &mut self,
        connection_id: ConnectionId,
        error: &DialError,
        now: Instant,
    ) -> Option<&Multiaddr> {
        let peer = self
            .0
            .iter_mut()
            .find(|peer| peer.dialing == Some(connection_id))?;
        peer.dialing = None;
        // The swarm answers `NoAddresses` for an address it listens on.
        if matches!(
            error,
            DialError::LocalPeerId { .. } | DialError::NoAddresses
        ) {
            peer.wait(now, SELF_DELAY);
            None
        } else if matches!(error, DialError::DialPeerConditionFalse(_)) {
            peer.wait(now, BUSY_DELAY);
            None
        } else {
            // A peer with another id still answered.
            if !matches!(error, DialError::WrongPeerId { .. }) {
                peer.failed_dials = peer.failed_dials.saturating_add(1);
            }
            peer.fail(now);
            let is_due = peer.failures >= WARN_AFTER && !peer.is_reported;
            peer.is_reported |= is_due;
            is_due.then_some(&peer.addr)
        }
    }

    fn is_missing(&self, peer: &BootstrapPeer, is_connected: impl Fn(&PeerId) -> bool) -> bool {
        if peer.dialing.is_some() {
            return false;
        }
        peer.id().is_none_or(|id| {
            !is_connected(&id)
                && !self
                    .0
                    .iter()
                    .any(|other| other.dialing.is_some() && other.id() == Some(id))
        })
    }
}

pub fn embedded_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(peer_id)) => Some(peer_id),
        _ => None,
    }
}

fn backoff(failures: u32) -> Duration {
    MIN_BACKOFF
        .saturating_mul(2_u32.saturating_pow(failures.saturating_sub(1)))
        .min(MAX_BACKOFF)
}

fn jittered(delay: Duration) -> Duration {
    rand::thread_rng().gen_range(delay.checked_div(2).unwrap_or(delay)..=delay)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "/ip4/192.0.2.1/udp/4040/quic-v1";
    const OTHER_HOST: &str = "/ip4/192.0.2.2/udp/4040/quic-v1";

    fn peers(addrs: &[&str], now: Instant) -> BootstrapPeers {
        BootstrapPeers::new(
            addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
            now,
        )
    }

    fn after(now: Instant, delay: Duration) -> Instant {
        now.checked_add(delay).unwrap()
    }

    fn dial(peers: &mut BootstrapPeers, now: Instant) -> Option<ConnectionId> {
        peers
            .start_due_dial(now, |_| false)
            .map(|opts| opts.connection_id())
    }

    #[test]
    fn a_connected_peer_is_never_redialed() {
        let now = Instant::now();
        let id = PeerId::random();
        for addr in [HOST.to_owned(), format!("{HOST}/p2p/{id}")] {
            let mut peers = peers(&[&addr], now);
            let connection = dial(&mut peers, now).unwrap();
            peers.on_connected(connection, id, now);

            assert_eq!(peers.next_due(|peer| *peer == id), None);
            let later = after(now, Duration::from_secs(3600));
            assert!(peers.start_due_dial(later, |peer| *peer == id).is_none());
        }
    }

    #[test]
    fn a_missing_peer_is_due_whoever_else_is_connected() {
        let now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let id = PeerId::random();
        let connection = dial(&mut peers, now).unwrap();
        peers.on_connected(connection, id, now);
        let lost_at = after(now, STABLE_AFTER);
        peers.on_disconnected(id, lost_at);

        let due = peers.next_due(|peer| *peer != id).unwrap();
        assert!(due <= after(lost_at, MIN_BACKOFF));
    }

    #[test]
    fn a_peer_that_accepts_then_closes_is_backed_off() {
        let mut now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let id = PeerId::random();
        for _ in 0..10 {
            let connection = dial(&mut peers, now).unwrap();
            peers.on_connected(connection, id, now);
            peers.on_disconnected(id, now);
            let due = peers.next_due(|_| false).unwrap();
            assert!(due > now && due <= after(now, MAX_BACKOFF));
            assert!(dial(&mut peers, now).is_none());
            now = after(now, MAX_BACKOFF);
        }
        peers.on_disconnected(id, now);
        assert!(peers.next_due(|_| false).unwrap() >= after(now, MAX_BACKOFF / 2));
    }

    #[test]
    fn an_address_is_dialed_once_at_a_time() {
        let now = Instant::now();
        let mut peers = peers(&[HOST], now);
        assert!(dial(&mut peers, now).is_some());
        assert!(dial(&mut peers, now).is_none());
        assert_eq!(peers.next_due(|_| false), None);
    }

    #[test]
    fn two_addresses_of_one_peer_are_dialed_one_at_a_time() {
        let now = Instant::now();
        let id = PeerId::random();
        let mut peers = peers(
            &[
                &format!("{HOST}/p2p/{id}"),
                &format!("{OTHER_HOST}/p2p/{id}"),
            ],
            now,
        );
        let first = dial(&mut peers, now).unwrap();
        assert!(dial(&mut peers, now).is_none());
        peers.on_dial_failed(first, &DialError::Aborted, now);
        assert!(dial(&mut peers, now).is_some());
    }

    #[test]
    fn a_new_identity_at_a_bare_address_replaces_the_old_one() {
        let now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let (old, new) = (PeerId::random(), PeerId::random());
        let connection = dial(&mut peers, now).unwrap();
        peers.on_connected(connection, old, now);
        peers.on_disconnected(old, now);

        let later = after(now, MAX_BACKOFF);
        let redial = dial(&mut peers, later).unwrap();
        peers.on_connected(redial, new, later);
        assert_eq!(peers.next_due(|peer| *peer == new), None);
    }

    #[test]
    fn only_dials_without_an_answer_put_the_socket_in_doubt() {
        let mut now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let wrong_id = DialError::WrongPeerId {
            obtained: PeerId::random(),
            address: HOST.parse().unwrap(),
        };
        for _ in 0..5 {
            let connection = dial(&mut peers, now).unwrap();
            peers.on_dial_failed(connection, &wrong_id, now);
            now = after(now, MAX_BACKOFF);
        }
        assert!(!peers.is_unanswered());
        for _ in 0..SUSPECT_AFTER {
            assert!(!peers.is_unanswered());
            let connection = dial(&mut peers, now).unwrap();
            peers.on_dial_failed(connection, &DialError::Aborted, now);
            now = after(now, MAX_BACKOFF);
        }
        assert!(peers.is_unanswered());
        let connection = dial(&mut peers, now).unwrap();
        peers.on_connected(connection, PeerId::random(), now);
        assert!(!peers.is_unanswered());
    }

    #[test]
    fn a_peer_missing_for_long_is_reported_once() {
        let mut now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let reports = (0..20)
            .filter(|_| {
                let connection = dial(&mut peers, now).unwrap();
                let is_reported = peers
                    .on_dial_failed(connection, &DialError::Aborted, now)
                    .is_some();
                now = after(now, MAX_BACKOFF);
                is_reported
            })
            .count();
        assert_eq!(reports, 1);
    }

    #[test]
    fn our_own_address_is_rarely_retried() {
        let now = Instant::now();
        let mut peers = peers(&[HOST], now);
        let connection = dial(&mut peers, now).unwrap();
        let local_id = DialError::LocalPeerId {
            address: HOST.parse().unwrap(),
        };
        peers.on_dial_failed(connection, &local_id, now);
        let later = after(now, SELF_DELAY);
        assert_eq!(peers.next_due(|_| false), Some(later));

        let redial = dial(&mut peers, later).unwrap();
        peers.on_dial_failed(redial, &DialError::NoAddresses, later);
        assert_eq!(peers.next_due(|_| false), Some(after(later, SELF_DELAY)));
        assert!(!peers.0[0].is_reported && peers.0[0].failed_dials == 0);
    }
}
