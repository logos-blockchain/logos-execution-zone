use std::time::{Duration, Instant};

use libp2p::{Multiaddr, core::transport::ListenerId, multiaddr::Protocol};

/// A closed listener holds its port for a few seconds.
const MIN_BIND_DELAY: Duration = Duration::from_millis(500);
const MAX_BIND_DELAY: Duration = Duration::from_secs(30);
/// Spaced out, since the network may be what is down.
const MIN_REPLACE_DELAY: Duration = Duration::from_secs(60);
const MAX_REPLACE_DELAY: Duration = Duration::from_secs(600);

pub struct Listener {
    addr: Multiaddr,
    id: Option<ListenerId>,
    bind_at: Option<Instant>,
    bind_delay: Duration,
    replace_after: Option<Instant>,
    replace_delay: Duration,
}

impl Listener {
    pub fn new(configured: &Multiaddr, bound: &Multiaddr, id: ListenerId) -> Self {
        Self {
            addr: with_bound_port(configured, bound),
            id: Some(id),
            bind_at: None,
            bind_delay: MIN_BIND_DELAY,
            replace_after: None,
            replace_delay: MIN_REPLACE_DELAY,
        }
    }

    pub const fn addr(&self) -> &Multiaddr {
        &self.addr
    }

    #[cfg(test)]
    pub const fn id(&self) -> Option<ListenerId> {
        self.id
    }

    pub const fn bind_at(&self) -> Option<Instant> {
        self.bind_at
    }

    pub const fn on_connected(&mut self) {
        self.replace_after = None;
        self.replace_delay = MIN_REPLACE_DELAY;
    }

    pub fn take_due(&mut self, now: Instant) -> Option<ListenerId> {
        let id = self.id?;
        if self.replace_after.is_some_and(|at| now < at) {
            return None;
        }
        self.replace_after = now.checked_add(self.replace_delay);
        self.replace_delay = self.replace_delay.saturating_mul(2).min(MAX_REPLACE_DELAY);
        Some(id)
    }

    pub fn on_closed(&mut self, id: ListenerId, now: Instant) {
        if self.id == Some(id) {
            self.id = None;
            self.bind_delay = MIN_BIND_DELAY;
            self.bind_at = now.checked_add(self.bind_delay);
        }
    }

    pub const fn on_bound(&mut self, id: ListenerId) {
        self.id = Some(id);
        self.bind_at = None;
    }

    /// Returns whether binding has failed for longer than a closed listener holds its port.
    pub fn on_bind_failed(&mut self, now: Instant) -> bool {
        self.bind_at = now.checked_add(self.bind_delay);
        let is_overdue = self.bind_delay == MAX_BIND_DELAY;
        self.bind_delay = self.bind_delay.saturating_mul(2).min(MAX_BIND_DELAY);
        is_overdue
    }
}

fn with_bound_port(configured: &Multiaddr, bound: &Multiaddr) -> Multiaddr {
    let port = bound.iter().find_map(|protocol| {
        if let Protocol::Udp(port) = protocol {
            Some(port)
        } else {
            None
        }
    });
    configured
        .iter()
        .map(|protocol| match (protocol, port) {
            (Protocol::Udp(0), Some(port)) => Protocol::Udp(port),
            (protocol, _) => protocol,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(id: ListenerId) -> Listener {
        Listener::new(
            &"/ip4/0.0.0.0/udp/0/quic-v1".parse().unwrap(),
            &"/ip4/127.0.0.1/udp/9140/quic-v1".parse().unwrap(),
            id,
        )
    }

    fn after(now: Instant, delay: Duration) -> Instant {
        now.checked_add(delay).unwrap()
    }

    #[test]
    fn it_is_bound_again_on_every_interface_and_the_same_port() {
        let listener = listener(ListenerId::next());
        assert_eq!(
            *listener.addr(),
            "/ip4/0.0.0.0/udp/9140/quic-v1".parse().unwrap()
        );
    }

    #[test]
    fn replacements_are_spaced_out_until_a_peer_connects() {
        let id = ListenerId::next();
        let mut listener = listener(id);
        let now = Instant::now();
        assert_eq!(listener.take_due(now), Some(id));
        assert_eq!(listener.take_due(now), None);
        let later = after(now, MIN_REPLACE_DELAY);
        assert_eq!(listener.take_due(later), Some(id));
        assert_eq!(listener.take_due(after(later, MIN_REPLACE_DELAY)), None);

        listener.on_connected();
        assert_eq!(listener.take_due(later), Some(id));
    }

    #[test]
    fn a_closed_listener_is_bound_again_with_a_growing_delay() {
        let id = ListenerId::next();
        let mut listener = listener(id);
        let now = Instant::now();
        listener.on_closed(ListenerId::next(), now);
        assert_eq!(listener.bind_at(), None);

        listener.on_closed(id, now);
        assert_eq!(listener.take_due(now), None);
        assert_eq!(listener.bind_at(), Some(after(now, MIN_BIND_DELAY)));
        assert!(!listener.on_bind_failed(now));
        for _ in 0..10 {
            listener.on_bind_failed(now);
        }
        assert!(listener.on_bind_failed(now));
        assert_eq!(listener.bind_at(), Some(after(now, MAX_BIND_DELAY)));

        listener.on_bound(ListenerId::next());
        assert_eq!(listener.bind_at(), None);
    }
}
