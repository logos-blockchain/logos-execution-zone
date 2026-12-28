//! Peers advertise all they listen on, even `127.0.0.1`.

use std::{
    collections::HashSet,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use anyhow::{Context as _, Result, ensure};
use libp2p::{
    Multiaddr, PeerId, Transport,
    core::transport::{Boxed, DialOpts, ListenerId, TransportError, TransportEvent},
    dns,
    identity::Keypair,
    multiaddr::Protocol,
    quic,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Loopback,
    Private,
    Public,
}

impl Scope {
    fn of(ip: IpAddr) -> Self {
        let is_private = match ip.to_canonical() {
            ip if ip.is_loopback() => return Self::Loopback,
            IpAddr::V4(ip) => {
                let [first, second, ..] = ip.octets();
                ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    // 100.64.0.0/10, carrier NAT and Tailscale.
                    || (first == 100 && (64..128).contains(&second))
            }
            IpAddr::V6(ip) => {
                ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_unspecified()
            }
        };
        if is_private {
            Self::Private
        } else {
            Self::Public
        }
    }
}

/// Non-public addresses to dial: the scopes of bootstrap peers and the exact IPs of other peers.
#[derive(Debug, Clone, Default)]
pub struct LocalScopes(Arc<Scopes>);

#[derive(Debug, Default)]
struct Scopes {
    loopback: AtomicBool,
    private: AtomicBool,
    ips: Mutex<HashSet<IpAddr>>,
}

impl LocalScopes {
    pub fn allow_scope_of(&self, addr: &Multiaddr) {
        match ip_of(addr).map(Scope::of) {
            Some(Scope::Loopback) => self.0.loopback.store(true, Ordering::Relaxed),
            Some(Scope::Private) => self.0.private.store(true, Ordering::Relaxed),
            Some(Scope::Public) | None => {}
        }
    }

    pub fn allow_ip(&self, ip: IpAddr) {
        if Scope::of(ip) != Scope::Public {
            self.ips().insert(ip.to_canonical());
        }
    }

    pub fn forget_ip(&self, ip: IpAddr) {
        self.ips().remove(&ip.to_canonical());
    }

    pub fn allows(&self, addr: &Multiaddr) -> bool {
        let Some(ip) = ip_of(addr) else {
            return true;
        };
        let is_open = match Scope::of(ip) {
            Scope::Loopback => self.0.loopback.load(Ordering::Relaxed),
            Scope::Private => self.0.private.load(Ordering::Relaxed),
            Scope::Public => true,
        };
        is_open || self.ips().contains(&ip.to_canonical())
    }

    fn ips(&self) -> MutexGuard<'_, HashSet<IpAddr>> {
        self.0.ips.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct FilteredTransport<T, F> {
    inner: T,
    allows: F,
}

impl<T, F> Transport for FilteredTransport<T, F>
where
    T: Transport + Unpin,
    F: Fn(&Multiaddr) -> bool + Unpin,
{
    type Dial = T::Dial;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Output = T::Output;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !(self.allows)(&addr) {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Refuses dials outside `scopes`, both before and after DNS resolution.
pub fn scoped_transport(
    keypair: &Keypair,
    bootstrap: &[Multiaddr],
    scopes: &LocalScopes,
) -> Result<Boxed<(PeerId, quic::Connection)>> {
    for addr in bootstrap {
        scopes.allow_scope_of(addr);
    }
    let names: Vec<Multiaddr> = bootstrap
        .iter()
        .filter(|addr| ip_of(addr).is_none())
        .cloned()
        .collect();
    // Resolving a name replaces only the host.
    let is_bootstrap = move |resolved: &Multiaddr| {
        names
            .iter()
            .any(|name| name.iter().skip(1).eq(resolved.iter().skip(1)))
    };

    let quic = quic::tokio::Transport::new(quic::Config::new(keypair)).map({
        let (scopes, is_bootstrap) = (scopes.clone(), is_bootstrap.clone());
        move |output, endpoint| {
            if endpoint.is_dialer() && is_bootstrap(endpoint.get_remote_address()) {
                scopes.allow_scope_of(endpoint.get_remote_address());
            }
            output
        }
    });
    let resolved_scopes = scopes.clone();
    let resolved = FilteredTransport {
        inner: quic,
        allows: move |addr: &Multiaddr| resolved_scopes.allows(addr) || is_bootstrap(addr),
    };
    let dns = dns::tokio::Transport::system(resolved)
        .context("Failed to set up DNS resolution for gossip")?;
    let scopes = scopes.clone();
    Ok(FilteredTransport {
        inner: dns,
        allows: move |addr: &Multiaddr| scopes.allows(addr),
    }
    .boxed())
}

pub fn ip_of(addr: &Multiaddr) -> Option<IpAddr> {
    let first = addr.iter().next()?;
    if let Protocol::Ip4(ip) = first {
        Some(ip.into())
    } else if let Protocol::Ip6(ip) = first {
        Some(ip.into())
    } else {
        None
    }
}

/// Whether to keep an address a peer advertises: a non-public one only if it connects from there.
pub fn is_reachable(addr: &Multiaddr, connected_from: Option<IpAddr>) -> bool {
    if !is_gossip_addr(addr) {
        return false;
    }
    let Some(ip) = ip_of(addr) else {
        // A name without a dot only means something on the peer's own network.
        return addr
            .iter()
            .next()
            .is_some_and(|host| host.to_string().contains('.'));
    };
    Scope::of(ip) == Scope::Public
        || connected_from.is_some_and(|from| from.to_canonical() == ip.to_canonical())
}

/// Validates the configured address and drops its `/p2p` part.
pub fn check_external_addr(mut addr: Multiaddr, local_peer_id: PeerId) -> Result<Multiaddr> {
    if let Some(Protocol::P2p(peer_id)) = addr.iter().last() {
        ensure!(
            peer_id == local_peer_id,
            "Gossip external address {addr} is of another peer, this node is {local_peer_id}"
        );
        addr.pop();
    }
    ensure!(
        is_gossip_addr(&addr) && ip_of(&addr).is_none_or(|ip| !ip.is_unspecified()),
        "Gossip external address {addr} must be a host other nodes can dial, a UDP port and \
         `quic-v1`, such as /ip4/203.0.113.7/udp/4040/quic-v1"
    );
    Ok(addr)
}

fn is_gossip_addr(addr: &Multiaddr) -> bool {
    let mut protocols = addr.iter();
    let has_host = matches!(
        protocols.next(),
        Some(
            Protocol::Ip4(_)
                | Protocol::Ip6(_)
                | Protocol::Dns(_)
                | Protocol::Dns4(_)
                | Protocol::Dns6(_)
        )
    );
    has_host
        && matches!(protocols.next(), Some(Protocol::Udp(1..)))
        && matches!(protocols.next(), Some(Protocol::QuicV1))
        && matches!(protocols.next(), None | Some(Protocol::P2p(_)))
        && protocols.next().is_none()
}

#[cfg(test)]
mod tests {
    use libp2p::core::{Endpoint, transport::PortUse};

    use super::*;

    fn quic(host: &str) -> Multiaddr {
        format!("{host}/udp/4040/quic-v1").parse().unwrap()
    }

    #[test]
    fn public_addresses_are_kept_whatever_the_connection() {
        for host in [
            "/ip4/65.21.205.58",
            "/ip6/2a01:4f9::1",
            "/dns4/seq.example.org",
        ] {
            assert!(is_reachable(&quic(host), None), "{host}");
        }
    }

    #[test]
    fn local_addresses_are_kept_only_from_a_peer_connected_from_them() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.18.0.1",
            "192.168.1.86",
            "169.254.0.1",
            "100.70.199.106",
        ] {
            let addr = quic(&format!("/ip4/{ip}"));
            assert!(!is_reachable(&addr, None), "{ip}");
            assert!(
                !is_reachable(&addr, Some("192.168.1.1".parse().unwrap())),
                "{ip}"
            );
            assert!(is_reachable(&addr, Some(ip.parse().unwrap())), "{ip}");
            let mapped = format!("::ffff:{ip}").parse().unwrap();
            assert!(is_reachable(&addr, Some(mapped)), "{ip} mapped");
        }
        for ip in ["::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"] {
            assert!(!is_reachable(&quic(&format!("/ip6/{ip}")), None), "{ip}");
        }
    }

    #[test]
    fn addresses_gossip_cannot_dial_are_dropped() {
        for addr in [
            "/dns/sequencer-1/udp/4040/quic-v1",
            "/ip4/65.21.205.58/tcp/4040",
            "/ip4/65.21.205.58/udp/0/quic-v1",
            "/ip4/65.21.205.58/udp/4040/quic-v1/p2p-circuit",
        ] {
            assert!(!is_reachable(&addr.parse().unwrap(), None), "{addr}");
        }
    }

    #[test]
    fn a_bootstrap_peer_opens_only_its_own_scope() {
        let scopes = LocalScopes::default();
        let (loopback, private) = (quic("/ip4/127.0.0.1"), quic("/ip4/172.18.0.1"));
        assert!(scopes.allows(&quic("/ip4/65.21.205.58")));
        assert!(scopes.allows(&quic("/dns/sequencer-1")));
        assert!(!scopes.allows(&loopback) && !scopes.allows(&private));

        scopes.allow_scope_of(&quic("/ip4/192.168.1.5"));
        assert!(!scopes.allows(&loopback) && scopes.allows(&private));
        scopes.allow_scope_of(&loopback);
        assert!(scopes.allows(&loopback));
    }

    #[test]
    fn a_peer_on_the_lan_opens_only_its_own_ip() {
        let scopes = LocalScopes::default();
        scopes.allow_scope_of(&quic("/ip4/65.21.205.58"));
        scopes.allow_ip("::ffff:192.168.1.22".parse().unwrap());
        assert!(scopes.allows(&quic("/ip4/192.168.1.22")));
        for ip in ["192.168.1.21", "172.17.0.1", "127.0.0.1"] {
            assert!(!scopes.allows(&quic(&format!("/ip4/{ip}"))), "{ip}");
        }
        scopes.forget_ip("192.168.1.22".parse().unwrap());
        assert!(!scopes.allows(&quic("/ip4/192.168.1.22")));
    }

    #[tokio::test]
    async fn a_name_that_resolves_outside_the_scopes_is_refused() {
        let keypair = Keypair::generate_ed25519();
        let bootstrap = [quic("/ip4/65.21.205.58")];
        let mut transport =
            scoped_transport(&keypair, &bootstrap, &LocalScopes::default()).unwrap();
        let opts = DialOpts {
            role: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        let refused = transport.dial(quic("/dns4/localhost"), opts).unwrap().await;
        let error = format!("{:?}", refused.err().unwrap());
        assert!(error.contains("MultiaddrNotSupported"), "{error}");
    }

    #[test]
    fn an_external_address_is_checked() {
        let local = PeerId::random();
        let addr = quic("/ip4/203.0.113.7");
        let with_id = |id| addr.clone().with(Protocol::P2p(id));
        assert_eq!(check_external_addr(addr.clone(), local).unwrap(), addr);
        assert_eq!(check_external_addr(with_id(local), local).unwrap(), addr);
        for bad in [
            with_id(PeerId::random()),
            quic("/ip4/0.0.0.0"),
            "/ip4/203.0.113.7/udp/0/quic-v1".parse().unwrap(),
            "/ip4/203.0.113.7/tcp/4040".parse().unwrap(),
        ] {
            assert!(check_external_addr(bad.clone(), local).is_err(), "{bad}");
        }
    }
}
