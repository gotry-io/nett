//! The prober's part of the key exchanges (design/mesh.md section 4.3): when each member is asked and
//! over which path, and where a pair starts once it has a key. [`crate::kex`] holds the messages and
//! each pair's state.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nett_core::id::NodeId;
use nett_trust::keys::X25519PublicKey;

use super::{CandidateMeta, Incoming, Outgoing, Peer, Prober, Together, Via, relay_probe};
use crate::dataplane::UdpPort;
use crate::event::Event;
use crate::kex::{Agreed, Exchange, KeyHeader, Pair, SETTLE, relayed};
use crate::key::{PresharedKey, PrivateKey};
use crate::path::{PathKind, Route, SILENT_AFTER};
use crate::probe::ProbeKey;

/// A member is heard while something authenticated came from it within this long: longer than the
/// probes of a pair without traffic are apart.
const HEARD_WITHIN: Duration = Duration::from_secs(60);
/// The exchange with a member that is heard fails once its requests have gone this long without a
/// response: several have by then, over every path.
const FAILING_AFTER: Duration = Duration::from_secs(30);

/// The key exchanges with one peer, and what decides how they go.
pub(super) struct Keying {
    exchange: Exchange,
    /// The endpoints requests went to since the last key, in the present round over the paths.
    tried: Vec<SocketAddr>,
    heard: Option<Instant>,
    /// The way the latest request went.
    sent: Option<(SocketAddr, Way)>,
    /// Where WireGuard has the peer, and the port of this machine it came in on; where the pair
    /// starts, until WireGuard shows it.
    endpoint: Option<(SocketAddr, UdpPort)>,
    /// When WireGuard last had a session with the peer.
    session_at: Option<Instant>,
    failing: bool,
}

impl Keying {
    pub(super) fn new(own: &PrivateKey, peer: &X25519PublicKey) -> Option<Self> {
        Some(Self {
            exchange: Exchange::new(own, peer)?,
            tried: Vec::new(),
            sent: None,
            heard: None,
            endpoint: None,
            session_at: None,
            failing: false,
        })
    }

    pub(super) fn set_decides(&mut self, decides: bool) {
        self.exchange.set_decides(decides);
    }

    pub(super) fn has_key(&self) -> bool {
        self.exchange.has_key()
    }

    pub(super) fn renew(&mut self) {
        self.exchange.renew();
    }

    pub(super) fn heard_since(&self, their_ms: u64) -> bool {
        self.exchange.heard_since(their_ms)
    }

    /// Where a peer whose path this machine follows is reached from the WireGuard port; `None` while
    /// nothing shows it or it came in on the obfuscated port.
    pub(super) fn followed(&self) -> Option<Option<SocketAddr>> {
        self.endpoint
            .map(|(to, port)| (port == UdpPort::WireGuard).then_some(to))
    }

    pub(super) fn view(&self) -> KeyView {
        KeyView {
            agreed_at: self.exchange.keyed_at(),
            failing_since: self
                .exchange
                .waiting_since()
                .filter(|_| self.failing)
                .map(|t| t + FAILING_AFTER),
        }
    }

    fn is_heard(&self, now: Instant) -> bool {
        self.heard
            .is_some_and(|t| now.saturating_duration_since(t) < HEARD_WITHIN)
    }

    fn tried(&self, endpoint: SocketAddr) -> bool {
        self.tried.contains(&endpoint)
    }
}

/// How a peer's key exchange appears in local status (design/status.md section 6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyView {
    /// When the key in use was agreed, or when this mesh took over the one WireGuard still had.
    pub agreed_at: Option<Instant>,
    /// Since when the exchange fails although the peer is heard.
    pub failing_since: Option<Instant>,
}

/// A key to give to the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreement {
    pub peer: NodeId,
    pub public_key: X25519PublicKey,
    pub key: PresharedKey,
    pub start: Option<Start>,
}

/// One end had no key before: the pair starts where the exchange went, and no session from before
/// lives at both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Start {
    /// This end asked, so the peer has the key already: this end starts the handshake.
    pub asked: bool,
    /// This end had a key: it was the peer that restarted.
    pub restarted: bool,
}

/// The way a key request takes from this machine.
#[derive(Clone)]
enum Way {
    Port(UdpPort),
    /// Through a transport's loopback port to the peer itself.
    Loopback,
    Relay(ProbeKey, Via),
}

impl Peer {
    /// Where the next key request goes: while the pair starts, from path to path; then on the path the
    /// pair is on, as this end decides it or as WireGuard shows it.
    fn key_way(&self, keying: &Keying) -> Option<(SocketAddr, Way)> {
        if keying.exchange.repeats() {
            return keying.sent.clone();
        }
        let index = match &self.paths {
            Some(paths) if keying.exchange.starting() => {
                paths.starting_path(|route| keying.tried(route.endpoint()))?
            }
            Some(paths) => paths.current_index(),
            None => {
                let followed = keying.endpoint.filter(|_| !keying.exchange.starting());
                match followed {
                    Some((to, port)) => {
                        let known = self.routes.iter().position(|(r, _)| r.endpoint() == to);
                        match known.filter(|_| port == UdpPort::WireGuard) {
                            Some(index) => index,
                            None => return Some((to, Way::Port(port))),
                        }
                    }
                    None => (0..self.routes.len())
                        .min_by_key(|&i| keying.tried(self.routes[i].0.endpoint()))?,
                }
            }
        };
        let (route, _) = self.routes.get(index)?;
        let way = match self.meta.get(index)? {
            CandidateMeta::Direct { loopback: true } => Way::Loopback,
            CandidateMeta::Direct { loopback: false } => Way::Port(UdpPort::WireGuard),
            CandidateMeta::Relay { key, via, .. } => Way::Relay(key.clone(), *via),
        };
        Some((route.endpoint(), way))
    }

    /// A direct address the peer was just heard from, authenticated, that no candidate of a two-ended
    /// pair has: inside a LAN, it is where the peer can be reached when another NAT sits inside the LAN
    /// (design/mesh.md section 6). Returns its candidate.
    pub(super) fn learn_lan(&mut self, from: SocketAddr, at: Instant) -> Option<usize> {
        let paths = self.paths.as_mut()?;
        let route = Route::Direct(from);
        let known = self.routes[..self.configured]
            .iter()
            .any(|(r, _)| *r == route);
        if known || !paths.role().together() || !crate::lan::is_lan(from.ip()) {
            return None;
        }
        let index = paths.learn_lan(from, at);
        self.put_direct(index, from, PathKind::Lan);
        Some(index)
    }

    /// Makes candidate `index` the direct path to `endpoint`, as the path layer did.
    pub(super) fn put_direct(&mut self, index: usize, endpoint: SocketAddr, kind: PathKind) {
        let entry = (Route::Direct(endpoint), kind);
        if index < self.routes.len() {
            self.routes[index] = entry;
        } else {
            self.routes.push(entry);
            self.meta.push(CandidateMeta::Direct { loopback: false });
        }
    }

    /// The candidate a key exchange with a peer seen at `endpoint` went over. A two-ended pair also
    /// starts on a direct path this end has no candidate for, as the other end goes there.
    fn exchanged_over(&mut self, endpoint: SocketAddr, at: Instant) -> Option<usize> {
        let known = self
            .routes
            .iter()
            .position(|(r, _)| r.endpoint() == endpoint);
        if known.is_some() || endpoint.ip().is_loopback() {
            return known;
        }
        if let Some(index) = self.learn_lan(endpoint, at) {
            return Some(index);
        }
        let paths = self.paths.as_mut().filter(|p| p.role().together())?;
        let index = paths.set_punched(endpoint);
        self.put_direct(index, endpoint, PathKind::Direct);
        Some(index)
    }
}

impl Prober {
    /// WireGuard still has a key for this peer from before the mesh started.
    pub fn resume_key(&mut self, peer: &NodeId, now: Instant) {
        if let Some(k) = self.keying(peer) {
            k.exchange.resume(now);
        }
    }

    fn keying(&mut self, peer: &NodeId) -> Option<&mut Keying> {
        self.peers.get_mut(peer)?.keying.as_mut()
    }

    pub fn has_key(&self, peer: &NodeId) -> bool {
        self.peers
            .get(peer)
            .and_then(|p| p.keying.as_ref())
            .is_some_and(Keying::has_key)
    }

    /// The peers this machine has a path to and no key with.
    pub fn without_key(&self) -> Vec<NodeId> {
        self.peers
            .iter()
            .filter(|(id, p)| p.linked && !self.has_key(id))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// What WireGuard shows of a peer, read by the engine.
    pub fn on_wireguard(
        &mut self,
        peer: &NodeId,
        endpoint: Option<SocketAddr>,
        port: UdpPort,
        session: bool,
        at: Instant,
    ) {
        if let Some(k) = self.keying(peer) {
            if let Some(endpoint) = endpoint {
                k.endpoint = Some((endpoint, port));
            }
            if session {
                k.session_at = Some(at);
            }
        }
    }

    /// Something authenticated came from the peer. One heard again after a silence is asked at once.
    pub(super) fn hear(&mut self, peer: &NodeId, at: Instant) {
        self.hear_anyone(at);
        if let Some(paths) = self.peers.get_mut(peer).and_then(|p| p.paths.as_mut()) {
            paths.on_heard(at);
        }
        if let Some(k) = self.keying(peer) {
            if !k.is_heard(at) {
                k.exchange.hurry();
            }
            k.heard = Some(at);
        }
    }

    /// Something authenticated came from a peer or a relay. The first after a silence of them all shows
    /// this machine's own network back or changed, and every pair may have a path again (section 7).
    pub(super) fn hear_anyone(&mut self, at: Instant) {
        if let Some(last) = self.heard.replace(at)
            && at.saturating_duration_since(last) >= SILENT_AFTER
        {
            for paths in self.peers.values_mut().filter_map(|p| p.paths.as_mut()) {
                paths.probe_now();
            }
        }
    }

    /// The keys agreed since the last call, for the data plane. They go in before what
    /// [`Prober::on_packet`] returned is sent: the peer handshakes with its key as soon as it has the
    /// response.
    pub fn take_agreed(&mut self) -> Vec<Agreement> {
        std::mem::take(&mut self.agreed)
    }

    /// The key request to send to a peer now, if one is due.
    pub(super) fn key_tick(&mut self, id: &NodeId, now: Instant, now_ms: u64) -> Option<Outgoing> {
        let peer = self.peers.get_mut(id).filter(|p| p.linked)?;
        let mut keying = peer.keying.take()?;
        let way = peer.key_way(&keying);
        let active = peer.active(now);
        let out = way.and_then(|(to, way)| {
            // Every path was tried: the next round over them begins
            let again = keying.tried(to);
            let pair = Pair {
                path: to,
                again,
                active,
                session: keying
                    .session_at
                    .is_some_and(|t| now.saturating_duration_since(t) < SETTLE),
                heard: keying.is_heard(now),
            };
            let data = keying.exchange.poll(now, now_ms, &pair)?;
            if again {
                keying.tried.clear();
            }
            keying.tried.push(to);
            keying.sent = Some((to, way.clone()));
            Some(match way {
                Way::Port(UdpPort::WireGuard) => Outgoing::WgPort { to, data },
                Way::Port(UdpPort::Obfs) => Outgoing::ObfsPort { to, data },
                Way::Loopback => Outgoing::Transport { to, data },
                Way::Relay(token, via) => relay_probe(via, to, relayed(&data, &token)),
            })
        });
        let waiting = keying.exchange.waiting_since();
        let failing = keying.is_heard(now)
            && waiting.is_some_and(|t| now.saturating_duration_since(t) >= FAILING_AFTER);
        if failing && !keying.failing {
            self.events.push(Event::KeyExchangeFailing {
                node_id: id.clone(),
            });
        }
        keying.failing = failing;
        peer.keying = Some(keying);
        out
    }

    /// A peer's key request: answered the way it came, once it authenticates and the desired state
    /// has a path to its sender.
    pub(super) fn on_key_request(
        &mut self,
        port: Incoming,
        from: SocketAddr,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        let Some(id) = self.key_sender(data) else {
            return vec![];
        };
        let Some(keying) = self.keying(&id) else {
            return vec![];
        };
        let restarted = keying.has_key();
        let Some((response, agreed)) = keying.exchange.on_request(data, at, now_ms) else {
            return vec![];
        };
        self.hear(&id, at);
        let udp = match port {
            Incoming::ObfsPort => UdpPort::Obfs,
            _ => UdpPort::WireGuard,
        };
        if let Some(agreed) = agreed {
            let start = Start {
                asked: false,
                restarted,
            };
            self.on_agreed(&id, agreed, (from, udp), start, at);
        }
        vec![match udp {
            UdpPort::Obfs => Outgoing::ObfsPort {
                to: from,
                data: response,
            },
            UdpPort::WireGuard => Outgoing::WgPort {
                to: from,
                data: response,
            },
        }]
    }

    /// The response to this machine's key request.
    pub(super) fn on_key_response(&mut self, data: &[u8], at: Instant) {
        let Some(id) = self.key_sender(data) else {
            return;
        };
        let Some(keying) = self.keying(&id) else {
            return;
        };
        let restarted = keying.has_key();
        let Some((agreed, path)) = keying.exchange.on_response(data, at) else {
            return;
        };
        self.hear(&id, at);
        let start = Start {
            asked: true,
            restarted,
        };
        self.on_agreed(&id, agreed, (path, UdpPort::WireGuard), start, at);
    }

    /// The member a key message names as its sender, if the desired state has a path to it.
    fn key_sender(&self, data: &[u8]) -> Option<NodeId> {
        let head = KeyHeader::peek(data)?;
        let id = self.by_key_id.get(&head.sender)?;
        self.peers.get(id)?.linked.then(|| id.clone())
    }

    /// Both ends have the key. When the pair starts, both take the path the exchange went over, and a
    /// two-ended recovery under way ends there.
    fn on_agreed(
        &mut self,
        id: &NodeId,
        agreed: Agreed,
        over: (SocketAddr, UdpPort),
        start: Start,
        at: Instant,
    ) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        if agreed.starts {
            let index = peer.exchanged_over(over.0, at);
            if let Some(paths) = peer.paths.as_mut() {
                paths.start_on(index.unwrap_or(paths.current_index()), at);
            }
            if let Some(together) = peer.together.as_mut() {
                *together = Together {
                    accepted_round: together.accepted_round,
                    ..Together::default()
                };
            }
        } else if let Some(paths) = peer.paths.as_mut() {
            paths.on_key(at);
        }
        if let Some(keying) = peer.keying.as_mut() {
            keying.tried.clear();
            if agreed.starts {
                keying.endpoint = Some(over);
            }
        }
        self.agreed.push(Agreement {
            peer: id.clone(),
            public_key: peer.public_key,
            key: agreed.key,
            start: agreed.starts.then_some(start),
        });
    }
}
