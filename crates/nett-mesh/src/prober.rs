//! Runtime state of probing and path selection (design/mesh.md sections 7 and 8): maintains candidate
//! paths for each peer, sends and receives probe messages, and produces the packets to send and the
//! switches to perform; when both sides are `dial-only`, coordinates a two-ended switchover (section
//! 8.4). It does not touch sockets or the data plane; [`crate::engine`] performs those, and tests can
//! drive it directly.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use nett_core::id::NodeId;
use nett_trust::admission::Member;
use nett_trust::keys::X25519PublicKey;

use crate::config::{Candidate, DeviceRelayDoc, PeerPathConfig, ProbeToken, Reachability};
use crate::event::Event;
use crate::kex::{KEY_REQUEST, KEY_RESPONSE};
use crate::key::PrivateKey;
use crate::path::{
    Action, BUSY_RATE, CandidateView, Chosen, LATE_HORIZON, OUTSTANDING_TTL, PathKind, PathStats,
    PeerPaths, RELAY_MONITOR_INTERVAL, Role, Route, SwitchReason, role,
};
use crate::probe::{
    self, DIRECT_PROBE, DIRECT_REPLY, KeyId, OuterProbe, OuterReply, PUNCH_ACK, PUNCH_PROPOSAL,
    ProbeKey, PunchMessage, RELAY_PROBE, RelayReport, RestartNotice, SWITCH_ACK, SWITCH_PROPOSAL,
    SwitchMessage, SwitchTarget, THROUGH_PROBE, THROUGH_REPLY, TRAFFIC_ANSWER, TRAFFIC_QUESTION,
    TUNNEL_PROBE_PORT, Through,
};
use crate::punch::{Observations, Punch, PunchEvent};
use crate::traffic::{self, Counts, Usage};

mod keying;

use self::keying::Keying;
pub use self::keying::{Agreement, KeyView};

/// Endpoints recorded as blocked at most; a machine has a few relays and public peers.
pub const MAX_BLOCKED: usize = 64;

/// Upper limit of the lookup table: fewer than 20 in-tunnel probes within 10 seconds for each peer with
/// traffic, plus probes of candidates and relays.
const MAX_OUTSTANDING: usize = 4096;
/// A path through a relay is measured by through probes while one came back through that relay
/// within this long; after that, from its segments again (ADR 0029).
pub(crate) const THROUGH_LAPSE: Duration = Duration::from_secs(30);
/// Window for judging whether there is traffic (design/mesh.md section 7).
pub const ACTIVE_WINDOW: Duration = Duration::from_secs(30);
/// Probing a peer's paths on request happens at most this often (design/status.md section 4.3).
pub const PROBE_REQUEST_INTERVAL: Duration = Duration::from_secs(1);
/// The traffic rate is measured over this window, from byte counts sampled at most once a
/// [`BYTE_SAMPLE_INTERVAL`].
const BUSY_WINDOW: Duration = Duration::from_secs(10);
const BYTE_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// Upper limit of the byte count samples kept per peer.
const MAX_BYTE_SAMPLES: usize = 16;
/// A peer's questions about the traffic's bytes are answered at most this often: each reads the
/// counts afresh.
const TRAFFIC_ANSWER_INTERVAL: Duration = Duration::from_millis(200);
/// Resend interval and count of switch proposals: if no confirmation arrives in about 2 seconds, the
/// decider switches as usual, and a later outage enters rotation (section 8.4).
const PROPOSAL_RETRY: Duration = Duration::from_millis(300);
const PROPOSAL_TRIES: u32 = 7;
/// Through the Hub (design/mesh.md section 8.4): the decider resends its proposal every second, 3 times,
/// and then rotates by time slot; the follower waits this long for a proposal before it rotates.
const HUB_PROPOSAL_RETRY: Duration = Duration::from_secs(1);
const HUB_PROPOSAL_TRIES: u32 = 3;
const HUB_WAIT: Duration = Duration::from_secs(4);
/// How long the follower waits after sending the confirmation before switching: the confirmation is sent
/// through the current session, and switching deletes that session.
const ACK_GRACE: Duration = Duration::from_millis(100);
/// Time slice of the rotation (section 8.4).
const ROTATION_SLOT_MS: u64 = 15_000;
/// Range of the random retry interval when the clock is not trusted.
const RANDOM_RETRY_MIN: Duration = Duration::from_secs(5);
const RANDOM_RETRY_MAX: Duration = Duration::from_secs(15);

/// Packets to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// Sent through `nett0` to the probe port on the peer's mesh address.
    Tunnel { to: SocketAddr, data: Vec<u8> },
    /// Sent from the mesh's own port to a TLS relay's loopback port, which the TLS transport
    /// carries to the relay (section 5.3).
    Transport { to: SocketAddr, data: Vec<u8> },
    /// Sent from the WireGuard port (section 7.1): direct probes, and probes of UDP relays.
    WgPort { to: SocketAddr, data: Vec<u8> },
    /// Sent wrapped from this machine's obfuscated port (design/obfuscation.md section 2): replies
    /// to what came in there.
    ObfsPort { to: SocketAddr, data: Vec<u8> },
    /// Handed to nett-node, which relays it through the Hub to the peer's nett-node (section 8.4).
    Hub { peer: NodeId, data: Vec<u8> },
}

/// Where a received packet came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incoming {
    /// The probe port on the mesh address.
    Tunnel,
    /// The socket the mesh uses to send to TLS relays' loopback ports.
    Transport,
    /// The copy on the WireGuard port.
    WgPort,
    /// This machine's obfuscated port, opened by the userspace data plane (design/obfuscation.md
    /// section 2): handled as the WireGuard port, and answered through the port it came in on.
    ObfsPort,
}

/// How a peer's path selection state appears in local status (design/status.md section 6).
#[derive(Debug, Clone)]
pub struct PeerView {
    pub linked: bool,
    /// Role when path selection state exists; `None` means following through roaming (design/mesh.md section
    /// 8.3).
    pub role: Option<Role>,
    /// Candidate paths (including the punched direct path): the follower uses these to tell which path
    /// WireGuard's current endpoint is.
    pub routes: Vec<(Route, PathKind)>,
    /// Measurements of each candidate when path selection state exists, including the current path.
    pub candidates: Vec<CandidateView>,
    /// Measurement of in-tunnel probes on the current path when path selection state exists.
    pub tunnel: Option<TunnelView>,
    pub key: KeyView,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TunnelView {
    pub rtt_ms: Option<f64>,
    pub loss: Option<f64>,
    pub jitter_ms: f64,
}

/// The switch to perform on the data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub peer: NodeId,
    pub public_key: X25519PublicKey,
    pub to: Route,
    pub rehandshake: bool,
    pub reason: SwitchReason,
}

enum CandidateMeta {
    /// `loopback`: the candidate is the peer's obfuscated port, reached through the obfuscated
    /// transport's loopback port (design/obfuscation.md section 2); probes go there and their replies
    /// come back through it.
    Direct { loopback: bool },
    /// `via`: how the relay is reached; only a measurement over its UDP relay port counts as this
    /// machine's UDP measurement to the relay.
    Relay {
        relay: KeyId,
        key: ProbeKey,
        via: Via,
    },
}

/// How a relay candidate is reached: its UDP relay port from the WireGuard port, or through a
/// transport's loopback port, obfuscated UDP (design/obfuscation.md section 2) or TLS (design/mesh.md
/// section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    Udp,
    Obfs,
    Quic,
    Tls,
}

impl Via {
    /// Probes and the tunnel go to the transport's loopback port, and replies come back through it.
    fn loopback(self) -> bool {
        self != Via::Udp
    }
}

struct Peer {
    /// The desired state has a path to it (the site description has a `link` for this pair).
    linked: bool,
    public_key: X25519PublicKey,
    mesh_addrs: [IpAddr; 2],
    /// `None` when its public key is of small order: there is no key to agree on with it.
    keying: Option<Keying>,
    direct_key: Option<ProbeKey>,
    /// Key of the switch messages relayed through the Hub.
    switch_key: Option<ProbeKey>,
    /// The first `configured` come from the desired state, followed by punched direct paths.
    routes: Vec<(Route, PathKind)>,
    meta: Vec<CandidateMeta>,
    configured: usize,
    /// The paths the user chose for this pair (section 8.6).
    chosen: Option<Chosen>,
    /// Only the decider, and both ends when both sides are `dial-only`, have path selection state.
    paths: Option<PeerPaths>,
    /// State of the two-ended switchover when both sides are `dial-only`.
    together: Option<Together>,
    /// Hole punching state when both sides are `dial-only` and hole punching candidates are configured
    /// (design/mesh.md section 6.1).
    punch: Option<Punch>,
    reports: HashMap<KeyId, (Duration, f64)>,
    /// The through probes that came back through each relay (ADR 0029).
    through: HashMap<KeyId, ThroughReplies>,
    /// The send time of the latest direct probe received from the peer (design/mesh.md section 6).
    latest_probe_ms: u64,
    /// When the paths to it were last probed on request (design/status.md section 4.3).
    probed_on_request: Option<Instant>,
    /// When the peer's mesh started, by its clock, from its latest restart notice handled
    /// (design/mesh.md section 8.4).
    heard_restart: Option<u64>,
    /// When the pair's users last sent something, as `usage` finds it (section 7).
    last_activity: Option<Instant>,
    usage: Usage,
    /// WireGuard's byte count for this peer (received and sent), sampled for the traffic rate.
    bytes: VecDeque<(Instant, u64)>,
    /// The same counts as last read, and when (section 7).
    counts: Option<(Instant, Counts)>,
    /// When its latest question about the traffic's bytes was answered.
    traffic_answered: Option<Instant>,
}

/// The through replies from a peer through one relay.
#[derive(Debug, Clone, Copy)]
struct ThroughReplies {
    latest: Instant,
    /// When the first through probe since then left.
    asked: Option<Instant>,
}

impl ThroughReplies {
    /// None came back for [`THROUGH_LAPSE`] although some were due: an idle pair sends none for
    /// longer than that.
    fn lapsed(&self, now: Instant) -> bool {
        let since = |t: Instant| now.saturating_duration_since(t);
        since(self.latest) >= THROUGH_LAPSE
            && self.asked.is_some_and(|t| since(t) >= OUTSTANDING_TTL)
    }
}

impl Peer {
    /// The pair's users sent something within [`ACTIVE_WINDOW`].
    fn active(&self, now: Instant) -> bool {
        self.last_activity
            .is_some_and(|t| now.saturating_duration_since(t) < ACTIVE_WINDOW)
    }
}

/// Two-ended switchover (design/mesh.md section 8.4).
#[derive(Debug, Clone, Default)]
struct Together {
    /// Decider: the proposal awaiting confirmation.
    proposal: Option<Proposal>,
    /// Follower: the proposal round most recently accepted; earlier rounds are dropped directly.
    accepted_round: u32,
    /// Follower: the switch that has been confirmed and is waiting to be executed (target candidate,
    /// execution time).
    accepted: Option<(usize, Instant)>,
    /// The current path is broken and rotation is in progress.
    rotation: Option<Rotation>,
    /// Follower: the current path is broken and the Hub is up; until then it waits for the decider's
    /// proposal through the Hub before it rotates.
    hub_wait: Option<Instant>,
}

impl Together {
    /// The same switchover for a changed candidate list (design/mesh.md section 8.4), in which
    /// `moved` finds a candidate again: what the two ends have proposed or confirmed goes on while
    /// its target remains, for the other end carries out its half. A recovery goes on while the pair
    /// stays on its path (`stays`); a pair that starts over begins without one.
    fn reconfigured(&self, stays: bool, moved: impl Fn(usize) -> Option<usize>) -> Self {
        Self {
            proposal: self.proposal.as_ref().and_then(|p| {
                let index = moved(p.index)?;
                Some(Proposal { index, ..p.clone() })
            }),
            accepted_round: self.accepted_round,
            accepted: self
                .accepted
                .and_then(|(index, due)| Some((moved(index)?, due))),
            rotation: self.rotation.clone().filter(|_| stays),
            hub_wait: self.hub_wait.filter(|_| stays),
        }
    }

    /// The choice of a better path waits while the two ends are settling one.
    fn holds(&self) -> bool {
        self.proposal.is_some() || self.rotation.is_some() || self.hub_wait.is_some()
    }
}

#[derive(Debug, Clone)]
struct Proposal {
    round: u32,
    target: SwitchTarget,
    index: usize,
    reason: SwitchReason,
    next_send: Instant,
    sent: u32,
    /// Sent through the Hub because the current path is broken; otherwise through the tunnel.
    via_hub: bool,
}

#[derive(Debug, Clone, Default)]
struct Rotation {
    /// Clock trusted: the time slice in which the most recent re-handshake took place.
    slot: Option<u64>,
    /// Clock not trusted: the time of the next random retry.
    next_random: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    Tunnel {
        local: u32,
    },
    Candidate {
        index: usize,
        local: u32,
    },
    /// The through probe sent with a candidate probe of a relay path (ADR 0029).
    Through {
        index: usize,
        local: u32,
        relay: KeyId,
    },
    /// A probe of a relay outside path selection: over UDP it measures the relay for the peer, over TLS it
    /// keeps the standby connection authenticated, or authenticates a new connection.
    Monitor {
        relay: KeyId,
        via: Via,
    },
    /// Hole punching probe.
    Punch,
}

pub struct Prober {
    own_key_id: KeyId,
    peers: BTreeMap<NodeId, Peer>,
    by_mesh_addr: HashMap<IpAddr, NodeId>,
    /// When something authenticated last came from any peer or relay.
    heard: Option<Instant>,
    by_key_id: HashMap<KeyId, NodeId>,
    /// Sequence number on the wire -> which probe of which peer. Each state machine's sequence numbers are
    /// independent, and here they are mapped to globally unique sequence numbers.
    outstanding: HashMap<u32, (NodeId, Pending, Instant)>,
    wire_seq: u32,
    /// This machine's measurements to each relay, carried to the peer with in-tunnel replies.
    relay_stats: HashMap<KeyId, PathStats>,
    /// Relays probed outside path selection: (number, over TLS) -> (address, token, last probe). Over UDP
    /// the follower measures each relay, for the peer to estimate the other leg of the relay path; over TLS
    /// the follower of a pair of `dial-only` members keeps its standby connection authenticated, since it
    /// may have to move there together with the decider (design/mesh.md sections 5.3 and 8.4).
    monitored: HashMap<(KeyId, Via), (SocketAddr, ProbeKey, Option<Instant>)>,
    /// Endpoints whose plain UDP was lost while obfuscated UDP took over (design/obfuscation.md section
    /// 5): every peer's plain candidates to them stay unused. Kept in the state directory by the caller.
    blocked: BTreeSet<SocketAddr>,
    /// The blocked endpoints changed since the caller last took them.
    blocked_changed: bool,
    /// The round of the most recent switch proposal.
    round: u32,
    /// The switch to perform after a confirmation is received, handed out at the next [`Prober::tick`].
    ready: Vec<Switch>,
    /// The local clock error is within 2 seconds: rotation uses time slices; otherwise random intervals
    /// (section 8.4).
    clock_trusted: bool,
    /// nett-node reports its Hub session up: switch proposals can go through the Hub (section 8.4).
    hub: bool,
    /// The mapped address that `public` nodes report to this machine (design/mesh.md section 6.1).
    observations: Observations,
    /// The keys agreed since the caller last took them.
    agreed: Vec<Agreement>,
    /// Events to be reported by the caller.
    events: Vec<Event>,
    /// The transports' loopback ports whose packets the data plane drops before WireGuard
    /// (design/mesh.md section 5.3): a probe that asks this machine to answer for a path is not
    /// answered from them either, so a probe works where the tunnel does.
    guarded: BTreeSet<u16>,
}

/// A probe of a relay. Over UDP it leaves from the WireGuard port, so it measures the addresses the
/// tunnel through that relay uses: a network that treats WireGuard's port differently from other
/// ports (a NAT mapping, a firewall or a block keyed on the port) shows in the measurement (design/mesh.md
/// section 7.1). Over a transport it goes through the transport's loopback port, as the tunnel does.
fn relay_probe(via: Via, to: SocketAddr, data: Vec<u8>) -> Outgoing {
    if via.loopback() {
        Outgoing::Transport { to, data }
    } else {
        Outgoing::WgPort { to, data }
    }
}

/// The loopback ports of the transports, by what they reach.
#[derive(Debug, Clone, Copy)]
pub struct Loopbacks<'a> {
    /// Each TLS relay's ([`crate::config::DesiredMesh::tls_endpoints`]).
    pub tls: &'a BTreeMap<NodeId, SocketAddr>,
    /// Each QUIC relay's ([`crate::config::DesiredMesh::quic_endpoints`]).
    pub quic: &'a BTreeMap<NodeId, SocketAddr>,
    /// Each obfuscated relay's ([`crate::config::DesiredMesh::obfs_endpoints`]).
    pub obfs: &'a BTreeMap<NodeId, SocketAddr>,
    /// Each peer's obfuscated port's on kernel WireGuard
    /// ([`crate::config::DesiredMesh::peer_obfs_endpoints`]); `None` where the data plane wraps for
    /// them on the WireGuard socket and the candidate's address is the endpoint.
    pub peer_obfs: Option<&'a BTreeMap<SocketAddr, SocketAddr>>,
}

#[cfg(test)]
static NO_LOOPBACK: BTreeMap<NodeId, SocketAddr> = BTreeMap::new();

#[cfg(test)]
impl Loopbacks<'static> {
    /// No transport's loopback ports, and peers' obfuscated ports reached on the WireGuard socket.
    pub const NONE: Self = Self {
        tls: &NO_LOOPBACK,
        quic: &NO_LOOPBACK,
        obfs: &NO_LOOPBACK,
        peer_obfs: None,
    };
}

/// A candidate's endpoint in WireGuard and the information used for measurement. The endpoint of a TLS
/// or obfuscated candidate is its transport's loopback port, given by `loopbacks`; such a candidate
/// that was not assigned a port is not used.
fn routes(
    candidates: &[Candidate],
    loopbacks: Loopbacks<'_>,
) -> (Vec<(Route, PathKind)>, Vec<CandidateMeta>) {
    let plain = || CandidateMeta::Direct { loopback: false };
    candidates
        .iter()
        .filter_map(|c| match c {
            Candidate::Direct { endpoint } => {
                Some(((Route::Direct(*endpoint), PathKind::Direct), plain()))
            }
            Candidate::DirectObfs { endpoint, .. } => match loopbacks.peer_obfs {
                None => Some(((Route::Direct(*endpoint), PathKind::DirectObfs), plain())),
                Some(ports) => Some((
                    (Route::Direct(*ports.get(endpoint)?), PathKind::DirectObfs),
                    CandidateMeta::Direct { loopback: true },
                )),
            },
            Candidate::Lan { endpoint } => {
                Some(((Route::Direct(*endpoint), PathKind::Lan), plain()))
            }
            Candidate::Relay {
                relay,
                endpoint,
                token,
            } => Some(relay_route(relay, *endpoint, token, Via::Udp)),
            Candidate::RelayObfs { relay, token, .. } => Some(relay_route(
                relay,
                *loopbacks.obfs.get(relay)?,
                token,
                Via::Obfs,
            )),
            Candidate::RelayQuic { relay, token, .. } => Some(relay_route(
                relay,
                *loopbacks.quic.get(relay)?,
                token,
                Via::Quic,
            )),
            Candidate::RelayTls { relay, token, .. } => Some(relay_route(
                relay,
                *loopbacks.tls.get(relay)?,
                token,
                Via::Tls,
            )),
            // The address for hole punching is exchanged during hole punching, and becomes a candidate only after
            // the punch succeeds
            Candidate::Punch => None,
        })
        .unzip()
}

fn relay_route(
    relay: &NodeId,
    endpoint: SocketAddr,
    token: &ProbeToken,
    via: Via,
) -> ((Route, PathKind), CandidateMeta) {
    let id = KeyId::of(relay.as_str().as_bytes());
    let kind = match via {
        Via::Udp => PathKind::Relay,
        Via::Obfs => PathKind::RelayObfs,
        Via::Quic => PathKind::RelayQuic,
        Via::Tls => PathKind::RelayTls,
    };
    (
        (
            Route::Relay {
                relay: id,
                endpoint,
            },
            kind,
        ),
        CandidateMeta::Relay {
            relay: id,
            key: ProbeKey::from_token(&token.0),
            via,
        },
    )
}

impl Prober {
    /// The endpoints recorded as blocked, as saved in the state directory (design/obfuscation.md
    /// section 5); applied to every peer.
    pub fn set_blocked(&mut self, blocked: BTreeSet<SocketAddr>) {
        self.blocked = blocked;
        for paths in self.peers.values_mut().filter_map(|p| p.paths.as_mut()) {
            paths.set_blocked(&self.blocked);
        }
    }

    /// The blocked endpoints, once after each change, for the caller to save.
    pub fn take_blocked_change(&mut self) -> Option<&BTreeSet<SocketAddr>> {
        std::mem::take(&mut self.blocked_changed).then_some(&self.blocked)
    }

    fn block(&mut self, endpoint: SocketAddr) {
        if self.blocked.len() >= MAX_BLOCKED || !self.blocked.insert(endpoint) {
            return;
        }
        self.blocked_changed = true;
        tracing::warn!(%endpoint, "plain UDP to this endpoint is blocked; obfuscated UDP stays in use");
        for paths in self.peers.values_mut().filter_map(|p| p.paths.as_mut()) {
            paths.set_blocked(&self.blocked);
        }
    }

    pub fn new(own_public_key: &X25519PublicKey) -> Self {
        Self {
            own_key_id: KeyId::of(own_public_key.as_bytes()),
            peers: BTreeMap::new(),
            by_mesh_addr: HashMap::new(),
            heard: None,
            by_key_id: HashMap::new(),
            outstanding: HashMap::new(),
            wire_seq: 0,
            relay_stats: HashMap::new(),
            monitored: HashMap::new(),
            blocked: BTreeSet::new(),
            blocked_changed: false,
            round: 0,
            ready: Vec::new(),
            clock_trusted: false,
            hub: false,
            observations: Observations::default(),
            agreed: Vec::new(),
            events: Vec::new(),
            guarded: BTreeSet::new(),
        }
    }

    /// The transports' loopback ports the data plane guards now (design/mesh.md section 5.3).
    pub fn set_guarded(&mut self, ports: &[u16]) {
        self.guarded = ports.iter().copied().collect();
    }

    /// The notices that this machine restarted, through the Hub, to `peers` (design/mesh.md section
    /// 8.4).
    pub fn restart_notices<'a>(
        &self,
        peers: impl IntoIterator<Item = &'a NodeId>,
        started_ms: u64,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        let notice = RestartNotice { started_ms };
        peers
            .into_iter()
            .filter_map(|id| {
                let key = self.peers.get(id)?.switch_key.as_ref()?;
                Some(Outgoing::Hub {
                    peer: id.clone(),
                    data: notice.seal(now_ms, key).to_vec(),
                })
            })
            .collect()
    }

    /// The path the pair is on, as this machine decides it or last saw the peer.
    pub fn route(&self, peer: &NodeId) -> Option<Route> {
        let p = self.peers.get(peer)?;
        if let Some(paths) = &p.paths {
            return Some(paths.current());
        }
        let endpoint = self.endpoint(peer)?;
        let known = p.routes.iter().find(|(r, _)| r.endpoint() == endpoint);
        Some(known.map_or(Route::Direct(endpoint), |(r, _)| *r))
    }

    /// Takes the events to report.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// A peer is probing at high frequency the better path it just switched away from (design/mesh.md
    /// section 7), or is waiting for a re-handshake to complete (section 8.4).
    pub fn needs_fine_ticks(&self, now: Instant) -> bool {
        self.peers.values().any(|p| {
            p.paths
                .as_ref()
                .is_some_and(|paths| paths.needs_fine_ticks(now))
        })
    }

    /// A peer's deadline for waiting for confirmation after a re-handshake has arrived: the caller first
    /// reads WireGuard's handshake state, then advances.
    pub fn handshake_due(&self, now: Instant) -> bool {
        self.peers.values().any(|p| {
            p.paths
                .as_ref()
                .is_some_and(|paths| paths.handshake_due(now))
        })
    }

    /// A cookie reply arrived on the WireGuard port (read-only copy): handed to the peer whose current path
    /// is `from` and whose tunnel is not yet established (design/mesh.md section 8.4). The cookie reply
    /// itself cannot be verified; its only effect is to postpone one failure switch.
    fn on_cookie_reply(&mut self, from: SocketAddr, at: Instant) {
        for peer in self.peers.values_mut() {
            if let Some(paths) = peer.paths.as_mut()
                && paths.current().endpoint() == from
                && !paths.tunnel_established()
            {
                paths.on_cookie(at);
            }
        }
    }

    /// WireGuard reports that this peer has completed a handshake since it joined (or re-joined on a
    /// re-handshake).
    pub fn on_handshake(&mut self, id: &NodeId) {
        if let Some(paths) = self.peers.get_mut(id).and_then(|p| p.paths.as_mut()) {
            paths.on_handshake();
        }
    }

    /// Whether the local clock error is within 2 seconds (design/mesh.md section 8.4), updated periodically
    /// by the runtime.
    pub fn set_clock_trusted(&mut self, trusted: bool) {
        self.clock_trusted = trusted;
    }

    /// Updates from the admitted members and the candidate paths in the desired state. Peers whose candidate
    /// list has not changed keep their path selection state.
    pub fn update(
        &mut self,
        own_id: &NodeId,
        own_reach: Reachability,
        private_key: &PrivateKey,
        members: &BTreeMap<NodeId, Member>,
        paths: &BTreeMap<NodeId, PeerPathConfig>,
        loopbacks: Loopbacks<'_>,
    ) {
        let mut next = BTreeMap::new();
        self.monitored.clear();
        for (id, member) in members.iter().filter(|(id, _)| *id != own_id) {
            let config = paths.get(id);
            let candidates = config.map(|c| c.candidates.as_slice()).unwrap_or_default();
            let (mut routes, mut meta) = routes(candidates, loopbacks);
            let configured = routes.len();
            let role = config.and_then(|c| role(own_id, own_reach, id, c.reachability));
            let chosen = config.and_then(|c| c.choice.as_ref()).map(Chosen::of);
            let punch_wanted =
                role.is_some_and(Role::together) && candidates.contains(&Candidate::Punch);
            // The same member keeps what was learned about it; its path selection state is kept when
            // its candidates are unchanged, and reconfigured for the new ones otherwise, so the pair stays
            // on the path it uses (both ends of a two-ended pair stay together)
            let mut previous = self
                .peers
                .remove(id)
                .filter(|p| p.public_key == member.mesh_public_key);
            let unchanged = previous
                .as_ref()
                .is_some_and(|p| p.routes[..p.configured] == routes[..] && p.chosen == chosen);
            let before = previous
                .as_ref()
                .and_then(|p| p.paths.as_ref().map(|paths| (p, paths)))
                .filter(|(_, paths)| Some(paths.role()) == role);
            let fresh = before.is_none();
            let paths = match (before, role) {
                (Some((_, paths)), _) if unchanged => Some(paths.clone()),
                (Some((_, paths)), _) => paths.reconfigured(routes.clone(), chosen),
                (None, Some(role)) => PeerPaths::new(routes.clone(), role, chosen),
                (None, None) => None,
            };
            // The punched and learned direct paths the state kept come after the configured ones
            if let (Some((prev, _)), Some(next)) = (before, paths.as_ref())
                && next.candidate_count() > configured
            {
                for extra in &prev.routes[prev.configured..] {
                    routes.push(*extra);
                    meta.push(CandidateMeta::Direct { loopback: false });
                }
            }
            let together = match before {
                Some((prev, _)) if unchanged => prev.together.clone(),
                Some((prev, was)) => prev.together.as_ref().map(|t| {
                    let stays = paths
                        .as_ref()
                        .is_some_and(|now| now.current().endpoint() == was.current().endpoint());
                    t.reconfigured(stays, |index| {
                        let target = prev.routes.get(index)?;
                        routes.iter().position(|r| r == target)
                    })
                }),
                None => role.and_then(|r| r.together().then(Together::default)),
            };
            let punch = match before {
                Some((prev, _)) if punch_wanted => prev
                    .punch
                    .clone()
                    .or_else(|| Some(Punch::new(Instant::now()))),
                _ if punch_wanted => Some(Punch::new(Instant::now())),
                _ => None,
            };
            let mut paths = paths;
            if let Some(p) = paths.as_mut() {
                p.set_peer_relay(KeyId::of(id.as_str().as_bytes()));
                p.set_blocked(&self.blocked);
                if fresh {
                    p.start_unblocked();
                }
                if !unchanged && together.as_ref().is_some_and(Together::holds) {
                    p.set_hold(true);
                }
            }
            let mut keying = previous
                .as_mut()
                .and_then(|p| p.keying.take())
                .or_else(|| Keying::new(private_key, &member.mesh_public_key));
            if let Some(k) = keying.as_mut() {
                k.set_decides(matches!(role, Some(Role::Decide | Role::DecideTogether)));
            }
            let follows_together = role == Some(Role::FollowTogether);
            for (m, (route, _)) in meta.iter().zip(&routes) {
                let (CandidateMeta::Relay { relay, key, via }, Route::Relay { endpoint, .. }) =
                    (m, route)
                else {
                    continue;
                };
                // Over UDP the relay is measured for the peer; over TLS and QUIC a follower keeps
                // its standby connection; obfuscated UDP has no connection to keep
                match via {
                    Via::Udp => {}
                    Via::Tls | Via::Quic if follows_together => {}
                    Via::Tls | Via::Quic | Via::Obfs => continue,
                }
                self.monitored
                    .entry((*relay, *via))
                    .or_insert_with(|| (*endpoint, key.clone(), None));
            }
            next.insert(
                id.clone(),
                Peer {
                    linked: config.is_some(),
                    public_key: member.mesh_public_key,
                    mesh_addrs: [
                        IpAddr::V4(member.addresses.ipv4),
                        IpAddr::V6(member.addresses.ipv6),
                    ],
                    keying,
                    direct_key: ProbeKey::direct(private_key, &member.mesh_public_key),
                    switch_key: ProbeKey::path_switch(private_key, &member.mesh_public_key),
                    routes,
                    meta,
                    configured,
                    chosen,
                    paths,
                    together,
                    punch,
                    reports: previous
                        .as_ref()
                        .map(|p| p.reports.clone())
                        .unwrap_or_default(),
                    through: previous
                        .as_ref()
                        .map(|p| p.through.clone())
                        .unwrap_or_default(),
                    latest_probe_ms: previous.as_ref().map_or(0, |p| p.latest_probe_ms),
                    probed_on_request: previous.as_ref().and_then(|p| p.probed_on_request),
                    heard_restart: previous.as_ref().and_then(|p| p.heard_restart),
                    last_activity: previous.as_ref().and_then(|p| p.last_activity),
                    usage: previous
                        .as_ref()
                        .map(|p| p.usage.clone())
                        .unwrap_or_default(),
                    counts: previous.as_ref().and_then(|p| p.counts),
                    traffic_answered: previous.as_ref().and_then(|p| p.traffic_answered),
                    bytes: previous.map(|p| p.bytes).unwrap_or_default(),
                },
            );
        }
        self.peers = next;
        // A record ends once no candidate leads to its endpoint: that endpoint changed
        let recorded = self.blocked.len();
        self.blocked.retain(|endpoint| {
            self.peers
                .values()
                .filter_map(|p| p.paths.as_ref())
                .any(|p| p.leads_to_plain(endpoint))
        });
        self.blocked_changed |= self.blocked.len() != recorded;
        self.by_mesh_addr = self
            .peers
            .iter()
            .flat_map(|(id, p)| p.mesh_addrs.iter().map(move |a| (*a, id.clone())))
            .collect();
        self.by_key_id = self
            .peers
            .iter()
            .map(|(id, p)| (KeyId::of(p.public_key.as_bytes()), id.clone()))
            .collect();
    }

    /// Measures the relays of the devices linked with this `dial-only` machine too, after
    /// [`Prober::update`]: the probes tell each relay where the machine's WireGuard port is, and hold
    /// the NAT mapping the devices' traffic uses (design/devices.md section 7).
    pub fn monitor_device_relays(&mut self, relays: &[DeviceRelayDoc]) {
        for r in relays {
            self.monitored
                .entry((KeyId::of(r.relay.as_str().as_bytes()), Via::Udp))
                .or_insert_with(|| (r.endpoint, ProbeKey::from_token(&r.token.0), None));
        }
    }

    /// Endpoint of the current path: with path selection state it is taken from it; otherwise it is where
    /// the peer was last seen, and the first candidate before that (afterwards WireGuard's roaming
    /// follows).
    pub fn endpoint(&self, peer: &NodeId) -> Option<SocketAddr> {
        let p = self.peers.get(peer)?;
        if let Some(paths) = &p.paths {
            return Some(paths.current().endpoint());
        }
        match p.keying.as_ref().and_then(Keying::followed) {
            Some(followed) => followed,
            None => p.routes.first().map(|(r, _)| r.endpoint()),
        }
    }

    /// The intended endpoint, used to correct an endpoint changed by roaming (section 8.3). The side that
    /// follows through roaming returns `None`.
    pub fn desired_endpoint(&self, peer: &NodeId) -> Option<SocketAddr> {
        self.peers
            .get(peer)?
            .paths
            .as_ref()
            .map(|p| p.current().endpoint())
    }

    /// WireGuard's byte counts for this peer, which the engine has just read.
    pub(crate) fn on_counts(&mut self, peer: &NodeId, now: Instant, counts: Counts) {
        let Some(p) = self.peers.get_mut(peer) else {
            return;
        };
        p.counts = Some((now, counts));
        let total = counts.rx.saturating_add(counts.tx);
        // Added to WireGuard again, as at a new handshake, the peer counts from zero
        if p.bytes.back().is_some_and(|(_, last)| total < *last) {
            p.bytes.clear();
        }
        if p.bytes
            .back()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) < BYTE_SAMPLE_INTERVAL)
        {
            return;
        }
        p.bytes.push_back((now, total));
        while p.bytes.len() > MAX_BYTE_SAMPLES
            || p.bytes.front().is_some_and(|(at, _)| {
                now.saturating_duration_since(*at) > BUSY_WINDOW + BYTE_SAMPLE_INTERVAL
            })
        {
            p.bytes.pop_front();
        }
    }

    /// The in-tunnel packet needs the sender's byte counts as they are now: a question about the
    /// traffic from a member, or the answer awaited from it (design/mesh.md section 7). Reading them
    /// is work for the data plane, so no other packet causes it, however many a member sends.
    pub(crate) fn needs_counts(&self, from: SocketAddr, data: &[u8], at: Instant) -> bool {
        let Some(peer) = self
            .by_mesh_addr
            .get(&from.ip())
            .and_then(|id| self.peers.get(id))
        else {
            return false;
        };
        match data.first() {
            Some(&TRAFFIC_QUESTION) => {
                probe::decode_traffic_question(data).is_some()
                    && peer
                        .traffic_answered
                        .is_none_or(|t| at.saturating_duration_since(t) >= TRAFFIC_ANSWER_INTERVAL)
            }
            Some(&TRAFFIC_ANSWER) => probe::decode_traffic_answer(data).is_some_and(|(seq, _)| {
                peer.paths
                    .as_ref()
                    .is_some_and(|p| p.awaits_traffic_answer(seq))
            }),
            _ => false,
        }
    }

    /// The loss measured on the traffic with `peer`.
    #[cfg(test)]
    pub(crate) fn traffic_loss(&self, peer: &NodeId, now: Instant) -> Option<f64> {
        self.peers.get(peer)?.paths.as_ref()?.traffic_loss(now)
    }

    /// A regular reading of WireGuard's byte counts for this peer, which show whether the pair's
    /// users sent something since the one before (section 7).
    pub(crate) fn on_usage(&mut self, peer: &NodeId, now: Instant, counts: Counts, session: bool) {
        if let Some(p) = self.peers.get_mut(peer)
            && p.usage.read(counts, session)
        {
            p.last_activity = Some(now);
        }
    }

    /// Nothing has come from the peer for a while, and the pair looks for a path to it (design/mesh.md
    /// section 7).
    pub fn is_silent(&self, peer: &NodeId, now: Instant) -> bool {
        let paths = self.peers.get(peer).and_then(|p| p.paths.as_ref());
        paths.is_some_and(|p| p.silent(now))
    }

    #[cfg(test)]
    pub fn is_active(&self, peer: &NodeId, now: Instant) -> bool {
        self.peers.get(peer).is_some_and(|p| p.active(now))
    }

    /// The pair's users sent something.
    #[cfg(test)]
    pub fn mark_active(&mut self, peer: &NodeId, now: Instant) {
        if let Some(p) = self.peers.get_mut(peer) {
            p.last_activity = Some(now);
        }
    }

    /// WireGuard's received byte count for this peer changed: the peer's packets are still arriving
    /// (design/mesh.md section 8.2).
    pub fn on_receive(&mut self, peer: &NodeId, now: Instant) {
        self.hear(peer, now);
        if let Some(paths) = self.peers.get_mut(peer).and_then(|p| p.paths.as_mut()) {
            paths.on_receive(now);
        }
    }

    /// Path selection state of a peer (design/status.md section 6).
    pub fn peer_view(&self, peer: &NodeId, now: Instant) -> Option<PeerView> {
        let p = self.peers.get(peer)?;
        Some(PeerView {
            linked: p.linked,
            role: p.paths.as_ref().map(PeerPaths::role),
            routes: p.routes.clone(),
            candidates: p
                .paths
                .as_ref()
                .map(|paths| paths.candidate_views(now))
                .unwrap_or_default(),
            tunnel: p.paths.as_ref().map(|paths| {
                let t = paths.tunnel_stats();
                TunnelView {
                    rtt_ms: t.rtt_ms(),
                    loss: t.measured_loss(),
                    jitter_ms: t.jitter_ms(),
                }
            }),
            key: p.keying.as_ref().map(Keying::view).unwrap_or_default(),
        })
    }

    /// This machine's NAT type and mapped addresses (design/mesh.md section 6.1).
    /// Probes every path to `peer` at the next tick, outside the schedule (design/status.md section 4.3),
    /// at most once per [`PROBE_REQUEST_INTERVAL`]; returns how many paths, or `None` when no member has
    /// that node ID. A machine that follows by roaming probes none.
    pub fn probe_now(&mut self, peer: &NodeId, now: Instant) -> Option<usize> {
        let peer = self.peers.get_mut(peer)?;
        let Some(paths) = peer.paths.as_mut() else {
            return Some(0);
        };
        if peer
            .probed_on_request
            .is_none_or(|t| now.saturating_duration_since(t) >= PROBE_REQUEST_INTERVAL)
        {
            peer.probed_on_request = Some(now);
            paths.probe_now();
        }
        Some(paths.probe_count())
    }

    /// A probe of the TLS relay reached through the loopback port `listen`, outside the schedule: the
    /// TLS transport has a new connection there, which forwards nothing until a probe authenticates
    /// it (design/mesh.md section 5.3). The transport asks once per connection, and connects at most
    /// once a second. `None` when no candidate goes through that port.
    pub fn authenticate_tls(
        &mut self,
        listen: SocketAddr,
        now: Instant,
        now_ms: u64,
    ) -> Option<Outgoing> {
        let (owner, relay, key, via) = self.peers.iter().find_map(|(id, p)| {
            p.meta
                .iter()
                .zip(&p.routes)
                .find_map(|(m, (route, _))| match (m, route) {
                    (
                        CandidateMeta::Relay {
                            relay,
                            key,
                            via: via @ (Via::Tls | Via::Quic),
                        },
                        Route::Relay { endpoint, .. },
                    ) if *endpoint == listen => Some((id.clone(), *relay, key.clone(), *via)),
                    _ => None,
                })
        })?;
        let wire = self.remember(&owner, Pending::Monitor { relay, via }, now)?;
        let probe = OuterProbe {
            kind: RELAY_PROBE,
            key_id: self.own_key_id,
            seq: wire,
            sent_ms: now_ms,
        };
        Some(relay_probe(via, listen, probe.encode(&key).to_vec()))
    }

    pub fn own_nat(&self, now: Instant) -> crate::punch::OwnInfo {
        self.observations.own(now)
    }

    /// The desired state has a path to the peer.
    pub fn is_linked(&self, peer: &NodeId) -> bool {
        self.peers.get(peer).is_some_and(|p| p.linked)
    }

    pub fn peer_ids(&self) -> impl Iterator<Item = (&NodeId, &X25519PublicKey)> {
        self.peers.iter().map(|(id, p)| (id, &p.public_key))
    }

    fn next_wire_seq(&mut self) -> u32 {
        self.wire_seq = self.wire_seq.wrapping_add(1);
        self.wire_seq
    }

    fn remember(&mut self, peer: &NodeId, pending: Pending, now: Instant) -> Option<u32> {
        if self.outstanding.len() >= MAX_OUTSTANDING {
            return None;
        }
        let seq = self.next_wire_seq();
        self.outstanding.insert(seq, (peer.clone(), pending, now));
        Some(seq)
    }

    pub fn tick(&mut self, now: Instant, now_ms: u64) -> (Vec<Outgoing>, Vec<Switch>) {
        let (out, switches) = self.advance(now, now_ms);
        self.count_sent(&out);
        (out, switches)
    }

    /// WireGuard counts the mesh's own messages in the tunnel with the users' (section 7).
    fn count_sent(&mut self, out: &[Outgoing]) {
        for o in out {
            if let Outgoing::Tunnel { to, data } = o
                && let Some(id) = self.by_mesh_addr.get(&to.ip())
                && let Some(peer) = self.peers.get_mut(id)
            {
                peer.usage.sent(to.ip(), data.len());
            }
        }
    }

    fn advance(&mut self, now: Instant, now_ms: u64) -> (Vec<Outgoing>, Vec<Switch>) {
        let mut out = Vec::new();
        let mut switches = std::mem::take(&mut self.ready);

        // Expired lookup entries: relay measurements are recorded as lost, and the rest are decided by each
        // state machine itself
        let expired: Vec<u32> = self
            .outstanding
            .iter()
            .filter(|(_, (_, pending, at))| {
                let ttl = match pending {
                    Pending::Tunnel { .. } => LATE_HORIZON,
                    _ => OUTSTANDING_TTL,
                };
                now.saturating_duration_since(*at) >= ttl
            })
            .map(|(seq, _)| *seq)
            .collect();
        for seq in expired {
            if let Some((
                _,
                Pending::Monitor {
                    relay,
                    via: Via::Udp,
                },
                _,
            )) = self.outstanding.remove(&seq)
            {
                self.relay_stats.entry(relay).or_default().record_loss();
            }
        }

        let ids: Vec<NodeId> = self.peers.keys().cloned().collect();
        for id in &ids {
            out.extend(self.key_tick(id, now, now_ms));
        }
        for id in ids {
            // A switch both ends agreed on is carried out before this tick measures: what the tick
            // finds is then about the path the pair is on, and an outage of the path it just left
            // does not start a recovery of its own (section 8.4)
            let mut actions = self.coordinate(&id, now, now_ms);
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            // During rotation always probe the tunnel: a reply to this end's probe is a two-way confirmation
            let active =
                peer.active(now) || peer.together.as_ref().is_some_and(|t| t.rotation.is_some());
            let busy = busy(&peer.bytes);
            let keyed = peer.keying.as_ref().is_some_and(Keying::has_key);
            let Some(paths) = peer.paths.as_mut() else {
                continue;
            };
            paths.set_busy(busy);
            // Without a key there is no tunnel to propose through, and the exchange chooses where the
            // two ends start
            if !keyed {
                paths.set_hold(true);
            }
            actions.extend(paths.tick(now, active));
            // Asked only with counts read in this very moment: older ones miss the packets sent since
            if let Some((_, counts)) = peer.counts.filter(|(read, _)| *read == now)
                && carried(&peer.bytes, now) >= traffic::LEAST_BYTES
                && let Some(seq) = paths.ask_traffic(now, counts.tx)
            {
                out.push(Outgoing::Tunnel {
                    to: SocketAddr::new(peer.mesh_addrs[0], TUNNEL_PROBE_PORT),
                    data: probe::encode_traffic_question(seq).to_vec(),
                });
            }
            for action in actions {
                match action {
                    Action::TunnelProbe { seq } => {
                        let to = SocketAddr::new(self.peers[&id].mesh_addrs[0], TUNNEL_PROBE_PORT);
                        if let Some(wire) = self.remember(&id, Pending::Tunnel { local: seq }, now)
                        {
                            out.push(Outgoing::Tunnel {
                                to,
                                data: probe::encode_tunnel_probe(wire).to_vec(),
                            });
                        }
                    }
                    Action::CandidateProbe { index, route, seq } => {
                        let Some(wire) =
                            self.remember(&id, Pending::Candidate { index, local: seq }, now)
                        else {
                            continue;
                        };
                        let peer = &self.peers[&id];
                        match (&peer.meta[index], route) {
                            (CandidateMeta::Direct { loopback }, Route::Direct(to)) => {
                                if let Some(key) = &peer.direct_key {
                                    let probe = OuterProbe {
                                        kind: DIRECT_PROBE,
                                        key_id: self.own_key_id,
                                        seq: wire,
                                        sent_ms: now_ms,
                                    };
                                    let data = probe.encode(key).to_vec();
                                    out.push(if *loopback {
                                        Outgoing::Transport { to, data }
                                    } else {
                                        Outgoing::WgPort { to, data }
                                    });
                                }
                            }
                            (
                                CandidateMeta::Relay { relay, key, via },
                                Route::Relay { endpoint, .. },
                            ) => {
                                let probe = OuterProbe {
                                    kind: RELAY_PROBE,
                                    key_id: self.own_key_id,
                                    seq: wire,
                                    sent_ms: now_ms,
                                };
                                out.push(relay_probe(*via, endpoint, probe.encode(key).to_vec()));
                                // The same way, a probe the relay forwards to the peer: its reply
                                // measures the whole path (ADR 0029)
                                let (relay, key, via) = (*relay, key.clone(), *via);
                                let receiver = KeyId::of(peer.public_key.as_bytes());
                                let Some(direct) = peer.direct_key.clone() else {
                                    continue;
                                };
                                let Some(wire) = self.remember(
                                    &id,
                                    Pending::Through {
                                        index,
                                        local: seq,
                                        relay,
                                    },
                                    now,
                                ) else {
                                    continue;
                                };
                                if let Some(replies) = self
                                    .peers
                                    .get_mut(&id)
                                    .and_then(|p| p.through.get_mut(&relay))
                                {
                                    replies.asked.get_or_insert(now);
                                }
                                let through = Through {
                                    kind: THROUGH_PROBE,
                                    sender: self.own_key_id,
                                    seq: wire,
                                    sent_ms: now_ms,
                                    receiver,
                                };
                                out.push(relay_probe(
                                    via,
                                    endpoint,
                                    through.encode_probe(&direct, &key).to_vec(),
                                ));
                            }
                            _ => {}
                        }
                    }
                    Action::Switch {
                        to,
                        rehandshake,
                        reason,
                    } => {
                        // The peer answers on this path and not through the tunnel: it may have
                        // restarted and have no key, which a new exchange tells (section 4.3)
                        if reason == SwitchReason::SessionLost
                            && let Some(k) = self.peers.get_mut(&id).and_then(|p| p.keying.as_mut())
                        {
                            k.renew();
                        }
                        switches.push(Switch {
                            peer: id.clone(),
                            public_key: self.peers[&id].public_key,
                            to,
                            rehandshake,
                            reason,
                        });
                    }
                    Action::Propose { index, reason } => {
                        let round = self.next_round(now_ms);
                        if let Some(switch) = self.propose(&id, index, reason, round, now) {
                            switches.push(switch);
                        }
                    }
                    Action::Lost { since } => self.lost(&id, since, now, now_ms),
                }
            }
            if let Some(endpoint) = self
                .peers
                .get_mut(&id)
                .and_then(|p| p.paths.as_mut())
                .and_then(PeerPaths::take_newly_blocked)
            {
                self.block(endpoint);
            }
            // A new proposal is sent immediately; those already waiting are resent at intervals
            out.extend(self.send_proposal(&id, now, now_ms));
            out.extend(self.punch_tick(&id, now, now_ms));
        }

        // The follower also measures relays, for the peer to estimate the other leg of the relay path, and
        // keeps its TLS standby connections authenticated
        let due: Vec<(KeyId, Via)> = self
            .monitored
            .iter()
            .filter(|(_, (_, _, last))| {
                last.is_none_or(|t| now.saturating_duration_since(t) >= RELAY_MONITOR_INTERVAL)
            })
            .map(|(id, _)| *id)
            .collect();
        let any_peer = self.peers.keys().next().cloned();
        for (relay, via) in due {
            let Some(owner) = any_peer.clone() else { break };
            let Some(wire) = self.remember(&owner, Pending::Monitor { relay, via }, now) else {
                break;
            };
            if let Some((endpoint, key, last)) = self.monitored.get_mut(&(relay, via)) {
                *last = Some(now);
                let probe = OuterProbe {
                    kind: RELAY_PROBE,
                    key_id: self.own_key_id,
                    seq: wire,
                    sent_ms: now_ms,
                };
                out.push(relay_probe(via, *endpoint, probe.encode(key).to_vec()));
            }
        }
        (out, switches)
    }

    fn next_round(&mut self, now_ms: u64) -> u32 {
        // Use Unix seconds as the lower bound: rounds after a restart are also greater than those before it, so
        // the follower does not treat them as stale
        let secs = u32::try_from(now_ms / 1000).unwrap_or(u32::MAX);
        self.round = self.round.wrapping_add(1).max(secs);
        self.round
    }

    /// The decider is to switch to candidate `index`: when the target is a relay or a punched direct path,
    /// proposing begins; other direct paths are switched directly.
    fn propose(
        &mut self,
        id: &NodeId,
        index: usize,
        reason: SwitchReason,
        round: u32,
        now: Instant,
    ) -> Option<Switch> {
        let peer = self.peers.get_mut(id)?;
        let paths = peer.paths.as_mut()?;
        let together = peer.together.as_mut()?;
        let target = match peer.routes.get(index) {
            Some((Route::Relay { relay, .. }, _)) => Some(SwitchTarget::Relay(*relay)),
            Some((Route::Direct(_), _)) if paths.punched_index() == Some(index) => {
                Some(SwitchTarget::Punched)
            }
            Some((Route::Direct(_), PathKind::Lan)) => Some(SwitchTarget::Lan),
            _ => None,
        };
        match target {
            Some(target) => {
                together.proposal = Some(Proposal {
                    round,
                    target,
                    index,
                    reason,
                    next_send: now,
                    sent: 0,
                    via_hub: false,
                });
                None
            }
            None => {
                paths.set_hold(false);
                let action = paths.adopt(index, reason, now)?;
                switch_of(id, peer.public_key, action)
            }
        }
    }

    /// nett-node reports whether its Hub session is up (design/status.md section 4.2).
    pub fn set_hub(&mut self, up: bool) {
        self.hub = up;
    }

    /// Both sides `dial-only` and the current path is broken (section 8.4): with the Hub up, the decider
    /// proposes through it the relay that answered best since the failure was suspected (`since`), and the
    /// follower waits for that proposal; otherwise both rotate by time slot. A recovery already under way
    /// continues.
    fn lost(&mut self, id: &NodeId, since: Instant, now: Instant, now_ms: u64) {
        let round = self.next_round(now_ms);
        let hub = self.hub;
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        let (Some(paths), Some(together)) = (peer.paths.as_mut(), peer.together.as_mut()) else {
            return;
        };
        if together.rotation.is_some() || together.proposal.is_some() || together.hub_wait.is_some()
        {
            return;
        }
        if hub && peer.switch_key.is_some() {
            match paths.role() {
                Role::DecideTogether => {
                    if let Some(index) = paths.best_other_relay(since, now)
                        && let Some((Route::Relay { relay, .. }, _)) = peer.routes.get(index)
                    {
                        paths.set_hold(true);
                        together.proposal = Some(Proposal {
                            round,
                            target: SwitchTarget::Relay(*relay),
                            index,
                            reason: SwitchReason::Unreachable,
                            next_send: now,
                            sent: 0,
                            via_hub: true,
                        });
                        return;
                    }
                }
                Role::FollowTogether => {
                    paths.set_hold(true);
                    together.hub_wait = Some(now + HUB_WAIT);
                    return;
                }
                Role::Decide => {}
            }
        }
        self.start_rotation(id);
    }

    /// Sends (or resends) the proposal awaiting confirmation. Through the tunnel, when the resends are used
    /// up with still no confirmation, the decider switches as usual; through the Hub, it rotates by time
    /// slot (section 8.4).
    fn send_proposal(&mut self, id: &NodeId, now: Instant, now_ms: u64) -> Vec<Outgoing> {
        let Some(peer) = self.peers.get_mut(id) else {
            return vec![];
        };
        let to = SocketAddr::new(peer.mesh_addrs[0], TUNNEL_PROBE_PORT);
        let (Some(paths), Some(together)) = (peer.paths.as_mut(), peer.together.as_mut()) else {
            return vec![];
        };
        let Some(p) = together.proposal.as_mut() else {
            return vec![];
        };
        if now < p.next_send {
            return vec![];
        }
        if p.via_hub {
            let Some(key) = &peer.switch_key else {
                return vec![];
            };
            if p.sent >= HUB_PROPOSAL_TRIES {
                together.proposal = None;
                together.rotation = Some(Rotation::default());
                return vec![];
            }
            p.sent += 1;
            p.next_send = now + HUB_PROPOSAL_RETRY;
            let message = SwitchMessage {
                kind: SWITCH_PROPOSAL,
                round: p.round,
                target: p.target,
            };
            return vec![Outgoing::Hub {
                peer: id.clone(),
                data: message.seal(now_ms, key).to_vec(),
            }];
        }
        if p.sent >= PROPOSAL_TRIES {
            let (index, reason) = (p.index, p.reason);
            together.proposal = None;
            paths.set_hold(false);
            if let Some(switch) = paths
                .adopt(index, reason, now)
                .and_then(|a| switch_of(id, peer.public_key, a))
            {
                self.ready.push(switch);
            }
            return vec![];
        }
        p.sent += 1;
        p.next_send = now + PROPOSAL_RETRY;
        let message = SwitchMessage {
            kind: SWITCH_PROPOSAL,
            round: p.round,
            target: p.target,
        };
        vec![Outgoing::Tunnel {
            to,
            data: message.encode().to_vec(),
        }]
    }

    fn start_rotation(&mut self, id: &NodeId) {
        let Some(together) = self.peers.get_mut(id).and_then(|p| p.together.as_mut()) else {
            return;
        };
        if together.rotation.is_none() {
            together.proposal = None;
            together.accepted = None;
            together.rotation = Some(Rotation::default());
        }
    }

    /// Advancing the two-ended switchover: the follower executes the confirmed proposal; during rotation it
    /// re-handshakes by time slice (or random interval), and stops at the current relay once this end's
    /// in-tunnel probe gets a reply (section 8.4).
    fn coordinate(&mut self, id: &NodeId, now: Instant, now_ms: u64) -> Vec<Action> {
        let trusted = self.clock_trusted;
        let hub = self.hub;
        let Some(peer) = self.peers.get_mut(id) else {
            return vec![];
        };
        let (Some(paths), Some(together)) = (peer.paths.as_mut(), peer.together.as_mut()) else {
            return vec![];
        };
        if let Some((index, due)) = together.accepted
            && now >= due
        {
            together.accepted = None;
            together.rotation = None;
            together.hub_wait = None;
            paths.set_hold(false);
            return paths
                .adopt(index, SwitchReason::Proposed, now)
                .into_iter()
                .collect();
        }
        // The follower waits for the decider's proposal through the Hub, and rotates when none comes in
        // time or the Hub goes down
        if let Some(deadline) = together.hub_wait {
            if together.accepted.is_some() || (now < deadline && hub) {
                return vec![];
            }
            together.hub_wait = None;
            together.rotation = Some(Rotation::default());
        }
        let Some(rotation) = together.rotation.as_mut() else {
            return vec![];
        };
        // Already re-handshaked, and this end's in-tunnel probe got a reply: both directions work, stay on this
        // relay
        if (rotation.slot.is_some() || rotation.next_random.is_some()) && paths.tunnel_established()
        {
            together.rotation = None;
            paths.set_hold(false);
            return vec![];
        }
        paths.set_hold(true);
        let relays = paths.relays_in_order();
        if relays.is_empty() {
            return vec![];
        }
        let n = relays.len() as u64;
        let target = if trusted {
            let slot = now_ms / ROTATION_SLOT_MS;
            if rotation.slot == Some(slot) {
                return vec![];
            }
            rotation.slot = Some(slot);
            rotation.next_random = None;
            relays[usize::try_from(slot % n).unwrap_or(0)]
        } else {
            if rotation.next_random.is_some_and(|t| now < t) {
                return vec![];
            }
            rotation.slot = None;
            let span = RANDOM_RETRY_MAX - RANDOM_RETRY_MIN;
            let wait =
                RANDOM_RETRY_MIN + span.mul_f64(f64::from(random_u32()) / f64::from(u32::MAX));
            rotation.next_random = Some(now + wait);
            relays[usize::try_from(u64::from(random_u32()) % n).unwrap_or(0)]
        };
        paths
            .adopt(target, SwitchReason::Rotation, now)
            .into_iter()
            .collect()
    }

    /// Handles a received packet and returns the reply to send. Packets that fail authentication or have a
    /// bad format get no response at all.
    pub fn on_packet(
        &mut self,
        kind: Incoming,
        from: SocketAddr,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        let out = self.handle(kind, from, data, at, now_ms);
        if kind == Incoming::Tunnel
            && let Some(id) = self.by_mesh_addr.get(&from.ip())
            && let Some(peer) = self.peers.get_mut(id)
        {
            peer.usage.received(from.ip(), data.len());
        }
        self.count_sent(&out);
        out
    }

    fn handle(
        &mut self,
        kind: Incoming,
        from: SocketAddr,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        match (kind, data.first()) {
            // WireGuard does not read a guarded port, and key messages go there all the same: the
            // port is no longer idle once the pair starts on it
            (Incoming::WgPort | Incoming::ObfsPort, Some(&KEY_REQUEST)) => {
                return self.on_key_request(kind, from, data, at, now_ms);
            }
            (Incoming::WgPort | Incoming::ObfsPort | Incoming::Transport, Some(&KEY_RESPONSE)) => {
                self.on_key_response(data, at);
                return vec![];
            }
            _ => {}
        }
        if kind == Incoming::ObfsPort {
            return self
                .handle(Incoming::WgPort, from, data, at, now_ms)
                .into_iter()
                .map(|o| match o {
                    Outgoing::WgPort { to, data } => Outgoing::ObfsPort { to, data },
                    o => o,
                })
                .collect();
        }
        // WireGuard does not hear from a guarded port, so neither does a peer asking whether a path
        // through it works; replies to this machine's own probes still come back that way
        if kind == Incoming::WgPort
            && matches!(data.first(), Some(&DIRECT_PROBE | &THROUGH_PROBE))
            && from.ip().is_loopback()
            && self.guarded.contains(&from.port())
        {
            return Vec::new();
        }
        match (kind, data.first().copied()) {
            (Incoming::Tunnel, Some(probe::TUNNEL_PROBE)) => {
                // Reply only to probes from the mesh address of an admitted member; the source has already been
                // authenticated by WireGuard through AllowedIPs
                let (Some(seq), true) = (
                    probe::decode_tunnel_probe(data),
                    self.by_mesh_addr.contains_key(&from.ip()),
                ) else {
                    return vec![];
                };
                vec![Outgoing::Tunnel {
                    to: from,
                    data: probe::encode_tunnel_reply(seq, &self.relay_reports()),
                }]
            }
            (Incoming::Tunnel, Some(probe::TUNNEL_REPLY)) => {
                let Some((wire, reports)) = probe::decode_tunnel_reply(data) else {
                    return vec![];
                };
                let Some(sender) = self.by_mesh_addr.get(&from.ip()).cloned() else {
                    return vec![];
                };
                self.hear(&sender, at);
                if let Some(peer) = self.peers.get_mut(&sender) {
                    for r in reports {
                        let loss = f64::from(r.loss_permille) / 1000.0;
                        peer.reports
                            .insert(r.relay, (Duration::from_millis(u64::from(r.rtt_ms)), loss));
                        if let Some(paths) = peer.paths.as_mut() {
                            paths.on_relay_report(r.relay, loss, at);
                        }
                    }
                }
                if let Some((owner, Pending::Tunnel { local }, _)) = self.outstanding.remove(&wire)
                    && owner == sender
                    && let Some(paths) = self.peers.get_mut(&owner).and_then(|p| p.paths.as_mut())
                {
                    paths.on_tunnel_reply(local, at);
                }
                vec![]
            }
            // The engine read the counts for these two just now, or not at all when none are needed
            (Incoming::Tunnel, Some(TRAFFIC_QUESTION)) => {
                let (Some(seq), Some(peer)) = (
                    probe::decode_traffic_question(data),
                    self.by_mesh_addr
                        .get(&from.ip())
                        .and_then(|id| self.peers.get_mut(id)),
                ) else {
                    return vec![];
                };
                let Some((_, counts)) = peer.counts.filter(|(read, _)| *read == at) else {
                    return vec![];
                };
                peer.traffic_answered = Some(at);
                vec![Outgoing::Tunnel {
                    to: from,
                    data: probe::encode_traffic_answer(seq, counts).to_vec(),
                }]
            }
            (Incoming::Tunnel, Some(TRAFFIC_ANSWER)) => {
                if let Some((seq, theirs)) = probe::decode_traffic_answer(data)
                    && let Some(peer) = self
                        .by_mesh_addr
                        .get(&from.ip())
                        .and_then(|id| self.peers.get_mut(id))
                    && let Some((_, ours)) = peer.counts.filter(|(read, _)| *read == at)
                    && let Some(paths) = peer.paths.as_mut()
                {
                    paths.on_traffic_answer(seq, theirs, ours.rx, at);
                }
                vec![]
            }
            (Incoming::Tunnel, Some(PUNCH_PROPOSAL | PUNCH_ACK)) => {
                let Some(message) = PunchMessage::decode(data) else {
                    return vec![];
                };
                let Some(sender) = self.by_mesh_addr.get(&from.ip()).cloned() else {
                    return vec![];
                };
                self.on_punch_message(&sender, from, message, at)
            }
            (Incoming::Tunnel, Some(SWITCH_PROPOSAL | SWITCH_ACK)) => {
                let Some(message) = SwitchMessage::decode(data) else {
                    return vec![];
                };
                let Some(sender) = self.by_mesh_addr.get(&from.ip()).cloned() else {
                    return vec![];
                };
                self.on_switch_message(&sender, from, message, at)
            }
            (Incoming::WgPort, Some(DIRECT_PROBE)) => {
                let Some(head) = OuterProbe::peek(data) else {
                    return vec![];
                };
                let Some(id) = self.by_key_id.get(&head.key_id).cloned() else {
                    return vec![];
                };
                let Some(key) = self.peers[&id].direct_key.as_ref() else {
                    return vec![];
                };
                let Some(probe) = OuterProbe::verify(data, key, now_ms) else {
                    return vec![];
                };
                // Answered from any address once authenticated, as WireGuard on this port answers
                // authenticated handshakes from any address (hard rule 2)
                let reply = probe.reply(self.own_key_id, from).encode(key);
                self.hear(&id, at);
                if let Some(peer) = self.peers.get_mut(&id) {
                    // Only a probe sent later than every one before teaches anything, so one replayed
                    // from another address teaches nothing
                    let fresh = probe.sent_ms > peer.latest_probe_ms;
                    peer.latest_probe_ms = peer.latest_probe_ms.max(probe.sent_ms);
                    if let Some(paths) = peer.paths.as_mut() {
                        // During hole punching: the direction from the other side to this machine works
                        // (design/mesh.md section 6.1)
                        if let Some(punch) = peer.punch.as_mut() {
                            punch.on_probe_from(from, paths.role() == Role::FollowTogether);
                        }
                    }
                    // Where the peer can be reached when another NAT sits inside the LAN
                    // (design/mesh.md section 6)
                    if fresh {
                        peer.learn_lan(from, at);
                    }
                }
                vec![Outgoing::WgPort {
                    to: from,
                    data: reply.to_vec(),
                }]
            }
            (Incoming::WgPort, Some(THROUGH_PROBE)) => {
                self.on_through_probe(from, data, at, now_ms)
            }
            (Incoming::WgPort, Some(THROUGH_REPLY)) => {
                self.on_through_reply(data, at, now_ms);
                vec![]
            }
            (Incoming::WgPort, Some(probe::WG_COOKIE_REPLY))
                if data.len() == probe::WG_COOKIE_LEN =>
            {
                self.on_cookie_reply(from, at);
                vec![]
            }
            (Incoming::WgPort | Incoming::Transport, Some(DIRECT_REPLY)) => {
                let over_transport = kind == Incoming::Transport;
                let Some(key_id) = OuterReply::peek(data) else {
                    return vec![];
                };
                let Some(id) = self.by_key_id.get(&key_id).cloned() else {
                    return vec![];
                };
                let Some(reply) = self.peers[&id]
                    .direct_key
                    .as_ref()
                    .and_then(|k| OuterReply::verify(data, k))
                else {
                    return vec![];
                };
                let outstanding = self.outstanding.get(&reply.seq).cloned();
                if outstanding.is_some() {
                    self.hear(&id, at);
                }
                // A reply comes back the way its probe went: a candidate reached through the
                // obfuscated transport is answered through it, any other on the WireGuard port
                let loopback = |index: usize| {
                    matches!(
                        self.peers[&id].meta.get(index),
                        Some(CandidateMeta::Direct { loopback }) if *loopback == over_transport
                    )
                };
                match outstanding {
                    Some((owner, Pending::Candidate { index, local }, _))
                        if owner == id && loopback(index) =>
                    {
                        self.outstanding.remove(&reply.seq);
                        // The source the other side sees is the mapped address of this machine's
                        // WireGuard port (design/mesh.md section 6.1); through the transport it is
                        // the transport's socket
                        if !over_transport {
                            self.observations.record(from.ip(), reply.observed, at);
                        }
                        if let Some(paths) =
                            self.peers.get_mut(&owner).and_then(|p| p.paths.as_mut())
                        {
                            paths.on_candidate_reply(index, local, at, None);
                        }
                    }
                    Some((owner, Pending::Punch, _)) if owner == id && !over_transport => {
                        self.outstanding.remove(&reply.seq);
                        if let Some(punch) =
                            self.peers.get_mut(&owner).and_then(|p| p.punch.as_mut())
                        {
                            punch.on_reply_from(from, at);
                        }
                    }
                    _ => {}
                }
                vec![]
            }
            (Incoming::Transport, Some(probe::RELAY_REPLY)) => {
                self.on_relay_reply(data, at, true);
                vec![]
            }
            (Incoming::WgPort, Some(probe::RELAY_REPLY)) => {
                self.on_relay_reply(data, at, false);
                vec![]
            }
            _ => vec![],
        }
    }

    /// Switch proposals and confirmations (section 8.4). The source has already been authenticated by
    /// WireGuard through AllowedIPs; only messages from the other side's role in this pair are accepted,
    /// and stale rounds and relays not among the candidates are dropped directly.
    fn on_switch_message(
        &mut self,
        sender: &NodeId,
        from: SocketAddr,
        message: SwitchMessage,
        at: Instant,
    ) -> Vec<Outgoing> {
        self.on_switch(sender, message, at)
            .map(|ack| Outgoing::Tunnel {
                to: from,
                data: ack.encode().to_vec(),
            })
            .into_iter()
            .collect()
    }

    /// A switch proposal or confirmation relayed through the Hub (section 8.4): it must authenticate with
    /// the key only the two members can derive, and the confirmation goes back the same way.
    pub fn on_hub_message(
        &mut self,
        sender: &NodeId,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        let Some(key) = self.peers.get(sender).and_then(|p| p.switch_key.clone()) else {
            return vec![];
        };
        if let Some(notice) = RestartNotice::open(data, &key, now_ms) {
            // It had no key with this machine: asking it gives both one, on a path that works from
            // here (section 4.3). One whose key messages arrived since it started needs no asking,
            // and another key now would undo the handshake it is making with the first
            if let Some(peer) = self.peers.get_mut(sender)
                && peer.heard_restart != Some(notice.started_ms)
            {
                peer.heard_restart = Some(notice.started_ms);
                if let Some(k) = peer.keying.as_mut()
                    && !k.heard_since(notice.started_ms)
                {
                    k.renew();
                }
            }
            return vec![];
        }
        let Some(message) = SwitchMessage::open(data, &key, now_ms) else {
            return vec![];
        };
        self.on_switch(sender, message, at)
            .map(|ack| Outgoing::Hub {
                peer: sender.clone(),
                data: ack.seal(now_ms, &key).to_vec(),
            })
            .into_iter()
            .collect()
    }

    /// Handles a switch proposal or confirmation, wherever it came from; returns the confirmation to send
    /// back.
    fn on_switch(
        &mut self,
        sender: &NodeId,
        message: SwitchMessage,
        at: Instant,
    ) -> Option<SwitchMessage> {
        let peer = self.peers.get_mut(sender)?;
        let public_key = peer.public_key;
        let (Some(paths), Some(together)) = (peer.paths.as_mut(), peer.together.as_mut()) else {
            return None;
        };
        match (message.kind, paths.role()) {
            (SWITCH_PROPOSAL, Role::FollowTogether) => {
                let index = match message.target {
                    SwitchTarget::Relay(relay) => paths.relay_index(relay),
                    SwitchTarget::Punched => paths.punched_index(),
                    SwitchTarget::Lan => paths.lan_index(),
                }?;
                if message.round < together.accepted_round {
                    return None;
                }
                if message.round > together.accepted_round {
                    together.accepted_round = message.round;
                    together.accepted = Some((index, at + ACK_GRACE));
                }
                // A resend of the same round: the previous confirmation was lost, so confirm once more
                Some(SwitchMessage {
                    kind: SWITCH_ACK,
                    ..message
                })
            }
            (SWITCH_ACK, Role::DecideTogether) => {
                let p = together
                    .proposal
                    .take_if(|p| p.round == message.round && p.target == message.target)?;
                together.rotation = None;
                paths.set_hold(false);
                if let Some(switch) = paths
                    .adopt(p.index, p.reason, at)
                    .and_then(|a| switch_of(sender, public_key, a))
                {
                    self.ready.push(switch);
                }
                None
            }
            _ => None,
        }
    }

    /// Hole punching proposals and confirmations (design/mesh.md section 6.1). The source has been
    /// authenticated by WireGuard; only messages from the other side's role in this pair are accepted.
    fn on_punch_message(
        &mut self,
        sender: &NodeId,
        from: SocketAddr,
        message: PunchMessage,
        at: Instant,
    ) -> Vec<Outgoing> {
        let own = self.observations.own(at);
        let Some(peer) = self.peers.get_mut(sender) else {
            return vec![];
        };
        let (Some(paths), Some(punch)) = (peer.paths.as_ref(), peer.punch.as_mut()) else {
            return vec![];
        };
        match (message.kind, paths.role()) {
            (PUNCH_PROPOSAL, Role::FollowTogether) => punch
                .on_proposal(&message, &own, at)
                .map(|ack| Outgoing::Tunnel {
                    to: from,
                    data: ack.encode().to_vec(),
                })
                .into_iter()
                .collect(),
            (PUNCH_ACK, Role::DecideTogether) => {
                punch.on_ack(&message, &own, at);
                vec![]
            }
            _ => vec![],
        }
    }

    /// Advancing hole punching: the decider proposes when appropriate; during punching, probes are sent every
    /// 200 ms from the WireGuard port to the other side's addresses; the punched address is added to path
    /// selection state as a direct candidate (design/mesh.md section 6.1).
    fn punch_tick(&mut self, id: &NodeId, now: Instant, now_ms: u64) -> Vec<Outgoing> {
        let own = self.observations.own(now);
        let next_round = self
            .round
            .wrapping_add(1)
            .max(u32::try_from(now_ms / 1000).unwrap_or(u32::MAX));
        let mut round_used = false;
        let Some(peer) = self.peers.get_mut(id) else {
            return vec![];
        };
        let to = SocketAddr::new(peer.mesh_addrs[0], TUNNEL_PROBE_PORT);
        let (Some(paths), Some(punch), Some(together)) = (
            peer.paths.as_mut(),
            peer.punch.as_mut(),
            peer.together.as_ref(),
        ) else {
            return vec![];
        };
        let mut out = Vec::new();
        if paths.role() == Role::DecideTogether {
            let eligible = paths.tunnel_established()
                && paths.current_kind().via_relay()
                && together.proposal.is_none()
                && together.rotation.is_none();
            if let Some(proposal) = punch.decider_tick(now, eligible, &own, || {
                round_used = true;
                next_round
            }) {
                out.push(Outgoing::Tunnel {
                    to,
                    data: proposal.encode().to_vec(),
                });
            }
        }
        let targets = punch.probe_targets(now);
        let mut punched = None;
        if let Some(addr) = punch.punched() {
            let index = paths.set_punched(addr);
            punched = Some((index, addr));
        }
        let events = punch.take_events();
        if let Some((index, addr)) = punched {
            peer.put_direct(index, addr, PathKind::Direct);
        }
        let key = peer.direct_key.clone();
        if round_used {
            self.round = next_round;
        }
        for event in events {
            self.events.push(match event {
                PunchEvent::Started {
                    round,
                    own,
                    peer,
                    targets,
                } => Event::PunchStarted {
                    node_id: id.clone(),
                    round,
                    nat: own,
                    peer_nat: peer,
                    targets,
                },
                PunchEvent::Succeeded { address } => Event::PunchSucceeded {
                    node_id: id.clone(),
                    address,
                },
                PunchEvent::Failed { reason } => Event::PunchFailed {
                    node_id: id.clone(),
                    reason: reason.to_owned(),
                },
            });
        }
        let Some(key) = key else {
            return out;
        };
        for target in targets {
            let Some(wire) = self.remember(id, Pending::Punch, now) else {
                break;
            };
            let probe = OuterProbe {
                kind: DIRECT_PROBE,
                key_id: self.own_key_id,
                seq: wire,
                sent_ms: now_ms,
            };
            out.push(Outgoing::WgPort {
                to: target,
                data: probe.encode(&key).to_vec(),
            });
        }
        out
    }

    /// A relay's reply, which comes back the way its probe went: through a transport's loopback port
    /// (`over_transport`) or to the WireGuard port.
    fn on_relay_reply(&mut self, data: &[u8], at: Instant, over_transport: bool) {
        // The number in the reply is this machine's; look up which probe it was by sequence number, then
        // authenticate with that relay's token
        let Some(head) = OuterReply::peek(data) else {
            return;
        };
        if head != self.own_key_id || data.len() < 16 {
            return;
        }
        let seq = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
        let Some((owner, pending, sent)) = self.outstanding.get(&seq).cloned() else {
            return;
        };
        let (relay, key, via) = match pending {
            Pending::Monitor { relay, via } => match self.monitored.get(&(relay, via)) {
                Some((_, key, _)) => (relay, key, via),
                None => return,
            },
            Pending::Candidate { index, .. } => {
                match self.peers.get(&owner).and_then(|p| p.meta.get(index)) {
                    Some(CandidateMeta::Relay { relay, key, via }) => (*relay, key, *via),
                    _ => return,
                }
            }
            Pending::Tunnel { .. } | Pending::Through { .. } | Pending::Punch => return,
        };
        if via.loopback() != over_transport || OuterReply::verify(data, key).is_none() {
            return;
        }
        self.outstanding.remove(&seq);
        self.hear_anyone(at);
        let rtt = at.saturating_duration_since(sent);
        // What is carried to the peer with the in-tunnel reply is this machine's UDP measurement to the relay
        if via == Via::Udp {
            self.relay_stats.entry(relay).or_default().record_reply(rtt);
        }
        // While through probes come back through this relay, they alone measure paths through it: the
        // relay answering this end says nothing about its leg to the peer (ADR 0029)
        if let Pending::Candidate { index, local } = pending
            && let Some(peer) = self.peers.get_mut(&owner)
        {
            match peer.through.get(&relay) {
                Some(replies) if !replies.lapsed(at) => return,
                // The relay answers but the path through it has not for a while: until the peer
                // reports its leg to the relay working, that is a break beyond the relay, as when
                // a path through it fails while it answers
                Some(_) => {
                    peer.through.remove(&relay);
                    if let Some(paths) = peer.paths.as_mut() {
                        paths.hold_beyond(relay, at);
                    }
                }
                None => {}
            }
            let extra = peer.reports.get(&relay).copied();
            if let Some(paths) = peer.paths.as_mut() {
                paths.on_candidate_reply(index, local, at, extra);
            }
        }
    }

    /// A peer's through probe, forwarded by a relay (ADR 0029): answered, once its member checksum
    /// holds, to where it came from, as a direct probe is.
    fn on_through_probe(
        &mut self,
        from: SocketAddr,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        let Some(head) = Through::peek(data) else {
            return vec![];
        };
        let Some(id) = self.by_key_id.get(&head.sender).cloned() else {
            return vec![];
        };
        let Some(key) = self.peers[&id].direct_key.as_ref() else {
            return vec![];
        };
        match Through::verify_member(data, key, now_ms) {
            Some(probe) if probe.kind == THROUGH_PROBE && probe.receiver == self.own_key_id => {
                let reply = probe.encode_reply(key).to_vec();
                self.hear(&id, at);
                vec![Outgoing::WgPort {
                    to: from,
                    data: reply,
                }]
            }
            _ => vec![],
        }
    }

    /// The peer's reply to a through probe, back through the relay: the whole path through that relay
    /// works, and from now on through probes measure it.
    fn on_through_reply(&mut self, data: &[u8], at: Instant, now_ms: u64) {
        let Some(head) = Through::peek(data) else {
            return;
        };
        let Some(id) = self.by_key_id.get(&head.sender).cloned() else {
            return;
        };
        let Some(reply) = self.peers[&id]
            .direct_key
            .as_ref()
            .and_then(|k| Through::verify_member(data, k, now_ms))
        else {
            return;
        };
        if reply.kind != THROUGH_REPLY || reply.receiver != self.own_key_id {
            return;
        }
        self.hear(&id, at);
        let Some((
            owner,
            Pending::Through {
                index,
                local,
                relay,
            },
            _,
        )) = self.outstanding.remove(&reply.seq)
        else {
            return;
        };
        if owner != id {
            return;
        }
        if let Some(peer) = self.peers.get_mut(&owner) {
            let replies = ThroughReplies {
                latest: at,
                asked: None,
            };
            peer.through.insert(relay, replies);
            if let Some(paths) = peer.paths.as_mut() {
                paths.on_candidate_reply(index, local, at, Some((Duration::ZERO, 0.0)));
            }
        }
    }

    fn relay_reports(&self) -> Vec<RelayReport> {
        self.relay_stats
            .iter()
            .filter_map(|(relay, stats)| {
                // A relay that never replied has no round-trip time, and is reported fully lost
                let loss = stats.measured_loss()?;
                Some(RelayReport {
                    relay: *relay,
                    rtt_ms: stats
                        .rtt_ms()
                        .map_or(0, |rtt| rtt.round().clamp(0.0, f64::from(u16::MAX)) as u16),
                    loss_permille: (loss * 1000.0).round() as u16,
                })
            })
            .take(probe::MAX_RELAY_REPORTS)
            .collect()
    }
}

/// Whether the sampled byte counts show more than [`BUSY_RATE`] over the window they span.
fn busy(samples: &VecDeque<(Instant, u64)>) -> bool {
    let (Some((first_at, first)), Some((last_at, last))) = (samples.front(), samples.back()) else {
        return false;
    };
    let span = last_at.saturating_duration_since(*first_at).as_secs_f64();
    span >= BYTE_SAMPLE_INTERVAL.as_secs_f64()
        && last.saturating_sub(*first) as f64 / span > BUSY_RATE as f64
}

/// The bytes the sampled counts show within the last [`traffic::WINDOW`].
fn carried(samples: &VecDeque<(Instant, u64)>, now: Instant) -> u64 {
    let recent = |(at, _): &&(Instant, u64)| now.saturating_duration_since(*at) <= traffic::WINDOW;
    match (samples.iter().find(recent), samples.back()) {
        (Some((_, first)), Some((_, last))) => last.saturating_sub(*first),
        _ => 0,
    }
}

fn switch_of(peer: &NodeId, public_key: X25519PublicKey, action: Action) -> Option<Switch> {
    match action {
        Action::Switch {
            to,
            rehandshake,
            reason,
        } => Some(Switch {
            peer: peer.clone(),
            public_key,
            to,
            rehandshake,
            reason,
        }),
        _ => None,
    }
}

/// Random number for random retries, which only staggers the two ends' retries, and for the restart
/// number, which only tells one restart from the next: neither has a security role.
fn random_u32() -> u32 {
    use ring::rand::SecureRandom as _;
    let mut b = [0u8; 4];
    match ring::rand::SystemRandom::new().fill(&mut b) {
        Ok(()) => u32::from_be_bytes(b),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Candidate, ProbeToken};
    use crate::dataplane::UdpPort;
    use crate::key::PresharedKey;
    use crate::probe::{OuterProbe, OuterReply, RELAY_REPLY};
    use crate::testutil::{Mesh, node_id};
    use nett_trust::admission::admit;
    use nett_trust::anchors::TrustAnchors;
    use nett_trust::revocation::Revocations;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn a_pair_is_busy_above_two_megabits_over_the_window() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // 300 kB a second for 10 seconds, then 100 kB a second
        let heavy: VecDeque<_> = (0..=10).map(|s| (at(s), s * 300_000)).collect();
        assert!(busy(&heavy));
        let light: VecDeque<_> = (0..=10).map(|s| (at(s), s * 100_000)).collect();
        assert!(!busy(&light));
        // One sample says nothing about a rate
        assert!(!busy(&VecDeque::from([(t0, 5_000_000)])));
    }

    const TOKEN_A: [u8; 32] = [0xa1; 32];
    const TOKEN_B: [u8; 32] = [0xb2; 32];

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    struct Node {
        id: NodeId,
        prober: Prober,
        wg: SocketAddr,
        mesh: SocketAddr,
        /// What the prober is started with: its key pair, and its paths.
        n: u8,
        reach: Reachability,
        paths: BTreeMap<NodeId, PeerPathConfig>,
        /// The key WireGuard has for the peer.
        key: Option<PresharedKey>,
    }

    impl Node {
        fn new(n: u8, reach: Reachability, paths: BTreeMap<NodeId, PeerPathConfig>) -> Self {
            Self {
                id: node_id(n),
                prober: Prober::new(&keypair(n).1),
                wg: addr(&format!("203.0.113.{n}:41820")),
                mesh: addr(&format!("100.88.0.{n}:41821")),
                n,
                reach,
                paths,
                key: None,
            }
        }

        fn configure(&mut self, members: &BTreeMap<NodeId, Member>) {
            self.prober.update(
                &self.id,
                self.reach,
                &keypair(self.n).0,
                members,
                &self.paths,
                Loopbacks::NONE,
            );
        }

        fn peer(&self) -> NodeId {
            node_id(3 - self.n)
        }

        /// WireGuard kept the pair's key, the same at both ends.
        fn resume(&mut self) {
            self.key = Some(PresharedKey::from_bytes([7; 32]));
            self.prober.resume_key(&self.peer(), Instant::now());
        }

        /// The machine starts again: nothing is left of its keys and sessions.
        fn restart(&mut self, members: &BTreeMap<NodeId, Member>) {
            let trusted = self.prober.clock_trusted;
            self.prober = Prober::new(&keypair(self.n).1);
            self.prober.set_clock_trusted(trusted);
            self.key = None;
            self.configure(members);
        }

        /// What the engine does: the keys agreed go to the data plane.
        fn take_keys(&mut self) -> Vec<Agreement> {
            let agreed = self.prober.take_agreed();
            if let Some(a) = agreed.last() {
                self.key = Some(a.key.clone());
            }
            agreed
        }
    }

    /// Both ends hold the same key, so WireGuard has a session between them.
    fn keyed(a: &Node, b: &Node) -> bool {
        a.key.is_some() && a.key == b.key
    }

    /// A (dial-only, decider) reaches B (public) via direct or relay R; the simulated network delivers
    /// really encoded messages according to whether each link is up.
    struct Net {
        a: Node,
        b: Node,
        relay: SocketAddr,
        direct_up: bool,
        relay_up: bool,
        /// Packets from B's WireGuard port reach R. `false` stands in for a network that drops what
        /// leaves B's WireGuard port toward R while B's other ports get through.
        b_wg_to_relay: bool,
        /// R forwards through probes and their replies (ADR 0029); `false` stands in for a network
        /// that loses them.
        relay_forwards_through: bool,
        /// In-tunnel packets from B to A are additionally queued this long (B's uplink is filled, the queue is
        /// deep).
        tunnel_queue: Duration,
        /// Bytes A sends B each tick, and how many of them the direct path loses; WireGuard's counts of
        /// them at A and at B.
        carries: (u64, u64),
        /// The direct path loses one in five of A's probes to B, inside the tunnel and outside it.
        probes_lost: bool,
        probes_sent: u32,
        counts: (Counts, Counts),
        /// All that WireGuard counts at A and at B, and when the engines read it next.
        wire: (Counts, Counts),
        read_at: Instant,
        /// In-tunnel probes A sent, and its probes of the path through the relay.
        tunnel_probes: usize,
        through_probes: usize,
        /// Questions about the traffic that A asked; B, from before there were any, does not answer.
        asked: usize,
        b_answers: bool,
        members: BTreeMap<NodeId, Member>,
        /// In-tunnel replies in the queue: (delivery time, content).
        queued: Vec<(Instant, Vec<u8>)>,
        now: Instant,
        now_ms: u64,
        switches: Vec<(Instant, Switch)>,
    }

    fn keypair(n: u8) -> (PrivateKey, X25519PublicKey) {
        let public = PublicKey::from(&StaticSecret::from([n; 32]));
        (
            PrivateKey::from_bytes([n; 32]),
            X25519PublicKey::from_bytes(public.to_bytes()),
        )
    }

    impl Net {
        fn new() -> Self {
            Self::with_blocked(BTreeSet::new())
        }

        /// A starts with these endpoints recorded as blocked, as after a restart.
        fn with_blocked(blocked: BTreeSet<SocketAddr>) -> Self {
            let mesh = Mesh::new(&[1, 2]);
            let (a_pub, b_pub) = (keypair(1).1, keypair(2).1);
            let anchors =
                TrustAnchors::from_doc(&mesh.desired(1, vec![]).trust_anchors).expect("anchors");
            let members: BTreeMap<NodeId, Member> = [(1, a_pub), (2, b_pub)]
                .into_iter()
                .map(|(n, key)| {
                    let m = admit(
                        &mesh.material_for(mesh.policy(n, 1), key),
                        &anchors,
                        &Revocations::default(),
                    )
                    .expect("admitted");
                    (m.node_id.clone(), m)
                })
                .collect();
            let relay_id = node_id(9);
            let relay = addr("198.51.100.9:41900");
            let paths = |peer: u8,
                         reach: Reachability,
                         token: [u8; 32],
                         direct: &str|
             -> BTreeMap<NodeId, PeerPathConfig> {
                [(
                    node_id(peer),
                    PeerPathConfig {
                        reachability: reach,
                        candidates: vec![
                            Candidate::Direct {
                                endpoint: addr(direct),
                            },
                            Candidate::Relay {
                                relay: relay_id.clone(),
                                endpoint: relay,
                                token: ProbeToken(token),
                            },
                        ],
                        choice: None,
                    },
                )]
                .into()
            };
            let mut a = Node::new(
                1,
                Reachability::DialOnly,
                paths(2, Reachability::Public, TOKEN_A, "198.51.100.2:41820"),
            );
            let mut b = Node {
                wg: addr("198.51.100.2:41820"),
                ..Node::new(
                    2,
                    Reachability::Public,
                    paths(1, Reachability::DialOnly, TOKEN_B, "203.0.113.1:41820"),
                )
            };
            a.prober.set_blocked(blocked);
            for node in [&mut a, &mut b] {
                node.configure(&members);
                node.resume();
                let peer = node.peer();
                node.prober.mark_active(&peer, Instant::now());
            }
            Self {
                a,
                b,
                relay,
                direct_up: true,
                relay_up: true,
                b_wg_to_relay: true,
                relay_forwards_through: true,
                tunnel_queue: Duration::ZERO,
                carries: (0, 0),
                probes_lost: false,
                probes_sent: 0,
                counts: (Counts { rx: 0, tx: 0 }, Counts { rx: 0, tx: 0 }),
                wire: (Counts { rx: 0, tx: 0 }, Counts { rx: 0, tx: 0 }),
                read_at: Instant::now(),
                tunnel_probes: 0,
                through_probes: 0,
                asked: 0,
                b_answers: true,
                members,
                queued: Vec::new(),
                now: Instant::now(),
                now_ms: 1_800_000_000_000,
                switches: Vec::new(),
            }
        }

        /// Simulated relay: replies after token authentication.
        fn relay_reply(&self, data: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
            let head = OuterProbe::peek(data)?;
            for token in [TOKEN_A, TOKEN_B] {
                let key = ProbeKey::from_token(&token);
                if let Some(p) = OuterProbe::verify(data, &key, self.now_ms) {
                    let reply = OuterReply {
                        kind: RELAY_REPLY,
                        key_id: head.key_id,
                        seq: p.seq,
                        sent_ms: p.sent_ms,
                        observed: from,
                    };
                    return Some(reply.encode(&key).to_vec());
                }
            }
            None
        }

        fn current_up(&self) -> bool {
            if !keyed(&self.a, &self.b) {
                return false;
            }
            match self.a.prober.desired_endpoint(&self.b.id) {
                Some(e) if e == self.relay => self.relay_up && self.b_wg_to_relay,
                _ => self.direct_up,
            }
        }

        /// Delivers a packet sent by a node; the other side's reply is delivered back immediately (the
        /// round-trip time is treated as 0, determined by the granularity of tick).
        fn deliver(&mut self, from_a: bool, out: Outgoing) {
            self.a.take_keys();
            self.b.take_keys();
            let up = self.current_up();
            let direct = match &out {
                Outgoing::Tunnel { .. } => self.on_direct(),
                Outgoing::WgPort { to, .. } => *to == self.b.wg,
                _ => false,
            };
            if self.probes_lost && from_a && direct {
                self.probes_sent += 1;
                if self.probes_sent.is_multiple_of(5) {
                    return;
                }
            }
            let (src, dst) = if from_a {
                (&mut self.a, &mut self.b)
            } else {
                (&mut self.b, &mut self.a)
            };
            let (now, now_ms) = (self.now, self.now_ms);
            // WireGuard at the sender and at the receiver counts a message that crosses the tunnel
            let mut count = |a_sends: bool, len: usize, arrives: bool| {
                let bytes = traffic::counted(src.mesh.ip(), len);
                let (from, to) = if a_sends {
                    (&mut self.wire.0, &mut self.wire.1)
                } else {
                    (&mut self.wire.1, &mut self.wire.0)
                };
                from.tx += bytes;
                to.rx += if arrives { bytes } else { 0 };
            };
            if let Outgoing::Tunnel { data, .. } = &out {
                count(from_a, data.len(), up);
            }
            match out {
                // A through probe or a key request: R forwards it to the other end and that end's
                // answer back, over R's legs to both (the checks on R are nett-relay's)
                Outgoing::WgPort { to, data }
                    if to == self.relay
                        && matches!(data.first(), Some(&(THROUGH_PROBE | KEY_REQUEST))) =>
                {
                    if self.relay_up && self.relay_forwards_through && self.b_wg_to_relay {
                        let relay = self.relay;
                        for reply in
                            dst.prober
                                .on_packet(Incoming::WgPort, relay, &data, now, now_ms)
                        {
                            if let Outgoing::WgPort { to, data } = reply
                                && to == relay
                            {
                                src.prober
                                    .on_packet(Incoming::WgPort, relay, &data, now, now_ms);
                            }
                        }
                    }
                }
                Outgoing::Tunnel { data, .. } if up => {
                    if data[0] == TRAFFIC_QUESTION && !self.b_answers {
                        return;
                    }
                    for reply in
                        dst.prober
                            .on_packet(Incoming::Tunnel, src.mesh, &data, now, now_ms)
                    {
                        if let Outgoing::Tunnel { data, .. } = reply {
                            count(!from_a, data.len(), true);
                            if from_a && !self.tunnel_queue.is_zero() {
                                self.queued.push((now + self.tunnel_queue, data));
                            } else {
                                src.prober.on_packet(
                                    Incoming::Tunnel,
                                    dst.mesh,
                                    &data,
                                    now,
                                    now_ms,
                                );
                            }
                        }
                    }
                }
                Outgoing::WgPort { to, data } if to == self.relay => {
                    let wg = src.wg;
                    if self.relay_up
                        && (from_a || self.b_wg_to_relay)
                        && let Some(reply) = self.relay_reply(&data, wg)
                    {
                        let src = if from_a { &mut self.a } else { &mut self.b };
                        src.prober
                            .on_packet(Incoming::WgPort, self.relay, &reply, now, now_ms);
                    }
                }
                Outgoing::WgPort { data, .. } if self.direct_up => {
                    for reply in dst
                        .prober
                        .on_packet(Incoming::WgPort, src.wg, &data, now, now_ms)
                    {
                        if let Outgoing::WgPort { data, .. } = reply {
                            src.prober
                                .on_packet(Incoming::WgPort, dst.wg, &data, now, now_ms);
                        }
                    }
                }
                _ => {}
            }
        }

        fn on_direct(&self) -> bool {
            self.a.prober.desired_endpoint(&self.b.id) != Some(self.relay)
        }

        /// The tick's traffic from A to B, and what the two engines read of WireGuard's counts.
        fn carry(&mut self) {
            let (sent, lost) = self.carries;
            self.counts.0.tx += sent;
            self.counts.1.rx += if self.on_direct() { sent - lost } else { sent };
            for (node, counts) in [(&mut self.a, self.counts.0), (&mut self.b, self.counts.1)] {
                let peer = node.peer();
                node.prober.on_counts(&peer, self.now, counts);
            }
            self.wire.0.tx += sent;
            self.wire.1.rx += sent;
            if self.now >= self.read_at {
                self.read_at = self.now + Duration::from_secs(1);
                for (node, wire) in [(&mut self.a, self.wire.0), (&mut self.b, self.wire.1)] {
                    let peer = node.peer();
                    node.prober.on_usage(&peer, self.now, wire, true);
                }
            }
        }

        /// A pair on its direct path that nobody has used for a while.
        fn idle() -> Self {
            let mut net = Self::new();
            net.run(Duration::from_secs(120));
            assert!(net.on_direct());
            net
        }

        fn run(&mut self, d: Duration) {
            let end = self.now + d;
            while self.now < end {
                self.now += Duration::from_millis(100);
                self.now_ms += 100;
                let (now, now_ms) = (self.now, self.now_ms);
                let (due, rest) = std::mem::take(&mut self.queued)
                    .into_iter()
                    .partition::<Vec<_>, _>(|(at, _)| *at <= now);
                self.queued = rest;
                for (at, data) in due {
                    self.a
                        .prober
                        .on_packet(Incoming::Tunnel, self.b.mesh, &data, at, now_ms);
                }
                // With traffic: while the current path works, B's packets keep arriving
                let up = self.current_up();
                if up {
                    let b = self.b.id.clone();
                    self.a.prober.on_receive(&b, now);
                }
                for node in [&mut self.a, &mut self.b] {
                    let peer = node.peer();
                    node.prober
                        .on_wireguard(&peer, None, UdpPort::WireGuard, up, now);
                }
                self.carry();
                let (a_out, a_switches) = self.a.prober.tick(self.now, self.now_ms);
                let (b_out, b_switches) = self.b.prober.tick(self.now, self.now_ms);
                assert!(b_switches.is_empty(), "the follower never switches");
                let asks = |out: &[Outgoing]| {
                    let question = |o: &&Outgoing| matches!(o, Outgoing::Tunnel { data, .. } if data[0] == TRAFFIC_QUESTION);
                    out.iter().filter(question).count()
                };
                self.asked += asks(&a_out);
                self.tunnel_probes += a_out
                    .iter()
                    .filter(|o| matches!(o, Outgoing::Tunnel { data, .. } if data[0] == probe::TUNNEL_PROBE))
                    .count();
                self.through_probes += a_out
                    .iter()
                    .filter(|o| matches!(o, Outgoing::WgPort { to, data } if *to == self.relay && data[0] == THROUGH_PROBE))
                    .count();
                assert_eq!(asks(&b_out), 0, "the follower measures no loss");
                self.switches
                    .extend(a_switches.into_iter().map(|s| (self.now, s)));
                for o in a_out {
                    self.deliver(true, o);
                }
                for o in b_out {
                    self.deliver(false, o);
                }
            }
        }
    }

    /// The direct path loses a fifth of what it carries. A asks B what WireGuard counted there, and
    /// leaves for the relay, which loses nothing (design/mesh.md sections 7 and 8.2). When the probes
    /// lose none, the loss is that of the load and would go with it, and the pair stays.
    #[test]
    fn a_path_that_loses_the_traffic_is_left_for_what_the_peer_counted() {
        let mut net = Net::new();
        net.carries = (20_000, 0);
        net.run(Duration::from_secs(20));
        assert!(net.switches.is_empty(), "{:?}", net.switches);
        assert!((15..=20).contains(&net.asked), "asked {}", net.asked);
        net.carries = (20_000, 4_000);
        net.run(Duration::from_secs(60));
        assert!(net.switches.is_empty(), "{:?}", net.switches);
        let lossy = net.now;
        net.probes_lost = true;
        net.run(Duration::from_secs(20));
        let (at, first) = net.switches.first().expect("left");
        assert_eq!(
            (first.to.endpoint(), first.reason),
            (net.relay, SwitchReason::HighLoss)
        );
        let took = *at - lossy;
        assert!(took <= Duration::from_secs(15), "took {took:?}");
    }

    /// The mesh's own messages keep no pair in use: it is probed every 10 seconds, and its relay every
    /// 5 minutes. One packet of a user, sent or received, has it measured fully again for 30 seconds
    /// (design/mesh.md section 7).
    #[test]
    fn a_pair_nobody_uses_is_probed_rarely_until_someone_does() {
        let mut net = Net::idle();
        let (a, b) = (net.a.id.clone(), net.b.id.clone());
        assert!(!net.a.prober.is_active(&b, net.now) && !net.b.prober.is_active(&a, net.now));
        (net.tunnel_probes, net.through_probes) = (0, 0);
        net.run(Duration::from_secs(20 * 60));
        assert_eq!(net.tunnel_probes, 120);
        assert_eq!(net.through_probes, 4);
        for received in [false, true] {
            net.tunnel_probes = 0;
            let counts = &mut net.wire.0;
            *if received {
                &mut counts.rx
            } else {
                &mut counts.tx
            } += 96;
            net.run(Duration::from_secs(60));
            let sent = net.tunnel_probes;
            assert!((31..=36).contains(&sent), "sent {sent}, {received}");
        }
        assert!(net.switches.is_empty(), "{:?}", net.switches);
    }

    /// Through probes stopped only when some went out and none came back: a pair nobody uses sends one
    /// every 5 minutes, and its answer is on the way when the relay's own arrives (ADR 0029).
    #[test]
    fn through_probes_lapse_only_when_some_were_not_answered() {
        let start = Instant::now();
        let after = |ms: u64| start + Duration::from_millis(ms);
        let mut replies = ThroughReplies {
            latest: start,
            asked: None,
        };
        assert!(!replies.lapsed(after(300_000)), "none was due");
        replies.asked = Some(after(300_000));
        assert!(!replies.lapsed(after(300_040)), "its answer is on the way");
        assert!(replies.lapsed(after(302_000)));
        replies.asked = Some(after(15_000));
        assert!(!replies.lapsed(after(29_000)));
        assert!(replies.lapsed(after(30_000)));
    }

    /// This machine loses its network for a while. The first reply from a relay, which it measures every
    /// 5 seconds, shows it back, and the peer is found at once, not a round of 30 seconds later
    /// (design/mesh.md section 7).
    #[test]
    fn a_network_that_comes_back_finds_every_peer_at_once() {
        for offset in 0..10 {
            let mut net = Net::idle();
            (net.direct_up, net.relay_up) = (false, false);
            net.run(Duration::from_secs(30 * 60) + offset * Duration::from_millis(3_300));
            // On the new network the path last used does not work
            net.relay_up = true;
            let (back, switches) = (net.now, net.switches.len());
            net.run(Duration::from_secs(20));
            let (at, switch) = net.switches.get(switches).expect("on a path again");
            assert_eq!(switch.to.endpoint(), net.relay);
            let took = at.saturating_duration_since(back);
            assert!(took <= Duration::from_secs(8), "took {took:?}");
        }
    }

    /// The peer is off, and the relay goes on answering for itself: that is no sign of the peer.
    #[test]
    fn a_peer_that_is_off_is_probed_rarely() {
        let mut net = Net::idle();
        net.direct_up = false;
        (net.b_wg_to_relay, net.relay_forwards_through) = (false, false);
        net.run(Duration::from_secs(20 * 60));
        net.through_probes = 0;
        net.run(Duration::from_secs(10 * 60));
        let sent = net.through_probes;
        assert!((18..=20).contains(&sent), "sent {sent}");
    }

    /// The direct path breaks on a pair nobody uses: it is on the relay within seconds, so the next to
    /// need it finds it working. The replies through the relay came minutes apart, which is no sign
    /// that its through probes stopped (ADR 0029).
    #[test]
    fn a_path_that_breaks_while_nobody_uses_it_is_left() {
        for offset in 0..12 {
            let mut net = Net::idle();
            net.run(Duration::from_secs(10 * 60 + offset));
            assert!(net.switches.is_empty(), "{:?}", net.switches);
            let broke = net.now;
            net.direct_up = false;
            net.run(Duration::from_secs(20));
            let (at, switch) = net.switches.first().expect("left");
            assert_eq!(switch.to.endpoint(), net.relay);
            let took = *at - broke;
            assert!(took <= Duration::from_secs(13), "took {took:?}");
        }
    }

    /// A peer of an earlier version answers no question: nothing is measured, and nothing else changes.
    /// A pair with little traffic asks none.
    #[test]
    fn a_peer_that_does_not_answer_about_the_traffic_changes_nothing() {
        let mut net = Net::new();
        net.b_answers = false;
        net.carries = (20_000, 4_000);
        net.run(Duration::from_secs(60));
        assert!(net.asked > 0);
        assert!(net.switches.is_empty(), "{:?}", net.switches);

        let mut net = Net::new();
        net.carries = (2_000, 0);
        net.run(Duration::from_secs(60));
        assert_eq!(net.asked, 0);
    }

    /// The question goes out with what this end had sent by then, so only with counts read at that
    /// moment. A count that goes back, as at a new handshake, starts the traffic's rate afresh too.
    #[test]
    fn the_traffic_is_asked_about_with_counts_of_that_moment() {
        let mut net = Net::new();
        net.carries = (20_000, 0);
        net.run(Duration::from_secs(10));
        let b = net.b.id.clone();
        let mut asks = |ms: u64, read: Option<u64>| {
            let at = net.now + Duration::from_millis(ms);
            if let Some(tx) = read {
                net.a.prober.on_counts(&b, at, Counts { rx: 0, tx });
            }
            net.a.prober.mark_active(&b, at);
            let (out, _) = net.a.prober.tick(at, net.now_ms + ms);
            out.iter()
                .filter(
                    |o| matches!(o, Outgoing::Tunnel { data, .. } if data[0] == TRAFFIC_QUESTION),
                )
                .count()
        };
        let sent = 100 * 20_000;
        assert_eq!(asks(1_100, None), 0);
        assert_eq!(asks(1_200, Some(sent)), 1);
        assert_eq!(asks(2_300, Some(0)), 0, "nothing carried since");
        assert_eq!(asks(3_400, Some(traffic::LEAST_BYTES)), 1);
    }

    /// Each answer reads WireGuard's counts afresh, so they are bounded, and only members get one.
    #[test]
    fn answers_about_the_traffic_are_for_members_and_bounded() {
        let mut net = Net::new();
        net.run(Duration::from_secs(1));
        let (a, member) = (net.a.id.clone(), net.a.mesh);
        let question = probe::encode_traffic_question(3);
        let counts = Counts { rx: 7, tx: 9 };
        let mut ask = |from: SocketAddr, ms: u64, read: bool| {
            let at = net.now + Duration::from_millis(ms);
            let needs = net.b.prober.needs_counts(from, &question, at);
            if needs && read {
                net.b.prober.on_counts(&a, at, counts);
            }
            let out = net
                .b
                .prober
                .on_packet(Incoming::Tunnel, from, &question, at, net.now_ms);
            (needs, out.len(), out.into_iter().next())
        };
        assert_eq!(ask(addr("100.88.0.77:41821"), 1, true), (false, 0, None));
        // The counts could not be read: no answer rather than an old one
        assert_eq!(ask(member, 1, false), (true, 0, None));
        let answer = Outgoing::Tunnel {
            to: member,
            data: probe::encode_traffic_answer(3, counts).to_vec(),
        };
        assert_eq!(ask(member, 2, true), (true, 1, Some(answer)));
        assert_eq!(ask(member, 201, true), (false, 0, None));
        assert!(ask(member, 202, true).0);
        // Nor is anything read for what is no question, or an answer to none
        let at = net.now + Duration::from_secs(1);
        let answer = probe::encode_traffic_answer(3, counts);
        for (reader, from, data) in [
            (&net.b, member, &question[..1]),
            (&net.b, member, &answer[..]),
            (&net.a, net.b.mesh, &answer[..1]),
            (&net.a, net.b.mesh, &answer[..]),
        ] {
            assert!(!reader.prober.needs_counts(from, data, at), "{data:?}");
        }
    }

    /// B, which follows, probes the relay without any reply: it reports the relay fully lost through the
    /// tunnel, so A knows the path through it is down (design/mesh.md section 7.2).
    #[test]
    fn a_relay_that_never_answered_is_reported_lost() {
        let mut net = Net::new();
        net.relay_up = false;
        net.run(Duration::from_secs(30));
        let relay = KeyId::of(node_id(9).as_str().as_bytes());
        let heard = net
            .a
            .prober
            .peers
            .get(&net.b.id)
            .and_then(|p| p.reports.get(&relay))
            .copied();
        assert_eq!(heard.map(|(_, loss)| loss), Some(1.0));
    }

    /// B's WireGuard port cannot reach R while its other ports can: B's measurement of R shares the
    /// addresses WireGuard uses, so it reports R lost, and A never moves onto a relay path the
    /// tunnel cannot cross (design/mesh.md section 7.1).
    #[test]
    fn a_relay_the_followers_wireguard_port_cannot_reach_is_not_used() {
        let mut net = Net::new();
        net.b_wg_to_relay = false;
        net.run(Duration::from_secs(10));
        let broke = net.now;
        net.direct_up = false;
        net.run(Duration::from_secs(120));
        let relay = KeyId::of(node_id(9).as_str().as_bytes());
        let heard = net.a.prober.peers[&net.b.id].reports.get(&relay).copied();
        assert_eq!(heard.map(|(_, loss)| loss), Some(1.0));
        let onto_relay: Vec<_> = net
            .switches
            .iter()
            .filter(|(at, s)| *at >= broke && s.to.endpoint() == net.relay)
            .map(|(_, s)| s.reason)
            .collect();
        assert!(onto_relay.is_empty(), "{onto_relay:?}");
    }

    /// A whose current path fails, with R as the only other candidate.
    fn onto_relay_after(net: &Net, since: Instant) -> Vec<SwitchReason> {
        net.switches
            .iter()
            .filter(|(at, s)| *at >= since && s.to.endpoint() == net.relay)
            .map(|(_, s)| s.reason)
            .collect()
    }

    /// B's leg to R breaks while R keeps answering A, as when a firewall upstream of B starts dropping
    /// its UDP, and then the direct path fails. B's reports of its leg to R are over a window of probes,
    /// one every 5 seconds, so they still show the leg mostly working; R's through probes do not come
    /// back, and A does not move onto the broken path (ADR 0029). A relay that does not forward through
    /// probes leaves A only the reports, and A moves there.
    #[test]
    fn a_relay_whose_leg_to_the_peer_broke_is_not_taken_on_the_relays_answers() {
        for forwards in [true, false] {
            let mut net = Net::new();
            net.relay_forwards_through = forwards;
            net.run(Duration::from_secs(10));
            net.b_wg_to_relay = false;
            net.run(Duration::from_secs(4));
            let broke = net.now;
            net.direct_up = false;
            net.run(Duration::from_secs(8));
            let onto = onto_relay_after(&net, broke);
            assert_eq!(
                onto.is_empty(),
                forwards,
                "forwards through probes: {forwards}, {onto:?}"
            );
        }
    }

    /// Through probes that stop coming back while the relay path works: after 30 seconds the path through R is estimated from its
    /// segments again, and A can fail over to it.
    #[test]
    fn a_relay_whose_through_probes_stop_is_measured_from_its_segments_again() {
        let mut net = Net::new();
        net.run(Duration::from_secs(10));
        let relay = KeyId::of(node_id(9).as_str().as_bytes());
        assert!(
            net.a.prober.peers[&net.b.id].through.contains_key(&relay),
            "through replies came back"
        );
        net.relay_forwards_through = false;
        // The pair keeps carrying traffic all along
        let b = net.b.id.clone();
        for _ in 0..7 {
            net.a.prober.mark_active(&b, net.now);
            net.run(Duration::from_secs(5));
        }
        net.a.prober.mark_active(&b, net.now);
        let broke = net.now;
        net.direct_up = false;
        net.run(Duration::from_secs(10));
        // The test network signals no completed handshake, so the switch is followed by retries
        assert_eq!(
            onto_relay_after(&net, broke).first(),
            Some(&SwitchReason::Unreachable),
            "{:?}",
            net.switches
        );
    }

    /// With through probes coming back, a failover takes the relay path as usual.
    #[test]
    fn a_working_relay_path_is_taken_on_its_through_probes() {
        let mut net = Net::new();
        net.run(Duration::from_secs(10));
        let broke = net.now;
        net.direct_up = false;
        net.run(Duration::from_secs(10));
        // The test network signals no completed handshake, so the switch is followed by retries
        assert_eq!(
            onto_relay_after(&net, broke).first(),
            Some(&SwitchReason::Unreachable),
            "{:?}",
            net.switches
        );
    }

    /// After a restart, a connection whose first candidate is recorded as blocked starts on the next
    /// one instead of waiting for the blocked one to fail (design/obfuscation.md section 5).
    #[test]
    fn a_restarted_connection_starts_off_a_blocked_endpoint() {
        let direct = addr("198.51.100.2:41820");
        let fresh = Net::new();
        assert_eq!(fresh.a.prober.desired_endpoint(&fresh.b.id), Some(direct));
        let net = Net::with_blocked([direct].into());
        assert_eq!(
            net.a.prober.desired_endpoint(&net.b.id),
            Some(net.relay),
            "starts on the relay"
        );
    }

    #[test]
    fn fails_over_to_the_relay_and_comes_back() {
        let mut net = Net::new();
        net.run(Duration::from_secs(10));
        assert!(net.switches.is_empty());
        // The follower's relay measurement was carried to the decider with the in-tunnel reply
        assert!(
            net.a.prober.peers[&net.b.id]
                .reports
                .contains_key(&KeyId::of(node_id(9).as_str().as_bytes()))
        );

        let broke = net.now;
        net.direct_up = false;
        net.run(Duration::from_secs(5));
        let (at, s) = net.switches.first().expect("switched to the relay");
        assert_eq!(s.to.endpoint(), net.relay);
        assert!(s.rehandshake);
        assert!(at.saturating_duration_since(broke) <= Duration::from_millis(3600));

        let restored = net.now;
        net.direct_up = true;
        net.run(Duration::from_secs(25));
        let (at, s) = net.switches.last().expect("switched back");
        assert_eq!(s.to.endpoint(), addr("198.51.100.2:41820"));
        assert_eq!(s.reason, SwitchReason::BetterType);
        // High-frequency probing for 15 seconds after switching away; the simulation advances every 100 ms
        let took = at.saturating_duration_since(restored);
        assert!(took <= Duration::from_millis(300), "took {took:?}");
    }

    #[test]
    fn late_tunnel_replies_keep_a_congested_path() {
        let mut net = Net::new();
        net.run(Duration::from_secs(10));
        // B's uplink is filled: in-tunnel replies are 4 seconds late, beyond the lookup table's usual retention
        // time
        net.tunnel_queue = Duration::from_secs(4);
        net.run(Duration::from_secs(60));
        assert!(net.switches.is_empty(), "{:?}", net.switches);
    }

    #[test]
    fn ignores_unauthenticated_and_foreign_probes() {
        let mut net = Net::new();
        let now = net.now;
        // An in-tunnel probe not sent from a member's mesh address
        let probe = probe::encode_tunnel_probe(1);
        assert!(
            net.b
                .prober
                .on_packet(Incoming::Tunnel, addr("100.88.0.77:5000"), &probe, now, 0)
                .is_empty()
        );
        // A direct probe whose checksum is computed with the wrong key
        let forged = OuterProbe {
            kind: DIRECT_PROBE,
            key_id: net.a.prober.own_key_id,
            seq: 1,
            sent_ms: 0,
        }
        .encode(&ProbeKey::from_token(&[0; 32]));
        assert!(
            net.b
                .prober
                .on_packet(Incoming::WgPort, net.a.wg, &forged, now, 0)
                .is_empty()
        );
        // Arbitrary bytes
        assert!(
            net.b
                .prober
                .on_packet(Incoming::WgPort, net.a.wg, &[0x82; 64], now, 0)
                .is_empty()
        );
    }

    /// A and B are both `dial-only` (A has the smaller ID and is the decider), via relays R1 and R2; the
    /// tunnel works only when both ends' endpoints point to the same working relay. The two ends' candidate
    /// lists are in different orders.
    struct Pair {
        a: Node,
        b: Node,
        relays: [SocketAddr; 2],
        relay_up: [bool; 2],
        /// The relays forward through probes (ADR 0029).
        through: bool,
        /// Key requests A sent to a relay.
        key_requests: usize,
        /// Via this relay, every few in-tunnel probes (or proposals) one is dropped; replies are not dropped.
        lossy: Option<(usize, u32)>,
        sent: u32,
        now: Instant,
        now_ms: u64,
        switches: Vec<(Instant, bool, Switch)>,
        /// Each end sits behind a port-restricted cone NAT: the mapped address is fixed; only after this machine
        /// first sends a packet to the other side's address can the other side's packets get in.
        mapped: [SocketAddr; 2],
        opened: [std::collections::HashSet<SocketAddr>; 2],
        direct_sent: [usize; 2],
        /// nett-node and the Hub relay switch messages between the two ends.
        hub: bool,
        /// How long a message through the Hub takes, and those on their way (due, from a, data).
        hub_delay: Duration,
        hub_queue: Vec<(Instant, bool, Vec<u8>)>,
        /// B starts ticking this much later than A, so the two probe out of phase.
        b_from: Instant,
        /// The admitted members, for configuring an end again.
        members: BTreeMap<NodeId, Member>,
    }

    impl Pair {
        fn new() -> Self {
            Self::build(false)
        }

        /// Hole punching candidates are configured; both ends have learned their own mapped addresses from two
        /// `public` nodes (with `symmetric`, the two observers see different ports).
        fn with_punch(symmetric: bool) -> Self {
            let mut pair = Self::build(true);
            let now = pair.now;
            for (i, node) in [&mut pair.a, &mut pair.b].into_iter().enumerate() {
                let m = pair.mapped[i];
                let r1: IpAddr = "198.51.100.9".parse().expect("ip");
                let r2: IpAddr = "198.51.100.10".parse().expect("ip");
                node.prober.observations.record(r1, m, now);
                let other = if symmetric {
                    SocketAddr::new(m.ip(), m.port() + 1)
                } else {
                    m
                };
                node.prober.observations.record(r2, other, now);
            }
            pair
        }

        fn build(punch: bool) -> Self {
            let mesh = Mesh::new(&[1, 2]);
            let (a_pub, b_pub) = (keypair(1).1, keypair(2).1);
            let anchors =
                TrustAnchors::from_doc(&mesh.desired(1, vec![]).trust_anchors).expect("anchors");
            let members: BTreeMap<NodeId, Member> = [(1, a_pub), (2, b_pub)]
                .into_iter()
                .map(|(n, key)| {
                    let m = admit(
                        &mesh.material_for(mesh.policy(n, 1), key),
                        &anchors,
                        &Revocations::default(),
                    )
                    .expect("admitted");
                    (m.node_id.clone(), m)
                })
                .collect();
            let relays = [addr("198.51.100.9:41900"), addr("198.51.100.10:41900")];
            let relay = |i: usize, token: [u8; 32]| Candidate::Relay {
                relay: node_id(9 + u8::try_from(i).expect("small")),
                endpoint: relays[i],
                token: ProbeToken(token),
            };
            let paths =
                |peer: u8, candidates: Vec<Candidate>| -> BTreeMap<NodeId, PeerPathConfig> {
                    [(
                        node_id(peer),
                        PeerPathConfig {
                            reachability: Reachability::DialOnly,
                            candidates,
                            choice: None,
                        },
                    )]
                    .into()
                };
            let punch = |mut candidates: Vec<Candidate>| {
                candidates.extend(punch.then_some(Candidate::Punch));
                candidates
            };
            let mut a = Node::new(
                1,
                Reachability::DialOnly,
                paths(2, punch(vec![relay(0, TOKEN_A), relay(1, TOKEN_A)])),
            );
            let mut b = Node::new(
                2,
                Reachability::DialOnly,
                paths(1, punch(vec![relay(1, TOKEN_B), relay(0, TOKEN_B)])),
            );
            let now = Instant::now();
            for node in [&mut a, &mut b] {
                node.configure(&members);
                node.resume();
                let peer = node.peer();
                node.prober.mark_active(&peer, now);
                node.prober.set_clock_trusted(true);
            }
            Self {
                a,
                b,
                relays,
                relay_up: [true, true],
                through: true,
                key_requests: 0,
                lossy: None,
                sent: 0,
                now,
                // 1 second after the time slice boundary
                now_ms: 1_800_000_001_000 - 1_800_000_001_000 % ROTATION_SLOT_MS + 1_000,
                switches: Vec::new(),
                mapped: [addr("198.51.100.201:41820"), addr("198.51.100.202:41820")],
                opened: Default::default(),
                direct_sent: [0, 0],
                hub: false,
                hub_delay: Duration::ZERO,
                hub_queue: Vec::new(),
                b_from: now,
                members,
            }
        }

        /// A new desired state for B: its candidates to A are now `candidates`.
        fn reconfigure_b(&mut self, candidates: Vec<Candidate>) {
            self.b.paths = Self::paths_to(1, candidates);
            self.b.configure(&self.members);
        }

        /// The same for A, toward B.
        fn reconfigure_a(&mut self, candidates: Vec<Candidate>) {
            self.a.paths = Self::paths_to(2, candidates);
            self.a.configure(&self.members);
        }

        fn paths_to(peer: u8, candidates: Vec<Candidate>) -> BTreeMap<NodeId, PeerPathConfig> {
            [(
                node_id(peer),
                PeerPathConfig {
                    reachability: Reachability::DialOnly,
                    candidates,
                    choice: None,
                },
            )]
            .into()
        }

        /// B's candidate through relay `i`, as configured at the start.
        fn b_relay(&self, i: usize) -> Candidate {
            self.relay_candidate(i, TOKEN_B)
        }

        fn a_relay(&self, i: usize) -> Candidate {
            self.relay_candidate(i, TOKEN_A)
        }

        fn relay_candidate(&self, i: usize, token: [u8; 32]) -> Candidate {
            Candidate::Relay {
                relay: node_id(9 + u8::try_from(i).expect("small")),
                endpoint: self.relays[i],
                token: ProbeToken(token),
            }
        }

        fn endpoints(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
            (
                self.a.prober.desired_endpoint(&self.b.id),
                self.b.prober.desired_endpoint(&self.a.id),
            )
        }

        fn tunnel_up(&mut self, lossy: bool) -> bool {
            if !keyed(&self.a, &self.b) {
                return false;
            }
            let (a, b) = self.endpoints();
            // The punched direct path: both ends point to the other side's mapped address
            if a == Some(self.mapped[1]) && b == Some(self.mapped[0]) {
                return true;
            }
            let shared = a.filter(|_| a == b);
            let Some(i) = self.relays.iter().position(|r| Some(*r) == shared) else {
                return false;
            };
            let dropping = match self.lossy {
                Some((relay, every)) if lossy && relay == i => {
                    self.sent += 1;
                    self.sent.is_multiple_of(every)
                }
                _ => false,
            };
            self.relay_up[i] && !dropping
        }

        fn deliver(&mut self, from_a: bool, out: Outgoing) {
            let (now, now_ms) = (self.now, self.now_ms);
            self.a.take_keys();
            self.b.take_keys();
            match out {
                Outgoing::Tunnel { data, .. } => {
                    if !self.tunnel_up(true) {
                        return;
                    }
                    let (src, dst) = if from_a {
                        (&mut self.a, &mut self.b)
                    } else {
                        (&mut self.b, &mut self.a)
                    };
                    let replies =
                        dst.prober
                            .on_packet(Incoming::Tunnel, src.mesh, &data, now, now_ms);
                    let dst_mesh = dst.mesh;
                    for reply in replies {
                        if let Outgoing::Tunnel { data, .. } = reply
                            && self.tunnel_up(false)
                        {
                            let src = if from_a { &mut self.a } else { &mut self.b };
                            src.prober
                                .on_packet(Incoming::Tunnel, dst_mesh, &data, now, now_ms);
                        }
                    }
                }
                Outgoing::WgPort { to, data } if self.relays.contains(&to) => {
                    let Some(i) = self.relays.iter().position(|r| *r == to) else {
                        return;
                    };
                    if from_a && data.first() == Some(&KEY_REQUEST) {
                        self.key_requests += 1;
                    }
                    if !self.relay_up[i] {
                        return;
                    }
                    let (src, dst) = if from_a {
                        (&mut self.a, &mut self.b)
                    } else {
                        (&mut self.b, &mut self.a)
                    };
                    if matches!(data.first(), Some(&(THROUGH_PROBE | KEY_REQUEST))) {
                        if data[0] == THROUGH_PROBE && !self.through {
                            return;
                        }
                        for reply in dst
                            .prober
                            .on_packet(Incoming::WgPort, to, &data, now, now_ms)
                        {
                            if let Outgoing::WgPort { to: back, data } = reply
                                && back == to
                            {
                                src.prober
                                    .on_packet(Incoming::WgPort, to, &data, now, now_ms);
                            }
                        }
                        return;
                    }
                    for token in [TOKEN_A, TOKEN_B] {
                        let key = ProbeKey::from_token(&token);
                        if let Some(p) = OuterProbe::verify(&data, &key, now_ms) {
                            let reply = OuterReply {
                                kind: RELAY_REPLY,
                                key_id: p.key_id,
                                seq: p.seq,
                                sent_ms: p.sent_ms,
                                observed: src.wg,
                            };
                            src.prober.on_packet(
                                Incoming::WgPort,
                                to,
                                &reply.encode(&key),
                                now,
                                now_ms,
                            );
                        }
                    }
                }
                // Neither end has an obfuscated port here
                Outgoing::ObfsPort { .. } => {}
                Outgoing::Hub { peer, data } => {
                    let dst = if from_a { &self.b } else { &self.a };
                    if !self.hub || peer != dst.id {
                        return;
                    }
                    if self.hub_delay.is_zero() {
                        self.through_hub(from_a, data);
                    } else {
                        self.hub_queue.push((now + self.hub_delay, from_a, data));
                    }
                }
                Outgoing::WgPort { to, data } => {
                    let (src, dst) = if from_a { (0, 1) } else { (1, 0) };
                    self.direct_sent[src] += 1;
                    // Sending opens a mapping to this address on this machine's NAT
                    self.opened[src].insert(to);
                    if to != self.mapped[dst] || !self.opened[dst].contains(&self.mapped[src]) {
                        return;
                    }
                    let from = self.mapped[src];
                    let (sender, receiver) = if from_a {
                        (&mut self.a, &mut self.b)
                    } else {
                        (&mut self.b, &mut self.a)
                    };
                    let replies =
                        receiver
                            .prober
                            .on_packet(Incoming::WgPort, from, &data, now, now_ms);
                    for reply in replies {
                        if let Outgoing::WgPort { to, data } = reply
                            && to == from
                            && self.opened[src].contains(&self.mapped[dst])
                        {
                            sender.prober.on_packet(
                                Incoming::WgPort,
                                self.mapped[dst],
                                &data,
                                now,
                                now_ms,
                            );
                        }
                    }
                }
                // No TLS relays in this network
                Outgoing::Transport { .. } => {}
            }
        }

        /// A message through the Hub reaches the other end; its reply comes back the same way.
        fn through_hub(&mut self, from_a: bool, data: Vec<u8>) {
            let (now, now_ms) = (self.now, self.now_ms);
            let (src, dst) = if from_a {
                (&mut self.a, &mut self.b)
            } else {
                (&mut self.b, &mut self.a)
            };
            let src_id = src.id.clone();
            for reply in dst.prober.on_hub_message(&src_id, &data, now, now_ms) {
                if let Outgoing::Hub { peer, data } = reply
                    && peer == src_id
                {
                    self.deliver(!from_a, Outgoing::Hub { peer, data });
                }
            }
        }

        fn run(&mut self, d: Duration) {
            let end = self.now + d;
            while self.now < end {
                self.now += Duration::from_millis(100);
                self.now_ms += 100;
                let now = self.now;
                let due: Vec<(Instant, bool, Vec<u8>)> = self
                    .hub_queue
                    .iter()
                    .filter(|(t, _, _)| *t <= now)
                    .cloned()
                    .collect();
                self.hub_queue.retain(|(t, _, _)| *t > now);
                for (_, from_a, data) in due {
                    self.through_hub(from_a, data);
                }
                self.a.take_keys();
                self.b.take_keys();
                let up = self.tunnel_up(false);
                for node in [&mut self.a, &mut self.b] {
                    let peer = node.peer();
                    node.prober
                        .on_wireguard(&peer, None, UdpPort::WireGuard, up, now);
                }
                let (a_out, a_sw) = self.a.prober.tick(self.now, self.now_ms);
                let (b_out, b_sw) = if self.now >= self.b_from {
                    self.b.prober.tick(self.now, self.now_ms)
                } else {
                    Default::default()
                };
                let now = self.now;
                self.switches
                    .extend(a_sw.into_iter().map(|s| (now, true, s)));
                self.switches
                    .extend(b_sw.into_iter().map(|s| (now, false, s)));
                for o in a_out {
                    self.deliver(true, o);
                }
                for o in b_out {
                    self.deliver(false, o);
                }
            }
        }
    }

    /// Neither end has a key: they agree on one over the direct path and start there.
    #[test]
    fn a_pair_without_a_key_agrees_on_one() {
        let mut net = Net::new();
        net.a.restart(&net.members);
        net.b.restart(&net.members);
        net.run(Duration::from_millis(200));
        assert!(keyed(&net.a, &net.b));
        assert_eq!(net.a.prober.desired_endpoint(&net.b.id), Some(net.b.wg));
        net.a.prober.mark_active(&net.b.id, net.now);
        net.run(Duration::from_secs(20));
        assert!(
            net.a.prober.peers[&net.b.id]
                .paths
                .as_ref()
                .expect("paths")
                .tunnel_established()
        );
    }

    /// With the direct path down, the exchange goes to the next one, and the pair starts there.
    #[test]
    fn the_exchange_goes_from_path_to_path() {
        let mut net = Net::new();
        net.direct_up = false;
        net.a.restart(&net.members);
        net.b.restart(&net.members);
        net.run(Duration::from_millis(1_500));
        assert!(keyed(&net.a, &net.b));
        assert_eq!(net.a.prober.desired_endpoint(&net.b.id), Some(net.relay));
    }

    /// One end restarts while the pair is in use: the key both have is a new one within a second,
    /// whichever end it was, and the follower's is told by where its request came from.
    #[test]
    fn an_end_that_restarts_gets_a_new_key_at_once() {
        for restarts_a in [true, false] {
            let mut net = Net::new();
            net.run(Duration::from_secs(10));
            let before = net.b.key.clone();
            assert!(before.is_some() && keyed(&net.a, &net.b));
            let members = net.members.clone();
            let node = if restarts_a { &mut net.a } else { &mut net.b };
            node.restart(&members);
            net.run(Duration::from_secs(1));
            assert!(keyed(&net.a, &net.b), "restarts a: {restarts_a}");
            assert_ne!(net.b.key, before);
            assert_eq!(net.a.prober.desired_endpoint(&net.b.id), Some(net.b.wg));
        }
    }

    /// A re-handshake ends the session until it completes: that asks for no key, which would undo it. A
    /// session still missing 15 seconds later does.
    #[test]
    fn a_re_handshake_asks_for_no_key() {
        let mut net = Net::new();
        net.run(Duration::from_secs(30));
        assert!(keyed(&net.a, &net.b));
        let b = net.b.id.clone();
        let asks = |net: &mut Net, after: Duration| {
            let (now, now_ms) = (net.now + after, net.now_ms + after.as_millis() as u64);
            net.a.prober.mark_active(&b, now);
            net.a
                .prober
                .on_wireguard(&b, None, UdpPort::WireGuard, false, now);
            net.a.prober.key_tick(&b, now, now_ms).is_some()
        };
        assert!(!asks(&mut net, Duration::from_millis(100)));
        assert!(!asks(&mut net, Duration::from_secs(14)));
        assert!(asks(&mut net, Duration::from_secs(16)));
    }

    /// A restart notice that arrives once the restarted peer was heard asks for nothing: another key
    /// would undo the handshake the two are making. One from a later start does.
    #[test]
    fn a_restart_notice_after_the_exchange_changes_nothing() {
        let mut net = Net::new();
        net.run(Duration::from_secs(10));
        let started_ms = net.now_ms;
        net.b.restart(&net.members);
        net.run(Duration::from_secs(1));
        let key = net.b.key.clone();
        assert!(key.is_some() && keyed(&net.a, &net.b));
        let told = |net: &mut Net, started_ms: u64| {
            let a = net.a.id.clone();
            let out = net.b.prober.restart_notices([&a], started_ms, net.now_ms);
            let [Outgoing::Hub { data, .. }] = out.as_slice() else {
                panic!("one notice: {out:?}");
            };
            let from = net.b.id.clone();
            net.a
                .prober
                .on_hub_message(&from, data, net.now, net.now_ms);
            net.run(Duration::from_secs(1));
        };
        told(&mut net, started_ms);
        assert_eq!((&net.a.key, &net.b.key), (&key, &key));
        let later = net.now_ms;
        told(&mut net, later);
        assert!(keyed(&net.a, &net.b));
        assert_ne!(net.a.key, key);
    }

    /// The key is renewed every two minutes while the pair is used.
    #[test]
    fn a_pair_in_use_renews_its_key() {
        let mut net = Net::new();
        net.run(Duration::from_secs(5));
        let mut keys = vec![net.a.key.clone()];
        for _ in 0..(6 * 60) {
            let (a, b) = (net.a.id.clone(), net.b.id.clone());
            net.a.prober.mark_active(&b, net.now);
            net.b.prober.mark_active(&a, net.now);
            net.run(Duration::from_secs(1));
            assert!(keyed(&net.a, &net.b));
            if keys.last() != Some(&net.a.key) {
                keys.push(net.a.key.clone());
            }
        }
        assert_eq!(keys.len(), 4);
    }

    /// Both ends `dial-only` and without a key, whichever relays work: they agree through one that
    /// does and start on it together, also when one end starts later.
    #[test]
    fn a_dial_only_pair_without_a_key_starts_on_one_relay() {
        for relay_up in [[true, true], [true, false], [false, true]] {
            for late in [0, 300, 4_000] {
                let mut pair = Pair::new();
                pair.relay_up = relay_up;
                pair.a.restart(&pair.members);
                pair.b.restart(&pair.members);
                pair.b_from = pair.now + Duration::from_millis(late);
                pair.run(Duration::from_secs(12));
                assert!(keyed(&pair.a, &pair.b), "{relay_up:?} {late}");
                let (a, b) = pair.endpoints();
                assert_eq!(a, b, "{relay_up:?} {late}");
                assert!(pair.tunnel_up(false), "{relay_up:?} {late}");
            }
        }
    }

    /// One end of a `dial-only` pair restarts after the pair moved to the second relay: both meet on
    /// one relay again, with a new key.
    #[test]
    fn a_dial_only_end_that_restarts_meets_the_other_again() {
        for restarts_a in [true, false] {
            let mut pair = Pair::new();
            pair.relay_up = [false, true];
            pair.run(Duration::from_secs(60));
            pair.relay_up = [true, true];
            pair.run(Duration::from_secs(5));
            assert!(pair.tunnel_up(false));
            let before = pair.a.key.clone();
            let members = pair.members.clone();
            let node = if restarts_a { &mut pair.a } else { &mut pair.b };
            node.restart(&members);
            pair.run(Duration::from_secs(2));
            assert!(pair.tunnel_up(false), "restarts a: {restarts_a}");
            assert_ne!(pair.a.key, before);
        }
    }

    /// A peer that answers probes and no key request is reported once, and no longer as soon as it
    /// answers.
    #[test]
    fn an_exchange_that_fails_is_reported() {
        let mut net = Net::new();
        net.b.restart(&net.members);
        net.b.prober.peers.get_mut(&net.a.id).expect("a").keying = None;
        net.a.restart(&net.members);
        net.run(Duration::from_secs(60));
        let b = net.b.id.clone();
        let failing = |net: &Net| {
            let view = net.a.prober.peer_view(&b, net.now).expect("view");
            (
                view.key.agreed_at.is_some(),
                view.key.failing_since.is_some(),
            )
        };
        assert_eq!(failing(&net), (false, true));
        let events = net.a.prober.take_events();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::KeyExchangeFailing { .. }))
                .count(),
            1
        );
        net.b.restart(&net.members);
        net.run(Duration::from_secs(16));
        assert_eq!(failing(&net), (true, false));
    }

    /// A member the desired state has no path to gets no key.
    #[test]
    fn a_member_without_a_path_gets_no_answer() {
        let mut net = Net::new();
        net.b.paths.clear();
        net.a.restart(&net.members);
        net.b.restart(&net.members);
        net.run(Duration::from_secs(20));
        assert_eq!((&net.a.key, &net.b.key), (&None, &None));
        assert!(net.b.prober.without_key().is_empty());
        assert_eq!(net.a.prober.without_key(), [net.b.id.clone()]);
    }

    #[test]
    fn dial_only_pair_starts_on_the_same_relay() {
        let mut pair = Pair::new();
        let (a, b) = pair.endpoints();
        assert_eq!(a, b);
        assert!(a.is_some());
        pair.run(Duration::from_secs(10));
        assert!(pair.switches.is_empty(), "{:?}", pair.switches);
    }

    /// Both ends `dial-only`: the follower does not probe candidates, but it may have to move to a TLS
    /// relay together with the decider, so it keeps its standby TLS connection authenticated with a probe
    /// of its own (design/mesh.md sections 5.3 and 8.4).
    #[test]
    fn the_dial_only_follower_keeps_its_tls_relays_authenticated() {
        let mesh = Mesh::new(&[1, 2]);
        let (a_priv, a_pub) = keypair(1);
        let (_, b_pub) = keypair(2);
        let anchors =
            TrustAnchors::from_doc(&mesh.desired(1, vec![]).trust_anchors).expect("anchors");
        let members: BTreeMap<NodeId, Member> = [(1, a_pub), (2, b_pub)]
            .into_iter()
            .map(|(n, key)| {
                let m = admit(
                    &mesh.material_for(mesh.policy(n, 1), key),
                    &anchors,
                    &Revocations::default(),
                )
                .expect("admitted");
                (m.node_id.clone(), m)
            })
            .collect();
        let loopback = addr("127.0.0.1:41830");
        let candidates = vec![
            Candidate::Relay {
                relay: node_id(9),
                endpoint: addr("198.51.100.9:41822"),
                token: ProbeToken(TOKEN_A),
            },
            Candidate::RelayTls {
                relay: node_id(9),
                address: addr("198.51.100.9:443"),
                fingerprint: Some(nett_core::transport::CertFingerprint([7; 32])),
                domain: None,
                token: ProbeToken(TOKEN_A),
            },
        ];
        let tls: BTreeMap<NodeId, SocketAddr> = [(node_id(9), loopback)].into();
        let probes_to = |me: u8, private: &PrivateKey, public: &X25519PublicKey| {
            let peer = node_id(if me == 1 { 2 } else { 1 });
            let mut prober = Prober::new(public);
            prober.update(
                &node_id(me),
                Reachability::DialOnly,
                private,
                &members,
                &[(
                    peer,
                    PeerPathConfig {
                        reachability: Reachability::DialOnly,
                        candidates: candidates.clone(),
                        choice: None,
                    },
                )]
                .into(),
                Loopbacks {
                    tls: &tls,
                    ..Loopbacks::NONE
                },
            );
            let (out, _) = prober.tick(Instant::now(), 1_700_000_000_000);
            out.into_iter()
                .filter_map(|o| match o {
                    Outgoing::Transport { to, .. } => Some((true, to)),
                    Outgoing::WgPort { to, .. } => Some((false, to)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        // Node 2 follows node 1 (the smaller node ID decides). The TLS relay is probed through its
        // loopback port, the UDP relay from the WireGuard port
        let (b_priv, _) = keypair(2);
        let follower = probes_to(2, &b_priv, &b_pub);
        assert!(follower.contains(&(true, loopback)), "{follower:?}");
        assert!(
            follower.contains(&(false, addr("198.51.100.9:41822"))),
            "{follower:?}"
        );
        let decider = probes_to(1, &a_priv, &a_pub);
        assert!(decider.contains(&(true, loopback)), "{decider:?}");
    }

    /// A new TLS connection forwards nothing until a probe authenticates it, so the transport asks
    /// for one as it connects (design/mesh.md section 5.3): the relay probe goes to the transport's
    /// loopback port at once, with the relay's token, and a port no candidate goes through gets none.
    #[test]
    fn a_new_tls_connection_gets_its_probe_at_once() {
        let loopback = addr("127.0.0.1:41830");
        let tls: BTreeMap<NodeId, SocketAddr> = [(node_id(9), loopback)].into();
        let (mut a, _, _) = prober_of_one_with(
            Reachability::DialOnly,
            vec![Candidate::RelayTls {
                relay: node_id(9),
                address: addr("198.51.100.9:443"),
                fingerprint: Some(nett_core::transport::CertFingerprint([7; 32])),
                domain: None,
                token: ProbeToken(TOKEN_A),
            }],
            Loopbacks {
                tls: &tls,
                ..Loopbacks::NONE
            },
        );
        let now = Instant::now();
        let now_ms = 1_700_000_000_000;
        let Some(Outgoing::Transport { to, data }) = a.authenticate_tls(loopback, now, now_ms)
        else {
            panic!("no probe through the transport's loopback port");
        };
        assert_eq!(to, loopback);
        let probe = OuterProbe::verify(&data, &ProbeKey::from_token(&TOKEN_A), now_ms)
            .expect("a probe with the relay's token");
        assert_eq!(probe.kind, RELAY_PROBE);
        assert!(
            a.authenticate_tls(addr("127.0.0.1:41831"), now, now_ms)
                .is_none()
        );
    }

    /// A pair of admitted members, 1 and 2, as prober 1 sees them: 2 has `candidates`, and 1 is `own`.
    fn prober_of_one(own: Reachability, candidates: Vec<Candidate>) -> (Prober, ProbeKey, KeyId) {
        prober_of_one_with(own, candidates, Loopbacks::NONE)
    }

    fn prober_of_one_with(
        own: Reachability,
        candidates: Vec<Candidate>,
        loopbacks: Loopbacks<'_>,
    ) -> (Prober, ProbeKey, KeyId) {
        let mesh = Mesh::new(&[1, 2]);
        let (a_priv, a_pub) = keypair(1);
        let (b_priv, b_pub) = keypair(2);
        let anchors =
            TrustAnchors::from_doc(&mesh.desired(1, vec![]).trust_anchors).expect("anchors");
        let members: BTreeMap<NodeId, Member> = [(1, a_pub), (2, b_pub)]
            .into_iter()
            .map(|(n, key)| {
                let m = admit(
                    &mesh.material_for(mesh.policy(n, 1), key),
                    &anchors,
                    &Revocations::default(),
                )
                .expect("admitted");
                (m.node_id.clone(), m)
            })
            .collect();
        let mut a = Prober::new(&a_pub);
        a.update(
            &node_id(1),
            own,
            &a_priv,
            &members,
            &[(
                node_id(2),
                PeerPathConfig {
                    reachability: Reachability::DialOnly,
                    candidates,
                    choice: None,
                },
            )]
            .into(),
            loopbacks,
        );
        a.resume_key(&node_id(2), Instant::now());
        let key = ProbeKey::direct(&b_priv, &a_pub).expect("key");
        (a, key, KeyId::of(b_pub.as_bytes()))
    }

    /// A peer's obfuscated port is probed the way the tunnel reaches it (design/obfuscation.md
    /// section 6): on kernel WireGuard through the obfuscated transport's loopback port, whose reply
    /// alone answers the probe; on the userspace data plane at the port itself from the WireGuard
    /// port, which wraps it.
    #[test]
    fn a_peers_obfuscated_port_is_probed_the_way_the_tunnel_reaches_it() {
        let port = addr("198.51.100.2:30000");
        let loopback = addr("127.0.0.1:41851");
        // The pair starts on the first candidate, which the tunnel's own probes measure
        let candidates = vec![
            Candidate::Direct {
                endpoint: addr("198.51.100.2:41820"),
            },
            Candidate::DirectObfs {
                endpoint: port,
                key: crate::config::ObfsSecret([3; 32]),
                padding: crate::config::ObfsPadding { min: 0, max: 64 },
            },
        ];
        let now = Instant::now();
        let now_ms = 1_700_000_000_000;
        let probes = |out: &[Outgoing]| -> Vec<(bool, SocketAddr, Vec<u8>)> {
            out.iter()
                .filter_map(|o| match o {
                    Outgoing::Transport { to, data } => Some((true, *to, data.clone())),
                    Outgoing::WgPort { to, data } if data[0] == DIRECT_PROBE => {
                        Some((false, *to, data.clone()))
                    }
                    _ => None,
                })
                .collect()
        };

        let ports: BTreeMap<SocketAddr, SocketAddr> = [(port, loopback)].into();
        let kernel = Loopbacks {
            peer_obfs: Some(&ports),
            ..Loopbacks::NONE
        };
        let (mut a, key, key_id) =
            prober_of_one_with(Reachability::DialOnly, candidates.clone(), kernel);
        let sent = probes(&a.tick(now, now_ms).0);
        let to: Vec<(bool, SocketAddr)> = sent.iter().map(|(t, to, _)| (*t, *to)).collect();
        assert!(to.contains(&(true, loopback)), "{to:?}");
        assert!(!to.iter().any(|(_, to)| *to == port), "{to:?}");
        assert_eq!(
            a.peer_view(&node_id(2), now).expect("peer").routes[1],
            (Route::Direct(loopback), PathKind::DirectObfs)
        );
        let (_, _, data) = sent
            .iter()
            .find(|(t, ..)| *t)
            .expect("through the transport");
        let probe = OuterProbe::verify(data, &key, now_ms).expect("a probe from 1");
        let reply = probe
            .reply(key_id, addr("203.0.113.9:1"))
            .encode(&key)
            .to_vec();
        // Answered on the WireGuard port instead: not the path this probe measures
        a.on_packet(Incoming::WgPort, port, &reply, now, now_ms);
        assert!(a.outstanding.contains_key(&probe.seq));
        a.on_packet(Incoming::Transport, loopback, &reply, now, now_ms);
        assert!(!a.outstanding.contains_key(&probe.seq), "answered");

        let (mut a, _, _) = prober_of_one_with(Reachability::DialOnly, candidates, Loopbacks::NONE);
        let to: Vec<(bool, SocketAddr)> = probes(&a.tick(now, now_ms).0)
            .into_iter()
            .map(|(t, to, _)| (t, to))
            .collect();
        assert!(to.contains(&(false, port)), "{to:?}");
        assert!(!to.iter().any(|(t, _)| *t), "{to:?}");
    }

    /// A probe on this machine's obfuscated port is answered through that port, so a peer that
    /// probes both of this machine's ports measures each (design/obfuscation.md section 6).
    #[test]
    fn a_probe_on_the_obfuscated_port_is_answered_through_it() {
        let (mut a, key, key_id) = prober_of_one(Reachability::Public, vec![]);
        let now_ms = 1_700_000_000_000;
        let probe = probe_from_two(&key, key_id, 1, now_ms);
        let from = addr("198.51.100.5:41820");
        let replies = a.on_packet(Incoming::ObfsPort, from, &probe, Instant::now(), now_ms);
        assert!(
            matches!(replies[..], [Outgoing::ObfsPort { to, .. }] if to == from),
            "{replies:?}"
        );
        let replies = a.on_packet(Incoming::WgPort, from, &probe, Instant::now(), now_ms);
        assert!(matches!(replies[..], [Outgoing::WgPort { .. }]));
    }

    /// A probe that asks this machine to answer for a path is not answered when it comes in from a
    /// transport's loopback port the data plane guards: WireGuard drops what comes from there, and
    /// an answer would show a path working that the tunnel cannot use (design/mesh.md sections 5.3
    /// and 7.2).
    #[test]
    fn a_probe_from_a_guarded_loopback_port_is_not_answered() {
        let (mut a, key, key_id) = prober_of_one(Reachability::Public, vec![]);
        let (_, a_pub) = keypair(1);
        let now_ms = 1_700_000_000_000;
        let through = Through {
            kind: THROUGH_PROBE,
            sender: key_id,
            seq: 1,
            sent_ms: now_ms,
            receiver: KeyId::of(a_pub.as_bytes()),
        }
        .encode_probe(&key, &ProbeKey::from_token(&[9; 32]))
        .to_vec();
        let direct = probe_from_two(&key, key_id, 2, now_ms);
        let (guarded, in_use) = (addr("127.0.0.1:41851"), addr("127.0.0.1:41850"));
        a.set_guarded(&[41851]);
        for probe in [&through, &direct] {
            let mut answered = |from| {
                !a.on_packet(Incoming::WgPort, from, probe, Instant::now(), now_ms)
                    .is_empty()
            };
            assert!(!answered(guarded), "{:#x}", probe[0]);
            assert!(answered(in_use), "{:#x}", probe[0]);
        }
        // A path uses the port again: it is answered there
        a.set_guarded(&[]);
        assert!(
            !a.on_packet(Incoming::WgPort, guarded, &through, Instant::now(), now_ms)
                .is_empty()
        );
    }

    /// Member 2's direct probe, sent at `sent_ms`.
    fn probe_from_two(key: &ProbeKey, key_id: KeyId, seq: u32, sent_ms: u64) -> Vec<u8> {
        OuterProbe {
            kind: DIRECT_PROBE,
            key_id,
            seq,
            sent_ms,
        }
        .encode(key)
        .to_vec()
    }

    /// An authenticated probe is answered whatever address it comes from, as WireGuard answers an
    /// authenticated handshake (hard rule 2); an unauthenticated one never is.
    #[test]
    fn an_authenticated_probe_is_answered_from_any_address() {
        let (mut a, key, key_id) = prober_of_one(
            Reachability::Public,
            vec![Candidate::Lan {
                endpoint: addr("192.168.1.20:50002"),
            }],
        );
        let now_ms = 1_700_000_000_000;
        let probe = probe_from_two(&key, key_id, 1, now_ms);
        let mut answered = |from: &str, data: &[u8]| {
            !a.on_packet(Incoming::WgPort, addr(from), data, Instant::now(), now_ms)
                .is_empty()
        };
        assert!(
            answered("192.168.1.20:50002", &probe),
            "the LAN candidate's address"
        );
        assert!(
            answered("10.1.3.6:61000", &probe),
            "another LAN address, as through a NAT inside the LAN"
        );
        assert!(answered("198.51.100.5:41820", &probe), "a public address");
        let mut forged = probe.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(!answered("10.1.3.6:61000", &forged), "a forged probe");
    }

    /// Between two dial-only members, a LAN address the peer's probes come from that no candidate has
    /// becomes a LAN candidate (design/mesh.md section 6); a probe replayed from another address adds
    /// nothing.
    #[test]
    fn a_lan_address_the_peers_probes_come_from_becomes_a_candidate() {
        let (mut a, key, key_id) = prober_of_one(
            Reachability::DialOnly,
            vec![
                Candidate::Lan {
                    endpoint: addr("172.20.0.3:50002"),
                },
                Candidate::Punch,
            ],
        );
        let now = Instant::now();
        let now_ms = 1_700_000_000_000;
        let lan_routes = |a: &Prober| {
            a.peer_view(&node_id(2), now)
                .expect("peer")
                .routes
                .iter()
                .filter(|(_, kind)| *kind == PathKind::Lan)
                .map(|(r, _)| *r)
                .collect::<Vec<_>>()
        };
        let probe = probe_from_two(&key, key_id, 1, now_ms);
        a.on_packet(
            Incoming::WgPort,
            addr("10.1.3.6:61000"),
            &probe,
            now,
            now_ms,
        );
        let learned = Route::Direct(addr("10.1.3.6:61000"));
        assert_eq!(
            lan_routes(&a),
            [Route::Direct(addr("172.20.0.3:50002")), learned]
        );
        // The same probe again, from elsewhere: a replay
        a.on_packet(Incoming::WgPort, addr("10.1.3.9:1"), &probe, now, now_ms);
        assert_eq!(lan_routes(&a)[1], learned);
        // A public source is hole punching's to learn
        let later = probe_from_two(&key, key_id, 2, now_ms + 1);
        a.on_packet(
            Incoming::WgPort,
            addr("198.51.100.5:41820"),
            &later,
            now,
            now_ms + 1,
        );
        assert_eq!(lan_routes(&a)[1], learned);
    }

    /// A request probes every path to the peer at the next tick, at most once a second
    /// (design/status.md section 4.3).
    #[test]
    fn a_probe_request_probes_every_path_at_once() {
        let (mut a, _, _) = prober_of_one(
            Reachability::DialOnly,
            vec![
                Candidate::Lan {
                    endpoint: addr("192.168.1.20:50002"),
                },
                Candidate::Lan {
                    endpoint: addr("10.1.2.10:50002"),
                },
            ],
        );
        let start = Instant::now();
        let now_ms = 1_700_000_000_000;
        let probes = |out: &[Outgoing]| {
            out.iter()
                .filter(|o| matches!(o, Outgoing::WgPort { data, .. } if data[0] == DIRECT_PROBE))
                .count()
        };
        // The tunnel works and nobody uses it: after the first minute nothing is due for minutes
        for second in 0..70 {
            let at = start + Duration::from_secs(second);
            for o in a.tick(at, now_ms).0 {
                if let Outgoing::Tunnel { to, data } = o {
                    let seq = probe::decode_tunnel_probe(&data).expect("a probe");
                    let reply = probe::encode_tunnel_reply(seq, &[]);
                    a.on_packet(Incoming::Tunnel, to, &reply, at, now_ms);
                }
            }
        }
        let at = start + Duration::from_secs(72);
        assert_eq!(probes(&a.tick(at, now_ms).0), 0);
        assert_eq!(a.probe_now(&node_id(2), at), Some(2));
        assert_eq!(probes(&a.tick(at, now_ms).0), 2);
        // Within a second of the last request: no probing again
        assert_eq!(
            a.probe_now(&node_id(2), at + Duration::from_millis(500)),
            Some(2)
        );
        assert_eq!(
            probes(&a.tick(at + Duration::from_millis(500), now_ms).0),
            0
        );
        assert_eq!(a.probe_now(&node_id(9), at), None, "no such member");
    }

    #[test]
    fn dial_only_pair_switches_together_after_the_ack() {
        let mut pair = Pair::new();
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        // The current relay has severe loss but can still pass some traffic: the decider proposes through the
        // tunnel, and after the peer confirms both ends switch together
        let current = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.lossy = Some((current, 2));
        pair.run(Duration::from_secs(20));
        let (a, b) = pair.endpoints();
        assert_eq!(a, b);
        assert_ne!(a, start, "{:?}", pair.switches);
        let reasons: Vec<(bool, SwitchReason, bool)> = pair
            .switches
            .iter()
            .map(|(_, from_a, s)| (*from_a, s.reason, s.rehandshake))
            .collect();
        // When loss is noticeable, a better path of the same type switches within 5 seconds, possibly before it
        // is judged a failure
        assert!(
            reasons.contains(&(true, SwitchReason::HighLoss, true))
                || reasons.contains(&(true, SwitchReason::BetterScore, true)),
            "{reasons:?}"
        );
        assert!(
            reasons.contains(&(false, SwitchReason::Proposed, true)),
            "{reasons:?}"
        );
        // The two ends' switch times differ by no more than half a second
        let at = |side: bool| {
            pair.switches
                .iter()
                .find(|(_, from_a, _)| *from_a == side)
                .map(|(t, _, _)| *t)
                .expect("switched")
        };
        let gap = at(true).max(at(false)) - at(true).min(at(false));
        assert!(gap <= Duration::from_millis(500), "gap {gap:?}");
    }

    /// The pair has moved together off the relay it started on; then a new desired state changes B's
    /// candidates to A (a LAN address A reports), which builds B's path selection state anew. B stays on
    /// the relay the pair is on: starting again from the first relay, as both ends do when they start,
    /// would leave A on the other one, and B would find its path broken and rotate on its own.
    #[test]
    fn dial_only_pair_stays_together_when_one_ends_candidates_change() {
        let mut pair = Pair::new();
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let current = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.lossy = Some((current, 2));
        pair.run(Duration::from_secs(20));
        pair.lossy = None;
        let (a, b) = pair.endpoints();
        assert_eq!(a, b);
        assert_ne!(a, start, "{:?}", pair.switches);
        let before = pair.switches.len();

        let lan = Candidate::Lan {
            endpoint: addr("192.168.1.20:41820"),
        };
        pair.reconfigure_b(vec![pair.b_relay(1), pair.b_relay(0), lan]);
        assert_eq!(pair.endpoints().1, b, "B stays on the relay the pair uses");
        pair.run(Duration::from_secs(30));
        let (a2, b2) = pair.endpoints();
        assert_eq!((a2, b2), (a, b), "{:?}", &pair.switches[before..]);
        let rotations: Vec<_> = pair.switches[before..]
            .iter()
            .filter(|(_, _, s)| s.reason == SwitchReason::Rotation)
            .collect();
        assert!(rotations.is_empty(), "{rotations:?}");
    }

    /// B has confirmed a switch and carries it out a moment later; a new desired state that changes
    /// its candidates arrives in between, as when the relay they move to has just come back. A has
    /// switched on the confirmation, so B still does.
    #[test]
    fn a_confirmed_switch_survives_a_new_desired_state() {
        let mut pair = Pair::new();
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let current = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.lossy = Some((current, 2));
        let accepted = |pair: &Pair| {
            pair.b.prober.peers[&pair.a.id]
                .together
                .as_ref()
                .is_some_and(|t| t.accepted.is_some())
        };
        let until = pair.now + Duration::from_secs(20);
        while !accepted(&pair) && pair.now < until {
            pair.run(Duration::from_millis(100));
        }
        assert!(accepted(&pair), "{:?}", pair.switches);
        pair.lossy = None;
        // The new list has them in another order
        let lan = Candidate::Lan {
            endpoint: addr("192.168.1.20:41820"),
        };
        pair.reconfigure_b(vec![lan, pair.b_relay(0), pair.b_relay(1)]);
        pair.run(Duration::from_secs(2));
        let (a, b) = pair.endpoints();
        assert_ne!(a, start, "{:?}", pair.switches);
        assert_eq!(a, b, "{:?}", pair.switches);
    }

    /// A's proposal is on its way through the Hub when a new desired state changes A's candidates. B
    /// confirms it and moves, so A takes the confirmation and moves too, at the first proposal.
    #[test]
    fn a_proposal_survives_a_new_desired_state() {
        let mut pair = Pair::new();
        pair.hub = true;
        pair.hub_delay = Duration::from_millis(400);
        pair.a.prober.set_hub(true);
        pair.b.prober.set_hub(true);
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let failed = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.relay_up[failed] = false;
        let down = pair.now;
        while pair.hub_queue.is_empty() && pair.now < down + Duration::from_secs(10) {
            pair.run(Duration::from_millis(100));
        }
        assert!(!pair.hub_queue.is_empty(), "A proposes through the Hub");
        let lan = Candidate::Lan {
            endpoint: addr("192.168.1.30:41820"),
        };
        pair.reconfigure_a(vec![lan, pair.a_relay(1), pair.a_relay(0)]);
        pair.run(Duration::from_secs(1));
        let (a, b) = pair.endpoints();
        assert_ne!(b, start, "B moved: {:?}", pair.switches);
        assert_eq!(a, b, "{:?}", pair.switches);
    }

    /// A blocked endpoint's record lasts while a plain UDP candidate leads to it and ends once none
    /// does (design/obfuscation.md section 5); the candidate shows as blocked meanwhile.
    #[test]
    fn a_blocked_record_ends_when_its_endpoint_changes() {
        let mut pair = Pair::new();
        let blocked = pair.relays[0];
        pair.b.prober.set_blocked([blocked].into());
        pair.reconfigure_b(vec![pair.b_relay(0), pair.b_relay(1)]);
        assert!(
            pair.b.prober.take_blocked_change().is_none(),
            "still in use"
        );
        let states: Vec<_> = pair
            .b
            .prober
            .peers
            .get(&pair.a.id)
            .and_then(|p| p.paths.as_ref())
            .expect("paths")
            .candidate_views(pair.now)
            .into_iter()
            .map(|v| (v.route.endpoint(), v.state))
            .collect();
        assert!(
            states.contains(&(blocked, crate::path::CandidateState::Blocked)),
            "{states:?}"
        );

        pair.reconfigure_b(vec![pair.b_relay(1)]);
        assert_eq!(
            pair.b.prober.take_blocked_change(),
            Some(&BTreeSet::new()),
            "the record ends with the endpoint"
        );
    }

    #[test]
    fn dial_only_pair_switches_through_the_hub_after_an_outage() {
        let mut pair = Pair::new();
        pair.hub = true;
        pair.a.prober.set_hub(true);
        pair.b.prober.set_hub(true);
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let failed = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.relay_up[failed] = false;
        let down = pair.now;
        pair.run(Duration::from_secs(10));
        let (a, b) = pair.endpoints();
        assert_eq!(a, b, "{:?}", pair.switches);
        assert_ne!(a, start);
        let after: Vec<(bool, SwitchReason)> = pair
            .switches
            .iter()
            .filter(|(t, _, _)| *t > down)
            .map(|(_, from_a, s)| (*from_a, s.reason))
            .collect();
        // The decider proposes the other relay through the Hub and both move there once, without
        // rotating by time slot
        assert!(
            after.contains(&(true, SwitchReason::Unreachable)),
            "{after:?}"
        );
        assert!(
            after.contains(&(false, SwitchReason::Proposed)),
            "{after:?}"
        );
        assert!(
            !after.iter().any(|(_, r)| *r == SwitchReason::Rotation),
            "{after:?}"
        );
        let moved = pair
            .switches
            .iter()
            .filter(|(t, _, _)| *t > down)
            .map(|(t, _, _)| *t)
            .max()
            .expect("switched");
        assert!(
            moved - down <= Duration::from_secs(6),
            "both ends moved {:?} after the outage",
            moved - down
        );
    }

    /// The follower carries out the decider's proposal through the Hub in the same tick as it finds
    /// the path it leaves broken: that outage is of a path the pair no longer uses, and the follower
    /// stays on the new one instead of waiting for another proposal and then rotating on its own
    /// (design/mesh.md section 8.4). Whatever the Hub's delay within the decider's 3 sends a second
    /// apart, the pair moves once, together.
    #[test]
    fn a_proposal_carried_out_with_an_outage_of_the_path_left_is_not_undone() {
        for (lag_ms, delay_ms) in (0..1000)
            .step_by(100)
            .flat_map(|lag| (0..=1000).step_by(100).map(move |delay| (lag, delay)))
        {
            let mut pair = Pair::new();
            pair.hub = true;
            pair.hub_delay = Duration::from_millis(delay_ms);
            pair.b_from = pair.now + Duration::from_millis(lag_ms);
            pair.a.prober.set_hub(true);
            pair.b.prober.set_hub(true);
            pair.run(Duration::from_secs(10));
            let (start, _) = pair.endpoints();
            let failed = pair
                .relays
                .iter()
                .position(|r| Some(*r) == start)
                .expect("on a relay");
            pair.relay_up[failed] = false;
            let down = pair.now;
            pair.run(Duration::from_secs(20));
            let after: Vec<(bool, SwitchReason)> = pair
                .switches
                .iter()
                .filter(|(t, _, _)| *t > down)
                .map(|(_, from_a, s)| (*from_a, s.reason))
                .collect();
            let (a, b) = pair.endpoints();
            assert_eq!(
                a, b,
                "B {lag_ms} ms behind, Hub delay {delay_ms} ms: {after:?}"
            );
            assert!(
                !after.iter().any(|(_, r)| *r == SwitchReason::Rotation),
                "B {lag_ms} ms behind, Hub delay {delay_ms} ms: {after:?}"
            );
        }
    }

    #[test]
    fn dial_only_pair_rotates_when_the_hub_does_not_answer() {
        let mut pair = Pair::new();
        // nett-node reports the Hub up, but nothing gets through it
        pair.a.prober.set_hub(true);
        pair.b.prober.set_hub(true);
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let failed = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.relay_up[failed] = false;
        pair.run(Duration::from_secs(45));
        let (a, b) = pair.endpoints();
        assert_eq!(a, b, "{:?}", pair.switches);
        assert_ne!(a, start);
        assert!(
            pair.switches
                .iter()
                .any(|(_, _, s)| s.reason == SwitchReason::Rotation),
            "falls back to the time slots"
        );
    }

    #[test]
    fn dial_only_pair_meets_by_time_slot_after_an_outage() {
        let mut pair = Pair::new();
        pair.run(Duration::from_secs(10));
        let (start, _) = pair.endpoints();
        let failed = pair
            .relays
            .iter()
            .position(|r| Some(*r) == start)
            .expect("on a relay");
        pair.relay_up[failed] = false;
        let down = pair.now;
        pair.run(Duration::from_secs(45));
        let (a, b) = pair.endpoints();
        assert_eq!(a, b);
        assert_ne!(a, start);
        // Both sides rotate by time slice; after confirming on another relay they stop and no longer rotate
        let rotations: Vec<(Instant, bool)> = pair
            .switches
            .iter()
            .filter(|(_, _, s)| s.reason == SwitchReason::Rotation)
            .map(|(t, side, _)| (*t, *side))
            .collect();
        assert!(rotations.iter().any(|(_, a)| *a) && rotations.iter().any(|(_, a)| !*a));
        let last = rotations.last().expect("rotated").0;
        assert!(
            last.saturating_duration_since(down) <= Duration::from_secs(20),
            "{rotations:?}"
        );
        let before = pair.switches.len();
        pair.run(Duration::from_secs(60));
        assert_eq!(pair.switches.len(), before);
    }

    /// Neither end has heard the other for minutes, and one relay works again: both meet there. A pair
    /// whose through probes do not come back does too, by WireGuard's handshake alone, as when one
    /// end's clock is off by more than probes allow (design/mesh.md section 8.4).
    #[test]
    fn dial_only_pair_meets_after_a_long_outage() {
        for (offset, through) in (0..8).flat_map(|o| [(o, true), (o, false)]) {
            let mut pair = Pair::new();
            pair.through = through;
            pair.run(Duration::from_secs(10));
            pair.relay_up = [false, false];
            pair.run(Duration::from_secs(120));
            pair.key_requests = 0;
            pair.run(Duration::from_secs(600) + offset * Duration::from_millis(2_300));
            // Once a minute over both paths, not with every turn of the rotation
            assert!(pair.key_requests <= 20, "sent {}", pair.key_requests);
            let up = usize::from(offset % 2 == 0);
            pair.relay_up[up] = true;
            pair.run(Duration::from_secs(if through { 30 } else { 45 }));
            let both = Some(pair.relays[up]);
            assert_eq!(pair.endpoints(), (both, both), "{:?}", pair.switches);
        }
    }

    #[test]
    fn switch_messages_need_the_right_role_round_and_relay() {
        let mut pair = Pair::new();
        let (now, now_ms) = (pair.now, pair.now_ms);
        let relay = KeyId::of(node_id(10).as_str().as_bytes());
        let proposal = |round: u32, relay: KeyId| {
            SwitchMessage {
                kind: SWITCH_PROPOSAL,
                round,
                target: SwitchTarget::Relay(relay),
            }
            .encode()
        };
        // The follower confirms the decider's proposal
        let acks = pair.b.prober.on_packet(
            Incoming::Tunnel,
            pair.a.mesh,
            &proposal(5, relay),
            now,
            now_ms,
        );
        assert_eq!(acks.len(), 1);
        // Stale round, a relay not among the candidates, a proposal from the follower: none are answered
        let stale = pair.b.prober.on_packet(
            Incoming::Tunnel,
            pair.a.mesh,
            &proposal(4, relay),
            now,
            now_ms,
        );
        let unknown = pair.b.prober.on_packet(
            Incoming::Tunnel,
            pair.a.mesh,
            &proposal(6, KeyId([7; 8])),
            now,
            now_ms,
        );
        let wrong_role = pair.a.prober.on_packet(
            Incoming::Tunnel,
            pair.b.mesh,
            &proposal(9, relay),
            now,
            now_ms,
        );
        assert!(stale.is_empty() && unknown.is_empty() && wrong_role.is_empty());
        // Not sent from a member's mesh address
        let foreign = pair.b.prober.on_packet(
            Incoming::Tunnel,
            addr("100.88.0.77:41821"),
            &proposal(10, relay),
            now,
            now_ms,
        );
        assert!(foreign.is_empty());
    }

    #[test]
    fn untrusted_clock_retries_at_random_intervals() {
        let mut pair = Pair::new();
        pair.run(Duration::from_secs(10));
        for node in [&mut pair.a, &mut pair.b] {
            node.prober.set_clock_trusted(false);
        }
        pair.relay_up = [false, false];
        // Each still hears from the other, though the tunnel does not work
        for _ in 0..120 {
            pair.run(Duration::from_secs(1));
            let (a, b) = (pair.a.id.clone(), pair.b.id.clone());
            pair.a.prober.hear(&b, pair.now);
            pair.b.prober.hear(&a, pair.now);
        }
        let attempts: Vec<Instant> = pair
            .switches
            .iter()
            .filter(|(_, from_a, s)| *from_a && s.reason == SwitchReason::Rotation)
            .map(|(t, _, _)| *t)
            .collect();
        assert!(attempts.len() >= 7, "{attempts:?}");
        for w in attempts.windows(2) {
            let gap = w[1].saturating_duration_since(w[0]);
            assert!(
                gap >= RANDOM_RETRY_MIN && gap <= RANDOM_RETRY_MAX + Duration::from_millis(100),
                "gap {gap:?}"
            );
        }
    }

    #[test]
    fn dial_only_pair_punches_through_cone_nats_and_switches_together() {
        let mut pair = Pair::with_punch(false);
        pair.run(Duration::from_secs(15));
        let (a, b) = pair.endpoints();
        assert_eq!(
            (a, b),
            (Some(pair.mapped[1]), Some(pair.mapped[0])),
            "{:?}",
            pair.switches
        );
        let reasons: Vec<(bool, SwitchReason, bool)> = pair
            .switches
            .iter()
            .map(|(_, from_a, s)| (*from_a, s.reason, s.rehandshake))
            .collect();
        // The decider switches to the better one, the follower switches per the proposal; a direct path needs no
        // re-handshake
        assert!(
            reasons.contains(&(true, SwitchReason::BetterType, false)),
            "{reasons:?}"
        );
        assert!(
            reasons.contains(&(false, SwitchReason::Proposed, false)),
            "{reasons:?}"
        );
        let events = pair.a.prober.take_events();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::PunchStarted { .. })),
            "{events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::PunchSucceeded { .. })),
            "{events:?}"
        );
        // Stay on the direct path afterwards
        let before = pair.switches.len();
        pair.run(Duration::from_secs(60));
        assert_eq!(pair.switches.len(), before);
    }

    #[test]
    fn both_symmetric_do_not_punch() {
        let mut pair = Pair::with_punch(true);
        pair.run(Duration::from_secs(20));
        assert!(pair.switches.is_empty(), "{:?}", pair.switches);
        assert_eq!(pair.direct_sent, [0, 0], "no punch probes");
        let events = pair.a.prober.take_events();
        assert!(
            events.iter().any(|e| matches!(e, Event::PunchFailed { reason, .. } if reason == "both behind symmetric NAT")),
            "{events:?}"
        );
    }
}
