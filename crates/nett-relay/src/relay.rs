//! Single-port forwarding (design/mesh.md sections 5.1, 5.2): decides the destination by `mac1` and
//! session index, and updates member addresses from handshake responses. A member's address is a
//! UDP source or an authenticated TLS connection (section 5.3).
//!
//! Pure logic: the caller passes in the time and gets back what to do; sending and receiving are
//! handled by [`crate::server`].

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nett_mesh::config::ProbeToken;
use nett_mesh::kex::{self, KEY_REQUEST, KEY_RESPONSE, KeyHeader};
use nett_mesh::probe::{
    self, KeyId, OuterProbe, ProbeKey, RELAY_PROBE, THROUGH_PROBE, THROUGH_REPLY, Through,
};
use nett_trust::keys::X25519PublicKey;

use crate::wg::{self, Index, Mac1Key, Message};

/// The maximum number of members one relay serves: a handshake initiation requires trying `mac1`
/// for each one.
const MAX_ASSIGNED_MEMBERS: usize = 1024;
/// Upper limits for pending entries and for established entries.
const MAX_PENDING: usize = 4096;
const MAX_SESSIONS: usize = 16 * 1024;
/// When the receiver has no address yet, the maximum number of candidate addresses a handshake
/// initiation is forwarded to (design/mesh.md section 5.2).
const MAX_CANDIDATES: usize = 4;
/// Lifetime of a pending entry: WireGuard retries the handshake with a new index after 5 seconds.
const PENDING_TTL: Duration = Duration::from_secs(5);
/// How long an idle session is kept before deletion: a WireGuard session lasts at most 180 seconds
/// (REJECT_AFTER_TIME), after which a new handshake is necessarily required.
const SESSION_IDLE: Duration = Duration::from_secs(180);
/// Minimum interval between two binding changes for the same member to addresses no probe of its
/// vouches for.
const BIND_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// After a new binding, if no data arrives from the new address within this time, the old binding
/// is restored.
const BIND_CONFIRM: Duration = Duration::from_secs(10);
/// Through probes forwarded and waiting for their reply (ADR 0029): at most this many, each for this
/// long, as long as a member waits for the reply.
const MAX_THROUGH: usize = 4096;
const THROUGH_TTL: Duration = Duration::from_secs(2);
/// Key requests forwarded and waiting for their response (ADR 0039): at most this many, each for this
/// long, as long as a member sends the same request.
const MAX_KEY_REQUESTS: usize = 4096;
const KEY_REQUEST_TTL: Duration = Duration::from_secs(10);
/// How long after a pair's first key exchange its handshake goes where the exchange did: WireGuard
/// tries it every 5 seconds.
const START_TTL: Duration = Duration::from_secs(15);
/// A device's sessions move to the address its data now comes from once the one before has been silent
/// for this long (design/devices.md section 7).
const FOLLOW_CONFIRM: Duration = Duration::from_secs(10);

/// A TLS connection (design/mesh.md section 5.3), numbered by the receive/send loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

/// A member's address: a UDP source on the relay port, an authenticated TLS connection, or a UDP
/// source on the obfuscated port, whose packets are wrapped (design/obfuscation.md section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    Udp(SocketAddr),
    Tls(ConnId),
    Obfs(SocketAddr),
}

/// Format version of the saved state.
const STATE_V1: u32 = 1;

/// State restored at restart (design/mesh.md section 5.2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayState {
    pub v: u32,
    pub bindings: Vec<Binding>,
    pub sessions: Vec<SavedSession>,
    /// Where the latest probe of each `dial-only` member came from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probed: Vec<SavedProbe>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProbe {
    pub public_key: X25519PublicKey,
    pub address: SocketAddr,
    pub sent_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub public_key: X25519PublicKey,
    pub address: SocketAddr,
    /// The address is a source on the obfuscated port.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub obfs: bool,
    /// The member's address in the assignment when this was saved: the binding is restored only
    /// while the assignment still gives that address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSession {
    pub index: Index,
    pub owner: X25519PublicKey,
    /// How long it had been idle when saved.
    pub idle_ms: u64,
    /// Where the owner gets this session's traffic, when not at its binding; a TLS connection
    /// does not outlive a restart, so its sessions go to the binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// `address` is a source on the obfuscated port.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub obfs: bool,
    /// The other end's index, for a session with a device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<Index>,
}

/// A saved address, as a [`PeerAddr`] that outlives a restart.
fn saved_addr(addr: PeerAddr) -> Option<(SocketAddr, bool)> {
    match addr {
        PeerAddr::Udp(a) => Some((a, false)),
        PeerAddr::Obfs(a) => Some((a, true)),
        PeerAddr::Tls(_) => None,
    }
}

fn restored_addr(address: SocketAddr, obfs: bool) -> PeerAddr {
    if obfs {
        PeerAddr::Obfs(address)
    } else {
        PeerAddr::Udp(address)
    }
}

/// A member in the relay's allocation (design/mesh.md section 5.2).
#[derive(Debug, Clone)]
pub struct AssignedMember {
    pub public_key: X25519PublicKey,
    /// The address of a `public` member is delivered with the allocation; the address of a
    /// `dial-only` member is determined by the handshake.
    pub address: Option<SocketAddr>,
    /// `address` is the member's own obfuscated port, reached through the relay's obfuscated port
    /// (design/obfuscation.md section 2).
    pub obfs: bool,
    /// The token of the member's probes; `None` for a device, which runs plain WireGuard and sends
    /// none (design/devices.md section 7).
    pub token: Option<ProbeToken>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentError {
    #[error("assignment has {0} members, more than {MAX_ASSIGNED_MEMBERS}")]
    TooManyMembers(usize),
    #[error("member {0} is listed twice")]
    DuplicateMember(X25519PublicKey),
    #[error("connection names member {0}, which is not in the assignment")]
    UnknownMember(X25519PublicKey),
}

/// Reason for a drop, for counting and troubleshooting; the relay sends no response to dropped
/// packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    NotWireGuard,
    UnknownReceiver,
    ReceiverUnbound,
    IndexCollision,
    TableFull,
    NoPending,
    ResponseFromUnbound,
    NotAssigned,
    BindRateLimited,
    UnknownIndex,
    /// A probe or key request that does not check.
    BadProbe,
    /// A through reply or key response that answers nothing forwarded to where it comes from.
    UnexpectedReply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Forward as is to this address.
    Forward(PeerAddr),
    /// Forward as is to each of these: where a receiver that has no address yet might be
    /// (design/mesh.md section 5.2), or the two addresses of a device that is moving
    /// (design/devices.md section 7).
    ForwardEach(Vec<PeerAddr>),
    /// Send a reply (probe) back to the source.
    Reply(Vec<u8>),
    Drop(Drop),
}

struct Member {
    public_key: X25519PublicKey,
    mac1: Mac1Key,
    key_id: KeyId,
    /// `None` for a device.
    probe_key: Option<ProbeKey>,
    /// Where the latest probe of a `dial-only` member came from, its WireGuard port, and when it was
    /// sent: a device's handshakes for the member go there (design/devices.md section 7).
    probed: Option<(SocketAddr, u64)>,
    /// The TLS connection and the source on the obfuscated port its latest probe over each came from,
    /// and when it was sent: with `probed`, every place the member is known to be.
    tls: Option<(ConnId, u64)>,
    obfs: Option<(SocketAddr, u64)>,
    /// The address of a `public` member in the assignment.
    assigned: Option<SocketAddr>,
    /// Where the handshakes and through probes for this member go: a `public` member's assigned
    /// address, the relay's own machine on loopback, and for a `dial-only` member the source of
    /// its latest handshake (design/mesh.md section 5.2).
    bound: Option<PeerAddr>,
    /// The relay's own machine, assigned its WireGuard port on loopback (design/mesh.md section
    /// 5.1): no binding learned or saved before replaces that address.
    local: bool,
    /// A binding change not yet confirmed by data on the new address: the address before the change
    /// and the time of the change.
    unconfirmed: Option<(Option<PeerAddr>, Instant)>,
    last_change: Option<Instant>,
}

impl Member {
    /// Whether the relay learns this member's address from its handshakes: only a `dial-only`
    /// member's. A `public` member's address comes with the assignment, and a handshake it starts
    /// from another socket, such as the transport it chose a path through, says where that session
    /// goes, not where everyone else reaches it.
    fn learns(&self) -> bool {
        !self.local && self.assigned.is_none()
    }

    fn is_device(&self) -> bool {
        self.probe_key.is_none()
    }

    /// Where a key request for this member goes (design/mesh.md section 5.1): where its latest probes
    /// came from, for a member that started again may have no address from a handshake, or an old
    /// one.
    fn asked_at(&self) -> Vec<PeerAddr> {
        let mut out: Vec<PeerAddr> = self.probed_at().collect();
        if out.is_empty() {
            out.extend(self.bound);
        }
        out
    }

    /// Where its latest probes came from, one address per port of the relay.
    fn probed_at(&self) -> impl Iterator<Item = PeerAddr> {
        let udp = self.probed.map(|(at, _)| PeerAddr::Udp(at));
        let obfs = self.obfs.map(|(at, _)| PeerAddr::Obfs(at));
        let tls = self.tls.map(|(conn, _)| PeerAddr::Tls(conn));
        [udp, obfs, tls].into_iter().flatten()
    }

    /// Whether what comes from `addr` comes from this member, as far as its probes and handshakes
    /// have told.
    fn is_at(&self, addr: PeerAddr) -> bool {
        self.bound == Some(addr) || self.probed_at().any(|at| at == addr)
    }
}

/// Where a session's owner gets the session's traffic (design/mesh.md section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionAddr {
    /// At the owner's binding: the relay's own machine, and a session restored without its address.
    Binding,
    /// Where the owner's handshake message for this session came from.
    At(PeerAddr),
    /// The TLS connection it came over closed: back when the owner authenticates another.
    Reconnecting,
}

struct Pending {
    src: PeerAddr,
    receiver: usize,
    /// The addresses a handshake initiation was forwarded to when that was not the receiver's
    /// binding: the response may come from one of them.
    candidates: Vec<PeerAddr>,
    at: Instant,
}

/// A key request forwarded.
struct Asked {
    source: PeerAddr,
    /// Where it went: the response comes from one of these.
    to: Vec<PeerAddr>,
    starts: bool,
    at: Instant,
}

struct Session {
    owner: usize,
    at: Instant,
    addr: SessionAddr,
    /// The other end's index, for a session with a device: data for it comes from this owner.
    other: Option<Index>,
}

/// Where a device may be now (design/devices.md section 7): its data comes from `to` instead.
struct Move {
    to: PeerAddr,
    since: Instant,
}

pub struct Relay {
    members: Vec<Member>,
    /// Members currently holding an unconfirmed binding; avoids scanning `members` on every data
    /// packet when all bindings are settled.
    unconfirmed_count: usize,
    connections: HashSet<(usize, usize)>,
    pending: HashMap<Index, Pending>,
    sessions: HashMap<Index, Session>,
    /// Through probes forwarded, by (sender, receiver, sequence number): where the probe came from,
    /// and when.
    through: HashMap<(usize, usize, u32), (PeerAddr, Instant)>,
    /// Key requests forwarded, by (sender, receiver, number).
    asked: HashMap<(usize, usize, u64), Asked>,
    /// Pairs that just agreed on their first key here, by (where the asking member is, the other
    /// member): where the other one is, and since when. The handshake follows the exchange.
    started: HashMap<(PeerAddr, usize), (PeerAddr, Instant)>,
    /// Devices whose data comes from another address than their sessions', by (device, that address).
    moves: HashMap<(usize, PeerAddr), Move>,
}

fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

impl Relay {
    pub fn new(
        members: &[AssignedMember],
        connections: &[(X25519PublicKey, X25519PublicKey)],
    ) -> Result<Self, AssignmentError> {
        if members.len() > MAX_ASSIGNED_MEMBERS {
            return Err(AssignmentError::TooManyMembers(members.len()));
        }
        let mut seen = HashSet::new();
        for m in members {
            if !seen.insert(m.public_key) {
                return Err(AssignmentError::DuplicateMember(m.public_key));
            }
        }
        let position = |key: &X25519PublicKey| {
            members
                .iter()
                .position(|m| m.public_key == *key)
                .ok_or(AssignmentError::UnknownMember(*key))
        };
        let connections = connections
            .iter()
            .map(|(a, b)| Ok(pair(position(a)?, position(b)?)))
            .collect::<Result<_, AssignmentError>>()?;
        Ok(Self {
            members: members
                .iter()
                .map(|m| Member {
                    public_key: m.public_key,
                    mac1: Mac1Key::for_public_key(m.public_key.as_bytes()),
                    key_id: KeyId::of(m.public_key.as_bytes()),
                    probe_key: m.token.as_ref().map(|t| ProbeKey::from_token(&t.0)),
                    probed: None,
                    tls: None,
                    obfs: None,
                    assigned: m.address,
                    bound: m.address.map(|a| {
                        if m.obfs {
                            PeerAddr::Obfs(a)
                        } else {
                            PeerAddr::Udp(a)
                        }
                    }),
                    local: !m.obfs && m.address.is_some_and(|a| a.ip().is_loopback()),
                    unconfirmed: None,
                    last_change: None,
                })
                .collect(),
            unconfirmed_count: 0,
            connections,
            pending: HashMap::new(),
            sessions: HashMap::new(),
            through: HashMap::new(),
            asked: HashMap::new(),
            started: HashMap::new(),
            moves: HashMap::new(),
        })
    }

    /// Handles a payload from `from`. An IPv4-mapped address in a UDP source is first restored to
    /// IPv4 by the caller; messages on a TLS connection are passed in only after the connection is
    /// authenticated ([`Relay::authenticate`]).
    pub fn handle(&mut self, from: PeerAddr, packet: &[u8], now: Instant, now_ms: u64) -> Outcome {
        self.handle_with_clock(from, packet, now, || now_ms)
    }

    /// Like [`Relay::handle`], reading wall-clock milliseconds lazily only for probe messages so
    /// WireGuard data forwarding pays no wall-clock syscall.
    pub fn handle_with_clock(
        &mut self,
        from: PeerAddr,
        packet: &[u8],
        now: Instant,
        now_ms: impl FnOnce() -> u64,
    ) -> Outcome {
        match packet.first() {
            Some(&RELAY_PROBE) => return self.probe(from, packet, now_ms()),
            Some(&THROUGH_PROBE) => return self.through_probe(from, packet, now, now_ms()),
            Some(&THROUGH_REPLY) => return self.through_reply(from, packet),
            Some(&KEY_REQUEST) => return self.key_request(from, packet, now),
            Some(&KEY_RESPONSE) => return self.key_response(from, packet, now),
            _ => {}
        }
        let Some(message) = wg::parse(packet) else {
            return Outcome::Drop(Drop::NotWireGuard);
        };
        match message {
            Message::Initiation {
                sender,
                signed,
                mac1,
            } => self.initiation(from, sender, signed, mac1, now),
            Message::Response {
                sender,
                receiver,
                signed,
                mac1,
            } => self.response(from, sender, receiver, signed, mac1, now),
            Message::Cookie { receiver } => {
                if let Some(p) = self.pending.get(&receiver) {
                    Outcome::Forward(p.src)
                } else {
                    self.forward_to_owner(receiver, now)
                }
            }
            Message::Data { receiver } => self.handle_data(from, receiver, now),
        }
    }

    fn find_by_mac1(&self, signed: &[u8], mac1: &[u8]) -> Option<usize> {
        self.members
            .iter()
            .position(|m| m.mac1.matches(signed, mac1))
    }

    fn index_taken(&self, index: Index, src: PeerAddr) -> bool {
        self.sessions.contains_key(&index) || self.pending.get(&index).is_some_and(|p| p.src != src)
    }

    fn initiation(
        &mut self,
        from: PeerAddr,
        sender: Index,
        signed: &[u8],
        mac1: &[u8],
        now: Instant,
    ) -> Outcome {
        let Some(receiver) = self.find_by_mac1(signed, mac1) else {
            return Outcome::Drop(Drop::UnknownReceiver);
        };
        // Session index collision: drop it, WireGuard retries with a new index
        if self.index_taken(sender, from) {
            return Outcome::Drop(Drop::IndexCollision);
        }
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&sender) {
            return Outcome::Drop(Drop::TableFull);
        }
        let started = self.started.get(&(from, receiver)).map(|(at, _)| *at);
        let meets = started.or_else(|| self.other_ends_handshake(receiver, from));
        let probed = self.members[receiver].probed;
        let (bound, candidates) = match (self.members[receiver].bound, probed) {
            _ if meets.is_some() => (None, meets.into_iter().collect()),
            (_, Some((at, _))) if self.may_be_device(from) => (None, vec![PeerAddr::Udp(at)]),
            (Some(bound), _) => (Some(bound), Vec::new()),
            (None, _) => (None, self.candidates_for(receiver, from)),
        };
        let outcome = match (bound, candidates.as_slice()) {
            (Some(dest), _) => Outcome::Forward(dest),
            // Stay in the pending table first, until the other end's handshake initiation takes it
            // as a candidate address
            (None, []) => Outcome::Drop(Drop::ReceiverUnbound),
            (None, [dest]) => Outcome::Forward(*dest),
            (None, _) => Outcome::ForwardEach(candidates.clone()),
        };
        self.pending.insert(
            sender,
            Pending {
                src: from,
                receiver,
                candidates,
                at: now,
            },
        );
        outcome
    }

    /// Where a `dial-only` receiver's own latest handshake with the member at `from` came from, while
    /// it waits for its response. A member's binding is one for all its links and may be a standby
    /// connection, from which it takes nothing while no link uses it (design/mesh.md section 5.3);
    /// its own handshake says where this link is.
    fn other_ends_handshake(&self, receiver: usize, from: PeerAddr) -> Option<PeerAddr> {
        let to = &self.members[receiver];
        if !to.learns() {
            return None;
        }
        self.pending
            .values()
            .filter(|p| {
                p.src != from
                    && p.receiver != receiver
                    && to.is_at(p.src)
                    && self.members[p.receiver].is_at(from)
                    && self.connections.contains(&pair(receiver, p.receiver))
            })
            .max_by_key(|p| p.at)
            .map(|p| p.src)
    }

    /// Whether a handshake from `from` can be a device's, which does not say who sent it: over plain
    /// UDP, and from where no member is known to be.
    fn may_be_device(&self, from: PeerAddr) -> bool {
        let PeerAddr::Udp(at) = from else {
            return false;
        };
        self.members.iter().any(Member::is_device)
            && !self.members.iter().any(|m| {
                !m.is_device()
                    && (m.bound == Some(from)
                        || m.assigned == Some(at)
                        || m.probed.is_some_and(|(probed, _)| probed == at))
            })
    }

    /// Where a `receiver` that has no address yet might be: the source of the handshake initiation
    /// it sent. Its handshake initiation took one of its allocated peers as the receiver and is
    /// still in the pending table.
    fn candidates_for(&self, receiver: usize, from: PeerAddr) -> Vec<PeerAddr> {
        let mut out = Vec::new();
        for p in self.pending.values() {
            if out.len() >= MAX_CANDIDATES {
                break;
            }
            if p.src != from
                && p.receiver != receiver
                && self.connections.contains(&pair(receiver, p.receiver))
                && !out.contains(&p.src)
            {
                out.push(p.src);
            }
        }
        out
    }

    fn response(
        &mut self,
        from: PeerAddr,
        sender: Index,
        receiver: Index,
        signed: &[u8],
        mac1: &[u8],
        now: Instant,
    ) -> Outcome {
        let Some(initiator) = self.find_by_mac1(signed, mac1) else {
            return Outcome::Drop(Drop::UnknownReceiver);
        };
        let Some(pending) = self.pending.get(&receiver) else {
            return Outcome::Drop(Drop::NoPending);
        };
        let responder = pending.receiver;
        // A handshake response is accepted only from the responder's current bound address, or from
        // the addresses the initiation was forwarded to instead
        let from_responder = if pending.candidates.is_empty() {
            self.members[responder].bound == Some(from)
        } else {
            pending.candidates.contains(&from)
        };
        if !from_responder {
            return Outcome::Drop(Drop::ResponseFromUnbound);
        }
        if !self.connections.contains(&pair(initiator, responder)) {
            return Outcome::Drop(Drop::NotAssigned);
        }
        if self.sessions.contains_key(&sender) || self.pending.contains_key(&sender) {
            return Outcome::Drop(Drop::IndexCollision);
        }
        if self.sessions.len() + 2 > MAX_SESSIONS {
            return Outcome::Drop(Drop::TableFull);
        }
        // The peer sent a response to the initiator's address: each end's session goes back to
        // where its handshake message came from; a `dial-only` end is bound there as well (rate
        // limited, then confirmed later by data on the new address)
        let new_addr = pending.src;
        let with_device =
            self.members[initiator].is_device() || self.members[responder].is_device();
        if with_device {
            // A device's binding moves when the rate limit lets it, without holding up the session;
            // a machine's is for its member links (design/devices.md section 7)
            for (member, addr) in [(initiator, new_addr), (responder, from)] {
                if self.members[member].is_device() && self.may_bind(member, addr, now) {
                    self.bind(member, addr, now);
                }
            }
        } else {
            if !self.may_bind(initiator, new_addr, now) || !self.may_bind(responder, from, now) {
                return Outcome::Drop(Drop::BindRateLimited);
            }
            self.bind(initiator, new_addr, now);
            self.bind(responder, from, now);
        }
        self.pending.remove(&receiver);
        let session = |members: &[Member], owner: usize, addr: PeerAddr, other: Index| Session {
            owner,
            at: now,
            addr: if members[owner].local {
                SessionAddr::Binding
            } else {
                SessionAddr::At(addr)
            },
            other: with_device.then_some(other),
        };
        let (mine, theirs) = (
            session(&self.members, initiator, new_addr, sender),
            session(&self.members, responder, from, receiver),
        );
        self.sessions.insert(receiver, mine);
        self.sessions.insert(sender, theirs);
        Outcome::Forward(new_addr)
    }

    /// Whether a response binds `member` at `addr`. Where its latest probes came from, which its token
    /// vouches for, it is bound at once: a member whose path fails takes the relay over one port and
    /// may move to another a moment later. Any other address may be forged, so such changes are rate
    /// limited (design/mesh.md section 5.2).
    fn may_bind(&self, member: usize, addr: PeerAddr, now: Instant) -> bool {
        let m = &self.members[member];
        !m.learns()
            || m.is_at(addr)
            || !m
                .last_change
                .is_some_and(|t| now.saturating_duration_since(t) < BIND_MIN_INTERVAL)
    }

    fn bind(&mut self, member: usize, addr: PeerAddr, now: Instant) {
        let m = &mut self.members[member];
        if m.learns() && m.bound != Some(addr) {
            if m.unconfirmed.replace((m.bound, now)).is_none() {
                self.unconfirmed_count += 1;
            }
            m.bound = Some(addr);
            m.last_change = Some(now);
        }
    }

    /// Hot path for WireGuard data packets: skips the member scan when no binding is unconfirmed,
    /// performs a single session lookup, and enters device roaming only for device sessions.
    fn handle_data(&mut self, from: PeerAddr, receiver: Index, now: Instant) -> Outcome {
        if self.unconfirmed_count > 0 {
            self.confirm_binding(from);
        }
        let Some(session) = self.sessions.get_mut(&receiver) else {
            return Outcome::Drop(Drop::UnknownIndex);
        };
        session.at = now;
        let owner = session.owner;
        let addr = session.addr;
        let other = session.other;
        if let Some(other) = other {
            self.follow_device_other(from, other, now);
        }
        match addr {
            SessionAddr::At(dest) => {
                if !self.moves.is_empty()
                    && let Some(m) = self.moves.get(&(owner, dest))
                {
                    Outcome::ForwardEach(vec![dest, m.to])
                } else {
                    Outcome::Forward(dest)
                }
            }
            SessionAddr::Binding => match self.members[owner].bound {
                Some(dest) => Outcome::Forward(dest),
                None => Outcome::Drop(Drop::ReceiverUnbound),
            },
            SessionAddr::Reconnecting => Outcome::Drop(Drop::ReceiverUnbound),
        }
    }

    fn forward_to_owner(&mut self, receiver: Index, now: Instant) -> Outcome {
        let Some(session) = self.sessions.get_mut(&receiver) else {
            return Outcome::Drop(Drop::UnknownIndex);
        };
        session.at = now;
        match session.addr {
            SessionAddr::At(dest) => {
                if !self.moves.is_empty()
                    && let Some(m) = self.moves.get(&(session.owner, dest))
                {
                    Outcome::ForwardEach(vec![dest, m.to])
                } else {
                    Outcome::Forward(dest)
                }
            }
            SessionAddr::Binding => match self.members[session.owner].bound {
                Some(dest) => Outcome::Forward(dest),
                None => Outcome::Drop(Drop::ReceiverUnbound),
            },
            SessionAddr::Reconnecting => Outcome::Drop(Drop::ReceiverUnbound),
        }
    }

    /// Data arrived on the new address: the binding is confirmed.
    fn confirm_binding(&mut self, from: PeerAddr) {
        for m in &mut self.members {
            if m.bound == Some(from) && m.unconfirmed.take().is_some() {
                self.unconfirmed_count -= 1;
                if self.unconfirmed_count == 0 {
                    break;
                }
            }
        }
    }

    /// Follows a device that changed networks (design/devices.md section 7): data for `receiver`
    /// comes from the other end (`other`) of that session. When that is a device and the data comes
    /// from another address than its session's, what goes back is sent to both, until the new
    /// address sends while the old one has been silent for [`FOLLOW_CONFIRM`].
    fn follow_device_other(&mut self, from: PeerAddr, other: Index, now: Instant) {
        let Some(back) = self.sessions.get(&other) else {
            return;
        };
        let (device, SessionAddr::At(old)) = (back.owner, back.addr) else {
            return;
        };
        if !self.members[device].is_device() {
            return;
        }
        if old == from {
            if !self.moves.is_empty() {
                self.moves.remove(&(device, old));
            }
            return;
        }
        let m = self.moves.entry((device, old)).or_insert(Move {
            to: from,
            since: now,
        });
        if m.to != from {
            *m = Move {
                to: from,
                since: now,
            };
        } else if now.saturating_duration_since(m.since) >= FOLLOW_CONFIRM {
            self.moves.remove(&(device, old));
            self.move_sessions(device, old, from);
            if self.members[device].bound == Some(old) {
                self.members[device].bound = Some(from);
                if self.members[device].unconfirmed.take().is_some() {
                    self.unconfirmed_count -= 1;
                }
            }
        }
    }

    /// Sessions with a device that go to `owner` at `old` go to `new`.
    fn move_sessions(&mut self, owner: usize, old: PeerAddr, new: PeerAddr) {
        for s in self.sessions.values_mut() {
            if s.owner == owner && s.other.is_some() && s.addr == SessionAddr::At(old) {
                s.addr = SessionAddr::At(new);
            }
        }
    }

    fn probe(&mut self, from: PeerAddr, packet: &[u8], now_ms: u64) -> Outcome {
        match self.verify_probe(from, packet, now_ms) {
            Some((member, sent_ms, reply)) => {
                self.learn_probed(member, from, sent_ms);
                Outcome::Reply(reply)
            }
            None => Outcome::Drop(Drop::BadProbe),
        }
    }

    /// A `dial-only` member's probe says where it is; one sent before the latest, such as a replayed
    /// one, says nothing. Over plain UDP it comes from the member's WireGuard port, where a device's
    /// handshakes reach it too, and the member's sessions with devices follow it.
    fn learn_probed(&mut self, member: usize, from: PeerAddr, sent_ms: u64) {
        let m = &mut self.members[member];
        if !m.learns() {
            return;
        }
        let at = match from {
            PeerAddr::Udp(at) => at,
            PeerAddr::Tls(conn) => {
                if m.tls.is_none_or(|(_, latest)| sent_ms > latest) {
                    m.tls = Some((conn, sent_ms));
                }
                return;
            }
            PeerAddr::Obfs(at) => {
                if m.obfs.is_none_or(|(_, latest)| sent_ms > latest) {
                    m.obfs = Some((at, sent_ms));
                }
                return;
            }
        };
        if m.probed.is_some_and(|(_, latest)| sent_ms <= latest) {
            return;
        }
        let before = m.probed.replace((at, sent_ms));
        if let Some((old, _)) = before
            && old != at
        {
            self.move_sessions(member, PeerAddr::Udp(old), from);
        }
    }

    /// Verifies a relay probe and returns the member that sent it, when, and the reply. The reply echoes
    /// the WireGuard address bound for this member, which is its mapped address (design/mesh.md
    /// section 6.1): the probe itself is sent from the mesh's own port, so its source is
    /// not the WireGuard mapping. When no UDP address is bound yet, the probe's source is echoed;
    /// over TLS and the obfuscated port there is no mapped address: the transport's socket is not
    /// WireGuard's.
    fn verify_probe(
        &self,
        from: PeerAddr,
        packet: &[u8],
        now_ms: u64,
    ) -> Option<(usize, u64, Vec<u8>)> {
        let head = OuterProbe::peek(packet)?;
        let index = self.members.iter().position(|m| m.key_id == head.key_id)?;
        let member = &self.members[index];
        let key = member.probe_key.as_ref()?;
        let probe = OuterProbe::verify(packet, key, now_ms)?;
        if probe.kind != RELAY_PROBE {
            return None;
        }
        let observed = match (member.bound, from) {
            (Some(PeerAddr::Udp(bound)), _) => bound,
            (_, PeerAddr::Udp(addr)) => addr,
            (_, PeerAddr::Tls(_) | PeerAddr::Obfs(_)) => probe::UNSPECIFIED,
        };
        let reply = probe.reply(member.key_id, observed).encode(key);
        Some((index, probe.sent_ms, reply.to_vec()))
    }

    /// A through probe (design/mesh.md section 5.1, ADR 0029): from a member whose token checks, to the
    /// other end of a link assigned here, forwarded as is to where that member's WireGuard traffic
    /// goes. Where it came from is kept for the reply.
    fn through_probe(
        &mut self,
        from: PeerAddr,
        packet: &[u8],
        now: Instant,
        now_ms: u64,
    ) -> Outcome {
        let Some(head) = Through::peek(packet) else {
            return Outcome::Drop(Drop::BadProbe);
        };
        let (sender, receiver) = match self.checked_link(head.sender, head.receiver, |token| {
            Through::verify_relay(packet, token, now_ms).is_some()
        }) {
            Ok(link) => link,
            Err(reason) => return Outcome::Drop(reason),
        };
        let Some(dest) = self.members[receiver].bound else {
            return Outcome::Drop(Drop::ReceiverUnbound);
        };
        let key = (sender, receiver, head.seq);
        if self.through.len() >= MAX_THROUGH && !self.through.contains_key(&key) {
            return Outcome::Drop(Drop::TableFull);
        }
        self.through.insert(key, (from, now));
        Outcome::Forward(dest)
    }

    fn position(&self, id: KeyId) -> Option<usize> {
        self.members.iter().position(|m| m.key_id == id)
    }

    /// The sender and receiver of a message between members, once the sender's token for this relay
    /// checks and the two have a link assigned here.
    fn checked_link(
        &self,
        sender: KeyId,
        receiver: KeyId,
        checks: impl FnOnce(&ProbeKey) -> bool,
    ) -> Result<(usize, usize), Drop> {
        let (Some(sender), Some(receiver)) = (self.position(sender), self.position(receiver))
        else {
            return Err(Drop::BadProbe);
        };
        if !self.members[sender].probe_key.as_ref().is_some_and(checks) {
            return Err(Drop::BadProbe);
        }
        if sender == receiver || !self.connections.contains(&pair(sender, receiver)) {
            return Err(Drop::NotAssigned);
        }
        Ok((sender, receiver))
    }

    /// A key request (design/mesh.md section 5.1, ADR 0039): forwarded as is, from a member whose
    /// token checks, to the other end of a link assigned here. The receiver judges whether it is new.
    fn key_request(&mut self, from: PeerAddr, packet: &[u8], now: Instant) -> Outcome {
        let Some(head) = KeyHeader::peek(packet) else {
            return Outcome::Drop(Drop::BadProbe);
        };
        let (sender, receiver) = match self.checked_link(head.sender, head.receiver, |token| {
            kex::verify_relay(packet, token)
        }) {
            Ok(link) => link,
            Err(reason) => return Outcome::Drop(reason),
        };
        // Devices run plain WireGuard
        if self.members[receiver].is_device() {
            return Outcome::Drop(Drop::NotAssigned);
        }
        let to = self.members[receiver].asked_at();
        if to.is_empty() {
            return Outcome::Drop(Drop::ReceiverUnbound);
        }
        let key = (sender, receiver, head.number);
        if self.asked.len() >= MAX_KEY_REQUESTS && !self.asked.contains_key(&key) {
            return Outcome::Drop(Drop::TableFull);
        }
        self.asked.insert(
            key,
            Asked {
                source: from,
                to: to.clone(),
                starts: head.starts,
                at: now,
            },
        );
        match to.as_slice() {
            [dest] => Outcome::Forward(*dest),
            _ => Outcome::ForwardEach(to),
        }
    }

    /// A key response: forwarded once to where the request came from, and only when it comes from an
    /// address that request was forwarded to. When the pair starts, the asking member's handshake
    /// follows at once and goes to that same address.
    fn key_response(&mut self, from: PeerAddr, packet: &[u8], now: Instant) -> Outcome {
        let Some(head) = KeyHeader::peek(packet) else {
            return Outcome::Drop(Drop::BadProbe);
        };
        let (Some(replier), Some(sender)) =
            (self.position(head.sender), self.position(head.receiver))
        else {
            return Outcome::Drop(Drop::UnexpectedReply);
        };
        let key = (sender, replier, head.number);
        if !self.asked.get(&key).is_some_and(|a| a.to.contains(&from)) {
            return Outcome::Drop(Drop::UnexpectedReply);
        }
        let Some(asked) = self.asked.remove(&key) else {
            return Outcome::Drop(Drop::UnexpectedReply);
        };
        if (asked.starts || head.starts) && self.started.len() < MAX_KEY_REQUESTS {
            self.started.insert((asked.source, replier), (from, now));
        }
        Outcome::Forward(asked.source)
    }

    /// A through reply: forwarded once to where the probe it answers came from, and only when it comes
    /// from the address that probe was forwarded to.
    fn through_reply(&mut self, from: PeerAddr, packet: &[u8]) -> Outcome {
        let Some(head) = Through::peek(packet) else {
            return Outcome::Drop(Drop::BadProbe);
        };
        let (Some(replier), Some(sender)) =
            (self.position(head.sender), self.position(head.receiver))
        else {
            return Outcome::Drop(Drop::UnexpectedReply);
        };
        if self.members[replier].bound != Some(from) {
            return Outcome::Drop(Drop::UnexpectedReply);
        }
        match self.through.remove(&(sender, replier, head.seq)) {
            Some((source, _)) => Outcome::Forward(source),
            None => Outcome::Drop(Drop::UnexpectedReply),
        }
    }

    /// The first message on a TLS connection (design/mesh.md section 5.3): it must be an
    /// authenticated relay probe, from which the member is identified. On success returns the probe
    /// reply; when this member has no address yet, its address is this connection (the token
    /// already proves its identity). A member keeps one TLS connection to a relay: its sessions
    /// over TLS move to the newest.
    pub fn authenticate(&mut self, conn: ConnId, packet: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        if packet.first() != Some(&RELAY_PROBE) {
            return None;
        }
        let (index, sent_ms, reply) = self.verify_probe(PeerAddr::Tls(conn), packet, now_ms)?;
        self.learn_probed(index, PeerAddr::Tls(conn), sent_ms);
        let member = &mut self.members[index];
        if member.bound.is_none() {
            member.bound = Some(PeerAddr::Tls(conn));
        }
        for s in self.sessions.values_mut().filter(|s| s.owner == index) {
            if matches!(
                s.addr,
                SessionAddr::Reconnecting | SessionAddr::At(PeerAddr::Tls(_))
            ) {
                s.addr = SessionAddr::At(PeerAddr::Tls(conn));
            }
        }
        Some(reply)
    }

    /// A TLS connection closed: the member bound to it has no address, and is bound again when it
    /// reconnects and authenticates or via a handshake response; the sessions over it wait for
    /// its next connection.
    pub fn closed(&mut self, conn: ConnId) {
        let gone = Some(PeerAddr::Tls(conn));
        for m in &mut self.members {
            if m.bound == gone {
                m.bound = None;
                if m.unconfirmed.take().is_some() {
                    self.unconfirmed_count -= 1;
                }
            }
            if m.tls.is_some_and(|(at, _)| at == conn) {
                m.tls = None;
            }
            if m.unconfirmed.is_some_and(|(previous, _)| previous == gone) {
                m.unconfirmed = None;
                self.unconfirmed_count -= 1;
            }
        }
        for s in self.sessions.values_mut() {
            if s.addr == SessionAddr::At(PeerAddr::Tls(conn)) {
                s.addr = SessionAddr::Reconnecting;
            }
        }
        self.pending.retain(|_, p| p.src != PeerAddr::Tls(conn));
    }

    /// Called periodically: removes expired entries and restores bindings that were not confirmed.
    pub fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.at) < PENDING_TTL);
        self.sessions
            .retain(|_, s| now.saturating_duration_since(s.at) < SESSION_IDLE);
        self.through
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < THROUGH_TTL);
        self.asked
            .retain(|_, a| now.saturating_duration_since(a.at) < KEY_REQUEST_TTL);
        self.started
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < START_TTL);
        if !self.moves.is_empty() {
            let sessions = &self.sessions;
            self.moves.retain(|(device, old), _| {
                sessions
                    .values()
                    .any(|s| s.owner == *device && s.addr == SessionAddr::At(*old))
            });
        }
        if self.unconfirmed_count > 0 {
            for m in &mut self.members {
                if let Some((previous, at)) = m.unconfirmed
                    && now.saturating_duration_since(at) >= BIND_CONFIRM
                {
                    m.bound = previous;
                    m.unconfirmed = None;
                    self.unconfirmed_count -= 1;
                }
            }
        }
    }

    /// The state to save: learned bindings and established entries with where each goes
    /// (design/mesh.md section 5.2). Only session indexes and addresses, no keys. TLS connections
    /// do not exist after a restart, so only UDP and obfuscated addresses are saved.
    pub fn snapshot(&self, now: Instant) -> RelayState {
        RelayState {
            v: STATE_V1,
            bindings: self
                .members
                .iter()
                .filter(|m| m.learns())
                .filter_map(|m| {
                    let (address, obfs) = saved_addr(m.bound?)?;
                    Some(Binding {
                        public_key: m.public_key,
                        address,
                        obfs,
                        assigned: m.assigned,
                    })
                })
                .collect(),
            sessions: self
                .sessions
                .iter()
                .map(|(index, s)| {
                    // A session at its owner's binding follows the binding restored, or the
                    // address the assignment gives then; one with a device keeps its address, by
                    // which it follows the device
                    let saved = match s.addr {
                        SessionAddr::At(addr)
                            if s.other.is_some() || self.members[s.owner].bound != Some(addr) =>
                        {
                            saved_addr(addr)
                        }
                        _ => None,
                    };
                    SavedSession {
                        index: *index,
                        owner: self.members[s.owner].public_key,
                        idle_ms: u64::try_from(now.saturating_duration_since(s.at).as_millis())
                            .unwrap_or(u64::MAX),
                        address: saved.map(|(a, _)| a),
                        obfs: saved.is_some_and(|(_, obfs)| obfs),
                        other: s.other,
                    }
                })
                .collect(),
            probed: self
                .members
                .iter()
                .filter_map(|m| {
                    let (address, sent_ms) = m.probed?;
                    Some(SavedProbe {
                        public_key: m.public_key,
                        address,
                        sent_ms,
                    })
                })
                .collect(),
        }
    }

    /// Restores saved state. Only members still in the allocation are restored, a binding only for
    /// a member whose address the relay learns and while the allocation gives the address it gave
    /// when it was saved; expired or conflicting entries are dropped.
    pub fn restore(&mut self, state: &RelayState, now: Instant) {
        if state.v != STATE_V1 {
            return;
        }
        let find = |members: &[Member], key: &X25519PublicKey| {
            members.iter().position(|m| m.public_key == *key)
        };
        for b in &state.bindings {
            if let Some(i) = find(&self.members, &b.public_key)
                && self.members[i].learns()
                && self.members[i].assigned == b.assigned
            {
                self.members[i].bound = Some(restored_addr(b.address, b.obfs));
            }
        }
        for p in &state.probed {
            if let Some(i) = find(&self.members, &p.public_key)
                && self.members[i].learns()
                && !self.members[i].is_device()
            {
                self.members[i].probed = Some((p.address, p.sent_ms));
            }
        }
        for saved in &state.sessions {
            let idle = Duration::from_millis(saved.idle_ms);
            let Some(owner) = find(&self.members, &saved.owner) else {
                continue;
            };
            if idle >= SESSION_IDLE
                || self.sessions.len() >= MAX_SESSIONS
                || self.sessions.contains_key(&saved.index)
            {
                continue;
            }
            let at = now.checked_sub(idle).unwrap_or(now);
            let addr = match saved.address {
                Some(a) if !self.members[owner].local => {
                    SessionAddr::At(restored_addr(a, saved.obfs))
                }
                _ => SessionAddr::Binding,
            };
            self.sessions.insert(
                saved.index,
                Session {
                    owner,
                    at,
                    addr,
                    other: saved.other,
                },
            );
        }
    }

    pub fn table_sizes(&self) -> (usize, usize) {
        (self.pending.len(), self.sessions.len())
    }

    /// Applies a changed assignment in place (design/mesh.md section 5.2): members that remain keep
    /// their binding and their sessions, members that are gone lose theirs, and handshakes still
    /// pending are dropped (WireGuard retries them). A `public` member is bound where the
    /// assignment puts it, and its sessions that went to its old address follow it there. An
    /// invalid assignment leaves the relay as it was.
    pub fn reassign(
        &mut self,
        members: &[AssignedMember],
        connections: &[(X25519PublicKey, X25519PublicKey)],
    ) -> Result<(), AssignmentError> {
        let mut next = Self::new(members, connections)?;
        let old: HashMap<X25519PublicKey, usize> = self
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| (m.public_key, i))
            .collect();
        let mut moved = HashMap::new();
        // A `public` member whose address changed (section 5.4): its address before
        let mut left: HashMap<usize, PeerAddr> = HashMap::new();
        for (i, m) in next.members.iter_mut().enumerate() {
            let Some(&o) = old.get(&m.public_key) else {
                continue;
            };
            moved.insert(o, i);
            let before = &self.members[o];
            if m.learns() && !m.is_device() {
                m.probed = before.probed;
                m.tls = before.tls;
                m.obfs = before.obfs;
            }
            if m.learns() && before.bound.is_some() {
                m.bound = before.bound;
                m.unconfirmed = before.unconfirmed;
                if m.unconfirmed.is_some() {
                    next.unconfirmed_count += 1;
                }
                m.last_change = before.last_change;
            } else if let Some(previous) = before.bound
                && !before.learns()
                && before.bound != m.bound
            {
                left.insert(o, previous);
            }
        }
        // A session with a device names its other end, so it goes with its link at once
        let unlinked: HashSet<Index> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.other
                    .and_then(|other| self.sessions.get(&other))
                    .is_some_and(
                        |other| match (moved.get(&s.owner), moved.get(&other.owner)) {
                            (Some(a), Some(b)) => !next.connections.contains(&pair(*a, *b)),
                            _ => true,
                        },
                    )
            })
            .map(|(index, _)| *index)
            .collect();
        next.sessions = self
            .sessions
            .drain()
            .filter(|(index, _)| !unlinked.contains(index))
            .filter_map(|(index, s)| {
                let owner = *moved.get(&s.owner)?;
                let addr = match (s.addr, left.get(&s.owner)) {
                    (SessionAddr::At(a), Some(previous)) if a == *previous => SessionAddr::Binding,
                    (addr, _) => addr,
                };
                Some((
                    index,
                    Session {
                        owner,
                        at: s.at,
                        addr,
                        other: s.other,
                    },
                ))
            })
            .collect();
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wg::tests::{data, initiation, response};
    use nett_mesh::probe::{OuterReply, RELAY_REPLY};

    const A: [u8; 32] = [1; 32];
    const B: [u8; 32] = [2; 32];
    const C: [u8; 32] = [3; 32];
    const D: [u8; 32] = [4; 32];
    const E: [u8; 32] = [5; 32];

    fn sock(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    fn addr(s: &str) -> PeerAddr {
        PeerAddr::Udp(sock(s))
    }

    /// A is `public` (its address is delivered with the allocation), B and C are `dial-only`; only
    /// A-B is allocated.
    fn relay() -> Relay {
        let member = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: X25519PublicKey::from_bytes(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        Relay::new(
            &[
                member(A, Some("198.51.100.1:41820")),
                member(B, None),
                member(C, None),
            ],
            &[(
                X25519PublicKey::from_bytes(A),
                X25519PublicKey::from_bytes(B),
            )],
        )
        .expect("assignment")
    }

    fn handshake(r: &mut Relay, b_addr: &str, now: Instant, b_idx: Index, a_idx: Index) {
        assert_eq!(
            r.handle(addr(b_addr), &initiation(b_idx, &A), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        assert_eq!(
            r.handle(
                addr("198.51.100.1:41820"),
                &response(a_idx, b_idx, &B),
                now,
                0
            ),
            Outcome::Forward(addr(b_addr))
        );
    }

    #[test]
    fn the_relay_bounds_its_own_handshake_work() {
        let mut members: Vec<_> = (0..=1024u32)
            .map(|n| {
                let mut key = [0; 32];
                key[..4].copy_from_slice(&n.to_le_bytes());
                AssignedMember {
                    public_key: X25519PublicKey::from_bytes(key),
                    address: None,
                    obfs: false,
                    token: Some(ProbeToken([211; 32])),
                }
            })
            .collect();
        assert!(matches!(
            Relay::new(&members, &[]),
            Err(AssignmentError::TooManyMembers(1025))
        ));
        members.pop();
        Relay::new(&members, &[]).expect("1024 allocated members");
    }

    #[test]
    fn a_relay_assignment_hides_its_probe_token() {
        let assigned = AssignedMember {
            public_key: X25519PublicKey::from_bytes(A),
            address: None,
            obfs: false,
            token: Some(ProbeToken([211; 32])),
        };
        let text = format!("{assigned:?}");
        assert!(!text.contains("211, 211"));
    }

    #[test]
    fn forwards_handshake_and_data_and_binds_dial_only_member() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        // A → B: delivered by receiver index 11 (B's) to the address B was just bound to
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Forward(addr("203.0.113.5:50000"))
        );
        assert_eq!(
            r.handle(addr("203.0.113.5:50000"), &data(22), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        assert_eq!(
            r.handle(addr("203.0.113.5:50000"), &data(33), now, 0),
            Outcome::Drop(Drop::UnknownIndex)
        );
    }

    #[test]
    fn a_new_assignment_keeps_the_links_that_remain() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        let key = X25519PublicKey::from_bytes;
        let member = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: key(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        // C joins with a link to A; B and A keep their link, binding and sessions
        r.reassign(
            &[
                member(C, None),
                member(B, None),
                member(A, Some("198.51.100.1:41820")),
            ],
            &[(key(A), key(B)), (key(A), key(C))],
        )
        .expect("reassigned");
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Forward(addr("203.0.113.5:50000")),
            "the session to B survives"
        );
        assert_eq!(
            r.handle(addr("203.0.113.5:50000"), &data(22), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        // B's link is removed: its sessions go with it
        r.reassign(
            &[member(A, Some("198.51.100.1:41820")), member(C, None)],
            &[(key(A), key(C))],
        )
        .expect("reassigned");
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Drop(Drop::UnknownIndex)
        );
        // An invalid assignment changes nothing
        assert!(r.reassign(&[member(A, None)], &[(key(A), key(D))]).is_err());
        assert_eq!(r.members.len(), 2);
    }

    #[test]
    fn rejects_unassigned_pairs_and_unknown_receivers() {
        let mut r = relay();
        let now = Instant::now();
        // C has no allocation with A: A's response is not accepted
        assert!(matches!(
            r.handle(addr("203.0.113.9:1"), &initiation(5, &A), now, 0),
            Outcome::Forward(_)
        ));
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &response(6, 5, &C), now, 0),
            Outcome::Drop(Drop::NotAssigned)
        );
        // The receiver is not any member
        assert_eq!(
            r.handle(addr("203.0.113.9:1"), &initiation(7, &[9; 32]), now, 0),
            Outcome::Drop(Drop::UnknownReceiver)
        );
    }

    /// D and E are both `dial-only` and neither has an address yet.
    fn dial_only_pair() -> Relay {
        let member = |k: [u8; 32]| AssignedMember {
            public_key: X25519PublicKey::from_bytes(k),
            address: None,
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        Relay::new(
            &[member(D), member(E), member(C)],
            &[(
                X25519PublicKey::from_bytes(D),
                X25519PublicKey::from_bytes(E),
            )],
        )
        .expect("assignment")
    }

    #[test]
    fn two_unbound_dial_only_members_meet() {
        let mut r = dial_only_pair();
        let now = Instant::now();
        let (d, e) = (addr("203.0.113.4:40000"), addr("192.0.2.5:50000"));
        // D arrives first: E's address is unknown, so the handshake initiation stays in the pending
        // table
        assert_eq!(
            r.handle(d, &initiation(41, &E), now, 0),
            Outcome::Drop(Drop::ReceiverUnbound)
        );
        // E's handshake initiation is forwarded to the address D might be at; D replies from there
        // and both ends are bound together
        assert_eq!(
            r.handle(e, &initiation(51, &D), now, 0),
            Outcome::Forward(d)
        );
        assert_eq!(
            r.handle(d, &response(42, 51, &E), now, 0),
            Outcome::Forward(e)
        );
        assert_eq!(r.handle(d, &data(51), now, 0), Outcome::Forward(e));
        assert_eq!(r.handle(e, &data(42), now, 0), Outcome::Forward(d));
    }

    /// Both members keep a standby connection to the relay, which authenticated before anything else
    /// came, and both now choose the relay over plain UDP. On each of them WireGuard drops what
    /// comes in on the standby connection, so the handshake meets where the other's own came from:
    /// the same over the obfuscated port.
    #[test]
    fn two_members_that_left_their_standby_connections_meet() {
        for over in [PeerAddr::Udp, PeerAddr::Obfs] {
            let mut r = dial_only_pair();
            let now = Instant::now();
            let (d, e) = (
                over(sock("203.0.113.4:40000")),
                over(sock("192.0.2.5:50000")),
            );
            for (member, conn, at) in [(4, 4, d), (5, 5, e)] {
                assert!(matches!(
                    r.handle(at, &own_probe(member, 1_000), now, 1_000),
                    Outcome::Reply(_)
                ));
                // The standby connection's probe is the later one
                assert!(
                    r.authenticate(ConnId(conn), &own_probe(member, 1_001), 1_001)
                        .is_some()
                );
            }
            assert_eq!(
                r.handle(d, &initiation(41, &E), now, 1_001),
                Outcome::Forward(PeerAddr::Tls(ConnId(5))),
                "nothing says yet that E has left its connection"
            );
            assert_eq!(
                r.handle(e, &initiation(51, &D), now, 1_001),
                Outcome::Forward(d)
            );
            assert_eq!(
                r.handle(d, &response(42, 51, &E), now, 1_001),
                Outcome::Forward(e)
            );
            assert_eq!(r.handle(d, &data(51), now, 1_001), Outcome::Forward(e));
            assert_eq!(r.handle(e, &data(42), now, 1_001), Outcome::Forward(d));
        }
    }

    /// A handshake of the receiver's with someone else, and one from an address that is not the
    /// receiver's, say nothing about where this pair meets.
    #[test]
    fn only_the_other_ends_own_handshake_moves_this_one() {
        let mut r = dial_only_pair();
        let now = Instant::now();
        let (d, e) = (addr("203.0.113.4:40000"), addr("192.0.2.5:50000"));
        for (member, conn, at) in [(4, 4, d), (5, 5, e)] {
            r.handle(at, &own_probe(member, 1_000), now, 1_000);
            assert!(
                r.authenticate(ConnId(conn), &own_probe(member, 1_001), 1_001)
                    .is_some()
            );
        }
        r.handle(d, &initiation(41, &C), now, 1_001);
        r.handle(addr("198.51.100.66:1"), &initiation(43, &E), now, 1_001);
        assert_eq!(
            r.handle(e, &initiation(51, &D), now, 1_001),
            Outcome::Forward(PeerAddr::Tls(ConnId(4)))
        );
    }

    #[test]
    fn unbound_responder_must_answer_from_a_candidate() {
        let mut r = dial_only_pair();
        let now = Instant::now();
        let (d, e) = (addr("203.0.113.4:40000"), addr("192.0.2.5:50000"));
        r.handle(d, &initiation(41, &E), now, 0);
        r.handle(e, &initiation(51, &D), now, 0);
        assert_eq!(
            r.handle(addr("198.51.100.66:1"), &response(42, 51, &E), now, 0),
            Outcome::Drop(Drop::ResponseFromUnbound)
        );
        // A handshake initiation that was never forwarded (D's) does not get the responder's
        // address
        assert_eq!(
            r.handle(e, &response(52, 41, &D), now, 0),
            Outcome::Drop(Drop::ResponseFromUnbound)
        );
        // A handshake initiation whose receiver is a member not allocated to D (C): the source is
        // not a candidate address of D
        let mut r = dial_only_pair();
        r.handle(addr("198.51.100.3:1"), &initiation(61, &C), now, 0);
        assert_eq!(
            r.handle(e, &initiation(51, &D), now, 0),
            Outcome::Drop(Drop::ReceiverUnbound)
        );
    }

    #[test]
    fn response_must_come_from_the_bound_address() {
        let mut r = relay();
        let now = Instant::now();
        r.handle(addr("203.0.113.5:50000"), &initiation(11, &A), now, 0);
        assert_eq!(
            r.handle(addr("192.0.2.66:41820"), &response(22, 11, &B), now, 0),
            Outcome::Drop(Drop::ResponseFromUnbound)
        );
    }

    #[test]
    fn index_collisions_drop_the_newcomer() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        assert_eq!(
            r.handle(addr("203.0.113.7:50000"), &initiation(22, &A), now, 0),
            Outcome::Drop(Drop::IndexCollision)
        );
    }

    #[test]
    fn rebinding_needs_data_from_the_new_address() {
        let mut r = relay();
        let t0 = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", t0, 11, 22);
        r.handle(addr("203.0.113.5:50000"), &data(22), t0, 0);
        // B changed address and handshook again; afterwards no data arrives on the new address:
        // after 10 seconds the old binding is restored
        let t1 = t0 + Duration::from_secs(30);
        handshake(&mut r, "203.0.113.6:50001", t1, 13, 24);
        r.expire(t1 + BIND_CONFIRM);
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), t1 + BIND_CONFIRM, 0),
            Outcome::Forward(addr("203.0.113.5:50000"))
        );
    }

    #[test]
    fn rebinding_is_rate_limited() {
        let mut r = relay();
        let t0 = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", t0, 11, 22);
        r.handle(addr("203.0.113.6:50001"), &initiation(13, &A), t0, 0);
        assert_eq!(
            r.handle(
                addr("198.51.100.1:41820"),
                &response(24, 13, &B),
                t0 + Duration::from_millis(500),
                0
            ),
            Outcome::Drop(Drop::BindRateLimited)
        );
    }

    /// B loses its direct path, takes the relay over plain UDP and a moment later over another of the
    /// relay's ports, which it has probed there: its own probe says that it is there, so the second
    /// handshake completes at once. An address no probe of its came from waits.
    #[test]
    fn a_member_moves_at_once_to_where_its_probe_came_from() {
        let mut r = relay();
        let t0 = Instant::now();
        let a = addr("198.51.100.1:41820");
        let (udp, obfs) = (
            addr("203.0.113.5:50000"),
            PeerAddr::Obfs(sock("203.0.113.5:50001")),
        );
        for at in [udp, obfs] {
            assert!(matches!(
                r.handle(at, &own_probe(2, 1_000), t0, 1_000),
                Outcome::Reply(_)
            ));
        }
        handshake(&mut r, "203.0.113.5:50000", t0, 11, 22);
        let t1 = t0 + Duration::from_millis(26);
        r.handle(obfs, &initiation(13, &A), t1, 1_026);
        assert_eq!(
            r.handle(a, &response(24, 13, &B), t1, 1_026),
            Outcome::Forward(obfs)
        );
        assert_eq!(r.handle(a, &data(13), t1, 1_026), Outcome::Forward(obfs));
        r.handle(addr("203.0.113.6:50002"), &initiation(15, &A), t1, 1_026);
        assert_eq!(
            r.handle(a, &response(26, 15, &B), t1, 1_026),
            Outcome::Drop(Drop::BindRateLimited)
        );
    }

    #[test]
    fn expires_idle_entries() {
        let mut r = relay();
        let t0 = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", t0, 11, 22);
        r.handle(addr("203.0.113.9:1"), &initiation(40, &A), t0, 0);
        assert_eq!(r.table_sizes(), (1, 2));
        r.expire(t0 + PENDING_TTL);
        assert_eq!(r.table_sizes(), (0, 2));
        r.expire(t0 + SESSION_IDLE);
        assert_eq!(r.table_sizes(), (0, 0));
    }

    /// The relay's own machine is assigned its WireGuard port on loopback (design/mesh.md section
    /// 5.1): that address holds over a binding learned or saved before, such as the public address
    /// an older mesh assigned.
    #[test]
    fn the_relays_own_machine_stays_on_loopback() {
        let key = X25519PublicKey::from_bytes;
        let member = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: key(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        let (public, local) = ("198.51.100.1:41820", "127.0.0.1:41820");
        let now = Instant::now();
        let links = [(key(A), key(B))];
        let mut r =
            Relay::new(&[member(A, Some(public)), member(B, None)], &links).expect("assignment");
        let saved = r.snapshot(now);
        r.reassign(&[member(A, Some(local)), member(B, None)], &links)
            .expect("reassigned");
        let b = "203.0.113.5:50000";
        assert_eq!(
            r.handle(addr(b), &initiation(11, &A), now, 0),
            Outcome::Forward(addr(local))
        );
        assert_eq!(
            r.handle(addr(local), &response(22, 11, &B), now, 0),
            Outcome::Forward(addr(b))
        );
        // A handshake that A starts through its public address, back through the cloud's gateway,
        // is answered there, and A stays on loopback
        assert_eq!(
            r.handle(addr(public), &initiation(33, &B), now, 0),
            Outcome::Forward(addr(b))
        );
        assert_eq!(
            r.handle(addr(b), &response(44, 33, &A), now, 0),
            Outcome::Forward(addr(public))
        );
        assert_eq!(
            r.handle(addr(b), &data(33), now, 0),
            Outcome::Forward(addr(local))
        );
        // After a restart the saved binding is restored, and A stays on loopback
        let mut restarted =
            Relay::new(&[member(A, Some(local)), member(B, None)], &links).expect("assignment");
        restarted.restore(&saved, now);
        assert_eq!(
            restarted.handle(addr("203.0.113.5:50000"), &initiation(12, &A), now, 0),
            Outcome::Forward(addr(local))
        );
    }

    /// A `public` member that moves (design/mesh.md section 5.4) is bound where the new assignment
    /// puts it: it answers the handshakes forwarded to it, so no handshake would teach the relay
    /// its new address. A session it started from another socket stays there.
    #[test]
    fn a_member_whose_assigned_address_changed_is_bound_there() {
        let key = X25519PublicKey::from_bytes;
        let member = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: key(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        let links = [(key(A), key(B))];
        let mut r = relay();
        let now = Instant::now();
        let b = "203.0.113.5:50000";
        handshake(&mut r, b, now, 11, 22);
        // A starts a handshake from another socket: that session goes back there
        let socket = "198.51.100.1:50123";
        assert_eq!(
            r.handle(addr(socket), &initiation(33, &B), now, 0),
            Outcome::Forward(addr(b))
        );
        assert_eq!(
            r.handle(addr(b), &response(44, 33, &A), now, 0),
            Outcome::Forward(addr(socket))
        );
        // The same assigned address changes nothing
        r.reassign(
            &[member(A, Some("198.51.100.1:41820")), member(B, None)],
            &links,
        )
        .expect("reassigned");
        assert_eq!(
            r.handle(addr(b), &data(33), now, 0),
            Outcome::Forward(addr(socket))
        );
        assert_eq!(
            r.handle(addr(b), &data(22), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        // A's WireGuard port moves: the sessions at its port and the handshakes for it go to the
        // new port, the one from the other socket stays
        let moved = "198.51.100.1:41850";
        r.reassign(&[member(A, Some(moved)), member(B, None)], &links)
            .expect("reassigned");
        assert_eq!(
            r.handle(addr(b), &data(22), now, 0),
            Outcome::Forward(addr(moved))
        );
        assert_eq!(
            r.handle(addr(b), &data(33), now, 0),
            Outcome::Forward(addr(socket))
        );
        assert_eq!(
            r.handle(addr(b), &initiation(55, &A), now, 0),
            Outcome::Forward(addr(moved))
        );
        assert_eq!(
            r.handle(addr(moved), &response(66, 55, &B), now, 0),
            Outcome::Forward(addr(b))
        );
        // B's binding, learned, stays
        assert_eq!(
            r.handle(addr(moved), &data(11), now, 0),
            Outcome::Forward(addr(b))
        );
    }

    /// A binding saved before the member moved is not restored over its new assigned address.
    #[test]
    fn a_saved_binding_yields_to_a_changed_assignment() {
        let key = X25519PublicKey::from_bytes;
        let member = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: key(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        let mut r = relay();
        let now = Instant::now();
        let b = "203.0.113.5:50000";
        handshake(&mut r, b, now, 11, 22);
        let saved = r.snapshot(now);
        let moved = "198.51.100.1:41850";
        let mut restarted = Relay::new(
            &[member(A, Some(moved)), member(B, None)],
            &[(key(A), key(B))],
        )
        .expect("assignment");
        restarted.restore(&saved, now);
        assert_eq!(
            restarted.handle(addr(b), &data(22), now, 0),
            Outcome::Forward(addr(moved))
        );
        assert_eq!(
            restarted.handle(addr(moved), &data(11), now, 0),
            Outcome::Forward(addr(b)),
            "B's binding is restored"
        );
    }

    #[test]
    fn restored_state_keeps_forwarding() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        let saved = r.snapshot(now + Duration::from_secs(1));
        let text = serde_json::to_string(&saved).expect("serialize");
        // Restart: the new relay has only the allocation and no index table; after restoring, data
        // in both directions is forwarded as usual
        let mut restarted = relay();
        assert_eq!(
            restarted.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Drop(Drop::UnknownIndex)
        );
        restarted.restore(&serde_json::from_str(&text).expect("parse"), now);
        assert_eq!(
            restarted.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Forward(addr("203.0.113.5:50000"))
        );
        assert_eq!(
            restarted.handle(addr("203.0.113.5:50000"), &data(22), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        // Entries that have already expired are not restored
        let mut stale = relay();
        stale.restore(&r.snapshot(now + SESSION_IDLE), now);
        assert_eq!(stale.table_sizes(), (0, 0));
    }

    #[test]
    fn answers_authenticated_probes_only() {
        let mut r = relay();
        let key = ProbeKey::from_token(&[2; 32]);
        let id = KeyId::of(&B);
        let probe = OuterProbe {
            kind: RELAY_PROBE,
            key_id: id,
            seq: 4,
            sent_ms: 1_000,
        };
        let from = addr("203.0.113.5:40000");
        let Outcome::Reply(reply) = r.probe(from, &probe.encode(&key), 1_000) else {
            panic!("expected a reply");
        };
        let decoded = OuterReply::verify(&reply, &key).expect("valid reply");
        assert_eq!(
            (decoded.kind, decoded.seq, decoded.observed),
            (RELAY_REPLY, 4, sock("203.0.113.5:40000"))
        );
        // Use another member's token
        let wrong = probe.encode(&ProbeKey::from_token(&[3; 32]));
        assert_eq!(r.probe(from, &wrong, 1_000), Outcome::Drop(Drop::BadProbe));
        // Expired
        assert_eq!(
            r.probe(from, &probe.encode(&key), 100_000),
            Outcome::Drop(Drop::BadProbe)
        );
    }

    /// A through probe from B to A (ADR 0029): the member checksum is opaque to the relay.
    fn through(seq: u32, sender: &[u8; 32], receiver: &[u8; 32], token: u8) -> Vec<u8> {
        Through {
            kind: THROUGH_PROBE,
            sender: KeyId::of(sender),
            seq,
            sent_ms: 1_000,
            receiver: KeyId::of(receiver),
        }
        .encode_probe(
            &ProbeKey::from_token(&[9; 32]),
            &ProbeKey::from_token(&[token; 32]),
        )
        .to_vec()
    }

    #[test]
    fn through_probes_reach_the_peers_bound_address_and_one_reply_comes_back() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        let a = addr("198.51.100.1:41820");
        // B probes through the relay from its TLS connection: forwarded to A's WireGuard address
        let tls = PeerAddr::Tls(ConnId(3));
        assert_eq!(
            r.handle(tls, &through(5, &B, &A, 2), now, 1_000),
            Outcome::Forward(a)
        );
        let reply = Through::peek(&through(5, &B, &A, 2))
            .expect("probe")
            .encode_reply(&ProbeKey::from_token(&[9; 32]))
            .to_vec();
        // Only from where the probe went, and only once, back to where it came from
        assert_eq!(
            r.handle(addr("198.51.100.9:41820"), &reply, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
        assert_eq!(r.handle(a, &reply, now, 1_000), Outcome::Forward(tls));
        assert_eq!(
            r.handle(a, &reply, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
        // A reply to a probe never forwarded goes nowhere
        let unasked = Through::peek(&through(6, &B, &A, 2))
            .expect("probe")
            .encode_reply(&ProbeKey::from_token(&[9; 32]));
        assert_eq!(
            r.handle(a, &unasked, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
        // A forwarded probe waits for its reply for 2 seconds only
        assert_eq!(
            r.handle(tls, &through(7, &B, &A, 2), now, 1_000),
            Outcome::Forward(a)
        );
        r.expire(now + THROUGH_TTL);
        let late = Through::peek(&through(7, &B, &A, 2))
            .expect("probe")
            .encode_reply(&ProbeKey::from_token(&[9; 32]));
        assert_eq!(
            r.handle(a, &late, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
    }

    #[test]
    fn through_probes_need_the_senders_token_an_assigned_link_and_a_bound_receiver() {
        let mut r = relay();
        let now = Instant::now();
        let from = addr("203.0.113.5:40000");
        // B to A before B is bound: A's address comes with the assignment, so it is forwarded
        assert_eq!(
            r.handle(from, &through(1, &B, &A, 2), now, 1_000),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        // A to B: B has no address yet
        assert_eq!(
            r.handle(
                addr("198.51.100.1:41820"),
                &through(2, &A, &B, 1),
                now,
                1_000
            ),
            Outcome::Drop(Drop::ReceiverUnbound)
        );
        // Another member's token, a stale send time, a pair not assigned, an unknown receiver
        assert_eq!(
            r.handle(from, &through(3, &B, &A, 3), now, 1_000),
            Outcome::Drop(Drop::BadProbe)
        );
        assert_eq!(
            r.handle(from, &through(3, &B, &A, 2), now, 100_000),
            Outcome::Drop(Drop::BadProbe)
        );
        assert_eq!(
            r.handle(from, &through(4, &C, &A, 3), now, 1_000),
            Outcome::Drop(Drop::NotAssigned)
        );
        assert_eq!(
            r.handle(from, &through(5, &B, &D, 2), now, 1_000),
            Outcome::Drop(Drop::BadProbe)
        );
    }

    /// A key request from `sender` for `receiver` as it goes to the relay, and its response: the
    /// members' checksums are opaque to the relay.
    fn key_messages(
        number: u64,
        starts: [bool; 2],
        sender: &[u8; 32],
        receiver: &[u8; 32],
        token: u8,
    ) -> (Vec<u8>, Vec<u8>) {
        let message = |kind, starts, from, to, len| {
            let mut b = vec![0u8; len];
            KeyHeader {
                kind,
                starts,
                sender: KeyId::of(from),
                receiver: KeyId::of(to),
                number,
                sent_ms: 1_000,
            }
            .write(&mut b);
            b
        };
        let request = message(KEY_REQUEST, starts[0], sender, receiver, kex::REQUEST_LEN);
        (
            kex::relayed(&request, &ProbeKey::from_token(&[token; 32])),
            message(KEY_RESPONSE, starts[1], receiver, sender, kex::RESPONSE_LEN),
        )
    }

    /// A relay probe of `member`, whose token is its number.
    fn own_probe(member: u8, sent_ms: u64) -> Vec<u8> {
        OuterProbe {
            kind: RELAY_PROBE,
            key_id: KeyId::of(&[member; 32]),
            seq: 1,
            sent_ms,
        }
        .encode(&ProbeKey::from_token(&[member; 32]))
        .to_vec()
    }

    #[test]
    fn key_requests_reach_the_peer_and_one_response_comes_back() {
        let mut r = relay();
        let now = Instant::now();
        let (a, b) = (addr("198.51.100.1:41820"), addr("203.0.113.5:50000"));
        let (request, response) = key_messages(7, [true; 2], &B, &A, 2);
        // The same request again, as B sends while it waits, is forwarded again
        for _ in 0..2 {
            assert_eq!(r.handle(b, &request, now, 1_000), Outcome::Forward(a));
        }
        // Only from where the request went, and only once, back to where it came from
        assert_eq!(
            r.handle(addr("198.51.100.9:41820"), &response, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
        assert_eq!(r.handle(a, &response, now, 1_000), Outcome::Forward(b));
        assert_eq!(
            r.handle(a, &response, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
        // A request waits for its response as long as B sends it
        assert_eq!(r.handle(b, &request, now, 1_000), Outcome::Forward(a));
        r.expire(now + KEY_REQUEST_TTL);
        assert_eq!(
            r.handle(a, &response, now, 1_000),
            Outcome::Drop(Drop::UnexpectedReply)
        );
    }

    #[test]
    fn key_requests_need_the_senders_token_and_an_assigned_link() {
        let mut r = relay();
        let now = Instant::now();
        let from = addr("203.0.113.5:40000");
        let mut ask = |sender, receiver, token| {
            let (request, _) = key_messages(1, [true; 2], sender, receiver, token);
            r.handle(from, &request, now, 1_000)
        };
        assert_eq!(ask(&B, &A, 3), Outcome::Drop(Drop::BadProbe));
        assert_eq!(ask(&C, &A, 3), Outcome::Drop(Drop::NotAssigned));
        assert_eq!(ask(&B, &D, 2), Outcome::Drop(Drop::BadProbe));
        assert_eq!(ask(&B, &B, 2), Outcome::Drop(Drop::NotAssigned));
        // Nothing has been heard from B, which is `dial-only`
        assert_eq!(ask(&A, &B, 1), Outcome::Drop(Drop::ReceiverUnbound));
        // One sent directly has no checksum for a relay
        let (request, _) = key_messages(1, [true; 2], &B, &A, 2);
        assert_eq!(
            r.handle(from, &request[..kex::REQUEST_LEN], now, 1_000),
            Outcome::Drop(Drop::BadProbe)
        );
    }

    /// B started again somewhere else and has made no handshake there: a key request reaches it
    /// where its probes come from, over each transport, and A's handshake then goes where B
    /// answered. The address B had before gets neither.
    #[test]
    fn a_pair_starts_where_the_key_exchange_went() {
        let mut r = relay();
        let now = Instant::now();
        let a = addr("198.51.100.1:41820");
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        let now = now + BIND_MIN_INTERVAL;
        let (udp, tls) = (addr("203.0.113.6:50001"), PeerAddr::Tls(ConnId(3)));
        assert!(
            r.authenticate(ConnId(3), &own_probe(2, 1_000), 1_000)
                .is_some()
        );
        let (request, answer) = key_messages(1, [false, true], &A, &B, 1);
        assert_eq!(r.handle(a, &request, now, 1_000), Outcome::Forward(tls));
        assert!(matches!(
            r.handle(udp, &own_probe(2, 1_001), now, 1_001),
            Outcome::Reply(_)
        ));
        assert_eq!(
            r.handle(a, &request, now, 1_000),
            Outcome::ForwardEach(vec![udp, tls])
        );
        assert_eq!(r.handle(tls, &answer, now, 1_000), Outcome::Forward(a));
        assert_eq!(
            r.handle(a, &initiation(33, &B), now, 1_000),
            Outcome::Forward(tls)
        );
        let reply = response(44, 33, &A);
        assert_eq!(r.handle(tls, &reply, now, 1_000), Outcome::Forward(a));
        assert_eq!(
            r.handle(a, &data(44), now, 1_000),
            Outcome::Forward(tls),
            "B's session is where it answered"
        );
        // From then on the handshakes go where the last one was
        r.handle(tls, &data(33), now, 1_000);
        r.expire(now + START_TTL);
        assert_eq!(
            r.handle(a, &initiation(55, &B), now + START_TTL, 1_000),
            Outcome::Forward(tls)
        );
        // A closed connection is nowhere to reach B
        r.closed(ConnId(3));
        assert_eq!(r.handle(a, &request, now, 1_000), Outcome::Forward(udp));
    }

    /// The renewal of a key in use leaves the pair's path alone.
    #[test]
    fn a_renewed_key_moves_no_handshake() {
        let mut r = relay();
        let now = Instant::now();
        let (a, b) = (addr("198.51.100.1:41820"), addr("203.0.113.5:50000"));
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        assert!(
            r.authenticate(ConnId(3), &own_probe(2, 1_000), 1_000)
                .is_some()
        );
        let (request, response) = key_messages(1, [false; 2], &A, &B, 1);
        let tls = PeerAddr::Tls(ConnId(3));
        assert_eq!(r.handle(a, &request, now, 1_000), Outcome::Forward(tls));
        assert_eq!(r.handle(tls, &response, now, 1_000), Outcome::Forward(a));
        assert_eq!(
            r.handle(a, &initiation(33, &B), now, 1_000),
            Outcome::Forward(b)
        );
    }

    #[test]
    fn probe_replies_echo_the_bound_wireguard_address() {
        let mut r = relay();
        let now = Instant::now();
        handshake(&mut r, "203.0.113.5:50000", now, 11, 22);
        let key = ProbeKey::from_token(&[2; 32]);
        let probe = OuterProbe {
            kind: RELAY_PROBE,
            key_id: KeyId::of(&B),
            seq: 1,
            sent_ms: 1_000,
        };
        // The probe is sent from the mesh's own port; what is echoed is the WireGuard
        // mapping bound during the handshake
        let Outcome::Reply(reply) = r.probe(addr("203.0.113.5:40999"), &probe.encode(&key), 1_000)
        else {
            panic!("expected a reply");
        };
        let decoded = OuterReply::verify(&reply, &key).expect("valid reply");
        assert_eq!(decoded.observed, sock("203.0.113.5:50000"));
    }

    #[test]
    fn tls_connection_authenticates_with_the_first_probe() {
        let mut r = relay();
        let now = Instant::now();
        let conn = ConnId(7);
        let key = ProbeKey::from_token(&[2; 32]);
        let probe = OuterProbe {
            kind: RELAY_PROBE,
            key_id: KeyId::of(&B),
            seq: 1,
            sent_ms: 1_000,
        };
        // Not a probe, or wrong token: neither authenticates
        assert_eq!(r.authenticate(conn, &initiation(11, &A), 1_000), None);
        let wrong = probe.encode(&ProbeKey::from_token(&[9; 32]));
        assert_eq!(r.authenticate(conn, &wrong, 1_000), None);
        // After B authenticates, the connection is B's address: the handshake A sends to B is
        // delivered over this connection
        let reply = r
            .authenticate(conn, &probe.encode(&key), 1_000)
            .expect("authenticated");
        let decoded = OuterReply::verify(&reply, &key).expect("valid reply");
        assert_eq!(decoded.observed, probe::UNSPECIFIED);
        let tls = PeerAddr::Tls(conn);
        assert_eq!(
            r.handle(tls, &initiation(11, &A), now, 0),
            Outcome::Forward(addr("198.51.100.1:41820"))
        );
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &response(22, 11, &B), now, 0),
            Outcome::Forward(tls)
        );
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Forward(tls)
        );
        // Connection closed: B has no address, and data sent to it is dropped; after it reconnects
        // and authenticates it is restored
        r.closed(conn);
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Drop(Drop::ReceiverUnbound)
        );
        let again = ConnId(8);
        r.authenticate(again, &probe.encode(&key), 1_000)
            .expect("authenticated");
        assert_eq!(
            r.handle(addr("198.51.100.1:41820"), &data(11), now, 0),
            Outcome::Forward(PeerAddr::Tls(again))
        );
        // Only UDP addresses are saved
        assert!(
            r.snapshot(now)
                .bindings
                .iter()
                .all(|b| b.public_key != X25519PublicKey::from_bytes(B))
        );
    }

    /// A relay on D's machine; T is `public` with its own obfuscated port, V is `dial-only`; links
    /// T-D and T-V.
    fn obfs_relay() -> Relay {
        let key = X25519PublicKey::from_bytes;
        let member = |k: [u8; 32], a: Option<&str>, obfs: bool| AssignedMember {
            public_key: key(k),
            address: a.map(sock),
            obfs,
            token: Some(ProbeToken([k[0]; 32])),
        };
        Relay::new(
            &[
                member(D, Some("127.0.0.1:41820"), false),
                member(C, Some(T_OBFS), true),
                member(E, None, false),
            ],
            &[(key(C), key(D)), (key(C), key(E))],
        )
        .expect("assignment")
    }

    /// T's own obfuscated port, where the assignment puts it.
    const T_OBFS: &str = "192.0.2.5:42101";

    /// A `public` member that decides a path through the relay on its peer's machine starts that
    /// handshake from its transport's own socket, not from its obfuscated port. That session's
    /// traffic goes back to that socket, while what other members send it still goes to the port
    /// the assignment gives: on the member, the transport's socket carries only the paths it chose
    /// itself, and WireGuard drops what comes in on it while no path uses it (design/mesh.md
    /// sections 5.2 and 5.3).
    #[test]
    fn a_session_a_public_member_starts_from_another_socket_leaves_its_binding() {
        let (t, d, v) = (C, D, E);
        let mut r = obfs_relay();
        let now = Instant::now();
        let t_own = PeerAddr::Obfs(sock(T_OBFS));
        let t_socket = PeerAddr::Obfs(sock("192.0.2.5:51001"));
        let local = addr("127.0.0.1:41820");
        // T moves its link with D through D's relay: its handshake and the session's data come
        // back to the socket it used
        assert_eq!(
            r.handle(t_socket, &initiation(1, &d), now, 0),
            Outcome::Forward(local)
        );
        assert_eq!(
            r.handle(local, &response(2, 1, &t), now, 0),
            Outcome::Forward(t_socket)
        );
        assert_eq!(
            r.handle(local, &data(1), now, 0),
            Outcome::Forward(t_socket)
        );
        // V's handshake with T, its through probe and its data still go to T's own port, and T
        // answers from there
        let v_socket = PeerAddr::Obfs(sock("203.0.113.7:40001"));
        assert_eq!(
            r.handle(v_socket, &initiation(3, &t), now, 0),
            Outcome::Forward(t_own)
        );
        assert_eq!(
            r.handle(t_own, &response(4, 3, &v), now, 0),
            Outcome::Forward(v_socket)
        );
        assert_eq!(
            r.handle(v_socket, &data(4), now, 0),
            Outcome::Forward(t_own)
        );
        assert_eq!(
            r.handle(v_socket, &through(5, &v, &t, v[0]), now, 1_000),
            Outcome::Forward(t_own)
        );
        // T's own session keeps its socket
        assert_eq!(
            r.handle(local, &data(1), now, 0),
            Outcome::Forward(t_socket)
        );
    }

    /// A `public` member's session over TLS waits while its connection is down and moves to the
    /// next one it authenticates; others keep reaching it at its assigned address.
    #[test]
    fn a_public_members_tls_session_moves_to_its_next_connection() {
        let (t, d, v) = (C, D, E);
        let mut r = obfs_relay();
        let now = Instant::now();
        let local = addr("127.0.0.1:41820");
        let probe = |seq| {
            OuterProbe {
                kind: RELAY_PROBE,
                key_id: KeyId::of(&t),
                seq,
                sent_ms: 1_000,
            }
            .encode(&ProbeKey::from_token(&[t[0]; 32]))
        };
        let first = ConnId(1);
        r.authenticate(first, &probe(1), 1_000)
            .expect("authenticated");
        r.handle(PeerAddr::Tls(first), &initiation(1, &d), now, 0);
        assert_eq!(
            r.handle(local, &response(2, 1, &t), now, 0),
            Outcome::Forward(PeerAddr::Tls(first))
        );
        r.closed(first);
        assert_eq!(
            r.handle(local, &data(1), now, 0),
            Outcome::Drop(Drop::ReceiverUnbound)
        );
        let second = ConnId(2);
        r.authenticate(second, &probe(2), 1_000)
            .expect("authenticated");
        assert_eq!(
            r.handle(local, &data(1), now, 0),
            Outcome::Forward(PeerAddr::Tls(second))
        );
        let v_socket = PeerAddr::Obfs(sock("203.0.113.7:40001"));
        assert_eq!(
            r.handle(v_socket, &initiation(3, &t), now, 0),
            Outcome::Forward(PeerAddr::Obfs(sock(T_OBFS)))
        );
        assert_eq!(
            r.handle(PeerAddr::Obfs(sock(T_OBFS)), &response(4, 3, &v), now, 0),
            Outcome::Forward(v_socket)
        );
    }

    /// Obfuscated addresses outlive a restart as UDP ones do: a `dial-only` member's binding and a
    /// session a `public` member started from its transport's socket (design/mesh.md section 5.2).
    #[test]
    fn obfuscated_addresses_survive_a_restart() {
        let (t, d, v) = (C, D, E);
        let mut r = obfs_relay();
        let now = Instant::now();
        let local = addr("127.0.0.1:41820");
        let t_socket = PeerAddr::Obfs(sock("192.0.2.5:51001"));
        let v_socket = PeerAddr::Obfs(sock("203.0.113.7:40001"));
        r.handle(t_socket, &initiation(1, &d), now, 0);
        r.handle(local, &response(2, 1, &t), now, 0);
        r.handle(v_socket, &initiation(3, &t), now, 0);
        r.handle(PeerAddr::Obfs(sock(T_OBFS)), &response(4, 3, &v), now, 0);
        let text = serde_json::to_string(&r.snapshot(now)).expect("serialize");
        let mut restarted = obfs_relay();
        restarted.restore(&serde_json::from_str(&text).expect("parse"), now);
        assert_eq!(
            restarted.handle(local, &data(1), now, 0),
            Outcome::Forward(t_socket)
        );
        assert_eq!(
            restarted.handle(PeerAddr::Obfs(sock(T_OBFS)), &data(3), now, 0),
            Outcome::Forward(v_socket)
        );
        assert_eq!(
            restarted.handle(v_socket, &data(4), now, 0),
            Outcome::Forward(PeerAddr::Obfs(sock(T_OBFS)))
        );
        // V's binding: a handshake T starts toward it reaches it
        assert_eq!(
            restarted.handle(PeerAddr::Obfs(sock(T_OBFS)), &initiation(5, &v), now, 0),
            Outcome::Forward(v_socket)
        );
    }

    const P: [u8; 32] = [6; 32];
    const PHONE: &str = "198.51.100.77:51820";
    const HOME: &str = "203.0.113.4:41820";
    const PUBLIC: &str = "198.51.100.1:41820";

    fn device_assignment(
        links: &[([u8; 32], [u8; 32])],
    ) -> (Vec<AssignedMember>, Vec<(X25519PublicKey, X25519PublicKey)>) {
        let member = |k: [u8; 32], a: Option<&str>, token: bool| AssignedMember {
            public_key: X25519PublicKey::from_bytes(k),
            address: a.map(sock),
            obfs: false,
            token: token.then(|| ProbeToken([k[0]; 32])),
        };
        let key = X25519PublicKey::from_bytes;
        (
            vec![
                member(A, Some(PUBLIC), true),
                member(D, None, true),
                member(P, None, false),
            ],
            links.iter().map(|(a, b)| (key(*a), key(*b))).collect(),
        )
    }

    /// The device P is linked with A (`public`) and D (`dial-only`), which are linked too.
    fn device_relay() -> Relay {
        let (members, links) = device_assignment(&[(A, D), (P, A), (P, D)]);
        Relay::new(&members, &links).expect("assignment")
    }

    fn probe_from(r: &mut Relay, from: &str, sent_ms: u64) {
        let probe = OuterProbe {
            kind: RELAY_PROBE,
            key_id: KeyId::of(&D),
            seq: 1,
            sent_ms,
        };
        let packet = probe.encode(&ProbeKey::from_token(&[D[0]; 32]));
        assert!(matches!(
            r.handle(addr(from), &packet, Instant::now(), sent_ms),
            Outcome::Reply(_)
        ));
    }

    /// The device's session with D: 61 is the device's index, 42 D's.
    fn device_session(r: &mut Relay, now: Instant) {
        assert_eq!(
            r.handle(addr(PHONE), &initiation(61, &D), now, 0),
            Outcome::Forward(addr(HOME))
        );
        assert_eq!(
            r.handle(addr(HOME), &response(42, 61, &P), now, 0),
            Outcome::Forward(addr(PHONE))
        );
    }

    /// A `dial-only` member that never handshook through this relay is reached where its latest
    /// probe came from; an older probe, such as a replayed one, moves nothing (design/devices.md
    /// section 7)
    #[test]
    fn a_device_reaches_a_dial_only_member_where_its_probes_come_from() {
        let mut r = device_relay();
        let now = Instant::now();
        assert_eq!(
            r.handle(addr(PHONE), &initiation(60, &D), now, 0),
            Outcome::Drop(Drop::ReceiverUnbound),
            "nothing says where the member is"
        );
        probe_from(&mut r, HOME, 10_000);
        probe_from(&mut r, "192.0.2.66:1", 9_000);
        probe_from(&mut r, "192.0.2.66:1", 10_000);
        device_session(&mut r, now);
        assert_eq!(
            r.handle(addr(PHONE), &data(42), now, 0),
            Outcome::Forward(addr(HOME))
        );
        assert_eq!(
            r.handle(addr(HOME), &data(61), now, 0),
            Outcome::Forward(addr(PHONE))
        );
        // Its NAT mapping changed: the next probe moves the session with the device along
        let moved = "203.0.113.4:50001";
        probe_from(&mut r, moved, 11_000);
        assert_eq!(
            r.handle(addr(PHONE), &data(42), now, 0),
            Outcome::Forward(addr(moved))
        );
    }

    /// A member opens a connection to the device where the device's latest handshake came from.
    #[test]
    fn a_member_reaches_a_device_at_its_binding() {
        let mut r = device_relay();
        let now = Instant::now();
        assert_eq!(
            r.handle(addr(PHONE), &initiation(62, &A), now, 0),
            Outcome::Forward(addr(PUBLIC))
        );
        assert_eq!(
            r.handle(addr(PUBLIC), &response(12, 62, &P), now, 0),
            Outcome::Forward(addr(PHONE))
        );
        assert_eq!(
            r.handle(addr(HOME), &initiation(43, &P), now, 0),
            Outcome::Forward(addr(PHONE))
        );
        assert_eq!(
            r.handle(addr(PHONE), &response(63, 43, &D), now, 0),
            Outcome::Forward(addr(HOME))
        );
    }

    /// The member's links with other members keep the binding they chose, on another transport here,
    /// while the device's traffic goes to the WireGuard port.
    #[test]
    fn a_devices_session_leaves_the_members_binding_alone() {
        let mut r = device_relay();
        let now = Instant::now();
        let obfs = PeerAddr::Obfs(sock("203.0.113.4:37000"));
        assert_eq!(
            r.handle(obfs, &initiation(41, &A), now, 0),
            Outcome::Forward(addr(PUBLIC))
        );
        assert_eq!(
            r.handle(addr(PUBLIC), &response(11, 41, &D), now, 0),
            Outcome::Forward(obfs)
        );
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, now);
        // A's next handshake, and its data, still go over the obfuscated port
        assert_eq!(
            r.handle(addr(PUBLIC), &initiation(13, &D), now, 0),
            Outcome::Forward(obfs)
        );
        assert_eq!(
            r.handle(addr(PUBLIC), &data(41), now, 0),
            Outcome::Forward(obfs)
        );
        // A device cannot answer for the member from elsewhere
        assert_eq!(
            r.handle(addr(PHONE), &response(64, 13, &A), now, 0),
            Outcome::Drop(Drop::ResponseFromUnbound)
        );
    }

    /// A device changes networks without a handshake: what goes back is sent to both addresses, for
    /// each of its sessions, until the old one has been silent (design/devices.md section 7)
    #[test]
    fn a_roaming_devices_sessions_follow_its_data() {
        let mut r = device_relay();
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, start);
        r.handle(addr(PHONE), &initiation(62, &A), start, 0);
        r.handle(addr(PUBLIC), &response(12, 62, &P), start, 0);
        let new = "192.0.2.200:40000";
        let both = Outcome::ForwardEach(vec![addr(PHONE), addr(new)]);
        assert_eq!(
            r.handle(addr(new), &data(42), at(1), 0),
            Outcome::Forward(addr(HOME))
        );
        assert_eq!(r.handle(addr(HOME), &data(61), at(1), 0), both);
        assert_eq!(r.handle(addr(PUBLIC), &data(62), at(1), 0), both);
        // The old address sends again, as when the packet from elsewhere was a replayed one
        r.handle(addr(PHONE), &data(42), at(2), 0);
        assert_eq!(
            r.handle(addr(HOME), &data(61), at(2), 0),
            Outcome::Forward(addr(PHONE))
        );
        // It moves for good
        r.handle(addr(new), &data(42), at(3), 0);
        r.handle(addr(new), &data(42), at(12), 0);
        assert_eq!(r.handle(addr(HOME), &data(61), at(12), 0), both);
        r.handle(addr(new), &data(42), at(13), 0);
        for (from, index) in [(HOME, 61), (PUBLIC, 62)] {
            assert_eq!(
                r.handle(addr(from), &data(index), at(13), 0),
                Outcome::Forward(addr(new))
            );
        }
        // A member's handshake reaches it there too
        assert_eq!(
            r.handle(addr(HOME), &initiation(44, &P), at(13), 0),
            Outcome::Forward(addr(new))
        );
        assert!(r.moves.is_empty());
    }

    /// A machine says where it is with its assignment or its probes: data from elsewhere does not
    /// move its side of a device's session, nor any session between members.
    #[test]
    fn data_does_not_move_a_machines_sessions() {
        let mut r = device_relay();
        let now = Instant::now();
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, now);
        let elsewhere = addr("192.0.2.66:1");
        r.handle(elsewhere, &data(61), now, 0);
        assert_eq!(
            r.handle(addr(PHONE), &data(42), now, 0),
            Outcome::Forward(addr(HOME))
        );
        let mut members = relay();
        handshake(&mut members, "203.0.113.5:50000", now, 11, 22);
        members.handle(elsewhere, &data(22), now, 0);
        assert_eq!(
            members.handle(addr(PUBLIC), &data(11), now, 0),
            Outcome::Forward(addr("203.0.113.5:50000"))
        );
    }

    /// A device that uses a socket per peer, or handshakes again within the rate limit, is not held
    /// up: each session goes back to where its handshake came from.
    #[test]
    fn a_device_with_a_socket_per_peer_is_served() {
        let mut r = device_relay();
        let now = Instant::now();
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, now);
        let second = "198.51.100.77:51999";
        r.handle(addr(second), &initiation(62, &A), now, 0);
        assert_eq!(
            r.handle(addr(PUBLIC), &response(12, 62, &P), now, 0),
            Outcome::Forward(addr(second))
        );
        assert_eq!(
            r.handle(addr(HOME), &data(61), now, 0),
            Outcome::Forward(addr(PHONE))
        );
    }

    /// Hard rule 4: a device's traffic reaches only the machines its links name, and a link that goes
    /// takes its session along at once, as a removed device takes all of its.
    #[test]
    fn a_device_is_forwarded_only_over_its_links() {
        let now = Instant::now();
        let (members, links) = device_assignment(&[(A, D), (P, A)]);
        let mut r = Relay::new(&members, &links).expect("assignment");
        probe_from(&mut r, HOME, 10_000);
        r.handle(addr(PHONE), &initiation(61, &D), now, 0);
        assert_eq!(
            r.handle(addr(HOME), &response(42, 61, &P), now, 0),
            Outcome::Drop(Drop::NotAssigned)
        );

        let mut r = device_relay();
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, now);
        r.handle(addr(PHONE), &initiation(62, &A), now, 0);
        r.handle(addr(PUBLIC), &response(12, 62, &P), now, 0);
        r.reassign(&members, &links).expect("assignment");
        for (from, index) in [(PHONE, 42), (HOME, 61)] {
            assert_eq!(
                r.handle(addr(from), &data(index), now, 0),
                Outcome::Drop(Drop::UnknownIndex)
            );
        }
        assert_eq!(
            r.handle(addr(PHONE), &data(12), now, 0),
            Outcome::Forward(addr(PUBLIC))
        );
        r.reassign(&members[..2], &links[..1]).expect("assignment");
        assert_eq!(r.table_sizes(), (0, 0));
    }

    /// Where the members are and which session is whose survive a new assignment and a restart,
    /// following the device included.
    #[test]
    fn a_devices_session_survives_a_restart() {
        let mut r = device_relay();
        let now = Instant::now();
        probe_from(&mut r, HOME, 10_000);
        device_session(&mut r, now);
        let (members, links) = device_assignment(&[(A, D), (P, A), (P, D)]);
        r.reassign(&members, &links).expect("assignment");
        let text = serde_json::to_string(&r.snapshot(now)).expect("serialize");
        let mut restarted = device_relay();
        restarted.restore(&serde_json::from_str(&text).expect("parse"), now);
        let new = "192.0.2.200:40000";
        assert_eq!(
            restarted.handle(addr(new), &data(42), now, 0),
            Outcome::Forward(addr(HOME))
        );
        assert_eq!(
            restarted.handle(addr(HOME), &data(61), now, 0),
            Outcome::ForwardEach(vec![addr(PHONE), addr(new)])
        );
        probe_from(&mut restarted, "192.0.2.66:1", 9_000);
        assert_eq!(
            restarted.handle(addr(new), &initiation(65, &D), now, 0),
            Outcome::Forward(addr(HOME)),
            "a probe from before the restart moves nothing"
        );
    }

    /// `unconfirmed_count` always matches the number of members with an unconfirmed binding across
    /// bind, confirm, expire, TLS close and reassignment.
    #[test]
    fn unconfirmed_binding_count_stays_exact() {
        let count = |r: &Relay| r.members.iter().filter(|m| m.unconfirmed.is_some()).count();
        let mut r = relay();
        let t0 = Instant::now();
        assert_eq!(r.unconfirmed_count, 0);

        // Bind B via handshake -> unconfirmed_count becomes 1
        let b_addr = addr("203.0.113.5:50000");
        let a_addr = addr("198.51.100.1:41820");
        assert_eq!(
            r.handle(b_addr, &initiation(11, &A), t0, 0),
            Outcome::Forward(a_addr)
        );
        assert_eq!(
            r.handle(a_addr, &response(22, 11, &B), t0, 0),
            Outcome::Forward(b_addr)
        );
        assert_eq!(r.unconfirmed_count, 1);
        assert_eq!(r.unconfirmed_count, count(&r));

        // Reassign keeps unconfirmed_count exact
        let assigned = |k: [u8; 32], a: Option<&str>| AssignedMember {
            public_key: X25519PublicKey::from_bytes(k),
            address: a.map(sock),
            obfs: false,
            token: Some(ProbeToken([k[0]; 32])),
        };
        r.reassign(
            &[
                assigned(A, Some("198.51.100.1:41820")),
                assigned(B, None),
                assigned(C, None),
            ],
            &[(
                X25519PublicKey::from_bytes(A),
                X25519PublicKey::from_bytes(B),
            )],
        )
        .expect("reassign");
        assert_eq!(r.unconfirmed_count, 1);
        assert_eq!(r.unconfirmed_count, count(&r));

        // Data from B confirms -> unconfirmed_count returns to 0
        assert_eq!(r.handle(b_addr, &data(22), t0, 0), Outcome::Forward(a_addr));
        assert_eq!(r.unconfirmed_count, 0);
        assert_eq!(r.unconfirmed_count, count(&r));

        // New binding that expires unconfirmed -> count returns to 0
        let t1 = t0 + BIND_MIN_INTERVAL;
        let b_new = addr("203.0.113.6:50001");
        assert_eq!(
            r.handle(b_new, &initiation(13, &A), t1, 0),
            Outcome::Forward(a_addr)
        );
        assert_eq!(
            r.handle(a_addr, &response(24, 13, &B), t1, 0),
            Outcome::Forward(b_new)
        );
        assert_eq!(r.unconfirmed_count, 1);
        r.expire(t1 + BIND_CONFIRM);
        assert_eq!(r.unconfirmed_count, 0);
        assert_eq!(r.unconfirmed_count, count(&r));

        // Unconfirmed binding over TLS closed -> count returns to 0
        let t2 = t1 + BIND_CONFIRM + BIND_MIN_INTERVAL;
        let tls = PeerAddr::Tls(ConnId(9));
        assert_eq!(
            r.handle(tls, &initiation(15, &A), t2, 0),
            Outcome::Forward(a_addr)
        );
        assert_eq!(
            r.handle(a_addr, &response(26, 15, &B), t2, 0),
            Outcome::Forward(tls)
        );
        assert_eq!(r.unconfirmed_count, 1);
        r.closed(ConnId(9));
        assert_eq!(r.unconfirmed_count, 0);
        assert_eq!(r.unconfirmed_count, count(&r));
    }
}
