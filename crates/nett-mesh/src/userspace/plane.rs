//! Core of the userspace data plane (design/userspace.md section 4): does no I/O. The data plane thread
//! hands it the packets received on the WireGuard port and the TUN, and sends and receives according to
//! the [`Action`] it returns; control commands are executed in the same thread, so state needs no locks.
//!
//! Inbound: open what is obfuscated -> demultiplex -> decrypt -> validate the inner packet -> the source
//! must be within that peer's `AllowedIPs` -> the destination must be this machine -> filter -> TUN.
//! Outbound: TUN -> longest prefix match of the destination address to a peer -> record the connection ->
//! encrypt -> the peer's current endpoint, wrapped where it is obfuscated. A packet that fails any step
//! is dropped with no response.
//!
//! A smart gateway without the kernel's netfilter forwards connections to its advertised prefixes
//! instead (design/mesh.md section 10.2): after the filter, a TCP connection is redirected to the
//! forwarding port and its replies translated back ([`crate::forward::Redirects`]), and a UDP
//! datagram goes out through its flow's socket ([`Action::Forward`]).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::BytesMut;
use nett_core::prefix::IpPrefix;
use nett_core::time::now_ms;
use nett_trust::keys::X25519PublicKey;

use super::filter::Filter;
use super::packet::{self, Transport};
use super::session::{Output, Sessions};
use crate::access::FilterSpec;
use crate::config::{ObfsPadding, ObfsSecret};
use crate::dataplane::{ObfsSpec, PeerSpec, PeerStat, UdpPort};
use crate::dns::NameTable;
use crate::forward::{Flags, Redirects};
use crate::obfs::{ObfsKey, ObfsRng, Obfuscator, Salts};
use crate::port_messages::{WG_PORT_MESSAGES, has_message_length};
use crate::probe::{WG_COOKIE_LEN, WG_COOKIE_REPLY};

/// The maximum number of handshake messages per source IP per second that enter the session layer
/// (design/userspace.md section 4.1). It is higher than the threshold at which the session layer replies
/// with a cookie (100 per second), and the part in between gets a cookie as usual.
pub const HANDSHAKES_PER_SOURCE: u32 = 128;
/// The maximum number of handshake messages per second, summed over all sources, that enter the session
/// layer.
pub const HANDSHAKES_TOTAL: u32 = 2048;
/// The maximum number of entries in the handshake limit's source table; once full, new sources within
/// that second are all over the limit.
pub const HANDSHAKE_SOURCES: usize = 4096;
const BUDGET_WINDOW: Duration = Duration::from_secs(1);

/// Limit on handshake messages: counted per source IP and reset every second. Over-limit ones are dropped
/// before any encryption or decryption, so a flood costs only one receive and one table lookup.
#[derive(Debug)]
struct HandshakeBudget {
    window: Instant,
    total: u32,
    sources: HashMap<IpAddr, u32>,
}

impl HandshakeBudget {
    fn new(now: Instant) -> Self {
        Self {
            window: now,
            total: 0,
            sources: HashMap::new(),
        }
    }

    fn admit(&mut self, from: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.window) >= BUDGET_WINDOW {
            self.window = now;
            self.total = 0;
            self.sources.clear();
        }
        if self.total >= HANDSHAKES_TOTAL {
            return false;
        }
        let full = self.sources.len() >= HANDSHAKE_SOURCES;
        let count = match self.sources.get_mut(&from) {
            Some(count) => count,
            None if full => return false,
            None => self.sources.entry(from).or_insert(0),
        };
        if *count >= HANDSHAKES_PER_SOURCE {
            return false;
        }
        *count += 1;
        self.total += 1;
        true
    }
}

/// Actions for the data plane to perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send from the WireGuard port or the obfuscated port, already wrapped where it is obfuscated.
    Udp {
        port: UdpPort,
        to: SocketAddr,
        datagram: BytesMut,
    },
    /// Write to the TUN, handing it to this machine's protocol stack.
    Tun(BytesMut),
    /// Hand probe messages and copies of cookie replies to the engine with the port
    /// they came in on.
    Probe {
        port: UdpPort,
        from: SocketAddr,
        data: Vec<u8>,
    },
    /// Send `payload` from `member` on to `target` through the flow's socket (design/mesh.md
    /// section 10.2).
    Forward {
        member: SocketAddr,
        target: SocketAddr,
        payload: Vec<u8>,
    },
}

/// One obfuscated port's keys, and the salts of the sealed messages opened with them.
struct Codec {
    key: ObfsSecret,
    padding: ObfsPadding,
    obfuscator: Obfuscator,
    salts: Salts,
}

impl Codec {
    /// `None` for a padding range the format does not take, which the desired state's validation
    /// already refuses.
    fn new(key: &ObfsSecret, padding: ObfsPadding) -> Option<Self> {
        Some(Self {
            key: key.clone(),
            padding,
            obfuscator: Obfuscator::new(&ObfsKey::from_bytes(key.0), padding).ok()?,
            salts: Salts::default(),
        })
    }

    /// Keeps the salts it remembers when the keys stay the same, so a change elsewhere does not let
    /// a recent message be replayed.
    fn reuse(old: Option<Self>, key: &ObfsSecret, padding: ObfsPadding) -> Option<Self> {
        match old {
            Some(c) if c.key == *key && c.padding == padding => Some(c),
            _ => Self::new(key, padding),
        }
    }
}

#[derive(Debug)]
struct Peer {
    key: X25519PublicKey,
    allowed: Vec<IpPrefix>,
    endpoint: Option<SocketAddr>,
    /// The port its endpoint was learned on: an endpoint that came in through this machine's
    /// obfuscated port is answered through it. Set only from a packet WireGuard authenticated, so a
    /// forged source address moves no peer's replies between the ports.
    port: UdpPort,
    rx_bytes: u64,
    tx_bytes: u64,
}

impl Peer {
    fn new(spec: &PeerSpec) -> Self {
        Self {
            key: spec.public_key,
            allowed: spec.allowed_ips.clone(),
            endpoint: spec.endpoint,
            port: UdpPort::WireGuard,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("no peer with this public key")]
pub struct UnknownPeer;

pub struct Plane<S> {
    sessions: S,
    peers: Vec<Peer>,
    /// Public key -> index in `peers`, avoiding linear scans on every packet.
    peer_index: HashMap<X25519PublicKey, usize>,
    /// Host prefixes (`/32` IPv4, `/128` IPv6) -> peer index; a match is always the longest prefix.
    host_routes: HashMap<IpAddr, usize>,
    /// Non-host prefixes sorted descending by prefix length, searched only when `host_routes` misses.
    subnet_routes: Vec<(IpPrefix, usize)>,
    /// Single-entry cache of the most recent outbound destination lookup.
    last_route: Option<(IpAddr, X25519PublicKey)>,
    /// Scratch buffer reused for session outputs across packets.
    outputs: Vec<Output>,
    filter: Filter,
    /// The kernel's netfilter filters and forwards on the TUN (design/userspace.md section 4.2): every
    /// packet whose source WireGuard authenticated is written to it, and the in-process filter is not
    /// asked. Set once the kernel's first rule set is in place; until then the in-process filter
    /// denies.
    netfilter: bool,
    /// This machine's mesh addresses: without the kernel's netfilter, only packets addressed to them
    /// are written to the TUN.
    local: Vec<IpAddr>,
    /// Idle TLS loopback ports: packets coming in from them are dropped (design/mesh.md section 5.3).
    guarded: BTreeSet<u16>,
    handshakes: HandshakeBudget,
    /// The names this machine's own DNS queries are answered from (design/userspace.md section 4).
    names: NameTable,
    /// This machine's obfuscated port (design/userspace.md section 4.1).
    own_obfs: Option<Codec>,
    /// Peers' obfuscated ports this machine reaches from its WireGuard port.
    peer_obfs: HashMap<SocketAddr, Codec>,
    rng: ObfsRng,
    /// Reused for what a datagram opens to.
    opened: Vec<u8>,
    /// The prefixes this machine forwards connections to, without the kernel's netfilter.
    forwarding: Vec<IpPrefix>,
    /// The forwarding port, while it is bound: without it new TCP connections to the prefixes are
    /// dropped.
    forward_port: Option<u16>,
    redirects: Arc<Redirects>,
}

impl<S: Sessions> Plane<S> {
    pub fn new(sessions: S) -> Self {
        Self {
            sessions,
            peers: Vec::new(),
            peer_index: HashMap::new(),
            host_routes: HashMap::new(),
            subnet_routes: Vec::new(),
            last_route: None,
            outputs: Vec::new(),
            filter: Filter::default(),
            netfilter: false,
            local: Vec::new(),
            guarded: BTreeSet::new(),
            handshakes: HandshakeBudget::new(Instant::now()),
            names: NameTable::new(),
            own_obfs: None,
            peer_obfs: HashMap::new(),
            rng: ObfsRng::new(),
            opened: Vec::new(),
            forwarding: Vec::new(),
            forward_port: None,
            redirects: Arc::default(),
        }
    }

    /// The connections redirected to the forwarding port, for the forwarder to look up.
    pub fn redirects(&self) -> Arc<Redirects> {
        Arc::clone(&self.redirects)
    }

    /// The advertised prefixes to forward connections to (design/mesh.md section 10.2), replacing
    /// the previous ones: connections to a prefix no longer among them are forgotten at once.
    pub fn set_forwarding(&mut self, prefixes: Vec<IpPrefix>) {
        self.redirects.retain(&prefixes);
        self.forwarding = prefixes;
    }

    /// The forwarding port on this machine's mesh addresses once it is bound, `None` while it is
    /// not.
    pub fn set_forward_port(&mut self, port: Option<u16>) {
        self.forward_port = port;
    }

    /// This machine's obfuscated port and the peers' ports (design/userspace.md section 4.1). A peer
    /// whose endpoint came in through this machine's port goes back to the WireGuard port when the
    /// port goes away.
    pub fn set_obfs(&mut self, spec: &ObfsSpec) {
        self.own_obfs = spec
            .port
            .as_ref()
            .and_then(|p| Codec::reuse(self.own_obfs.take(), &p.key, p.padding));
        if self.own_obfs.is_none() {
            for p in &mut self.peers {
                p.port = UdpPort::WireGuard;
            }
        }
        let mut old = std::mem::take(&mut self.peer_obfs);
        self.peer_obfs = spec
            .peers
            .iter()
            .filter_map(|(addr, key, padding)| {
                Some((*addr, Codec::reuse(old.remove(addr), key, *padding)?))
            })
            .collect();
    }

    pub fn set_names(&mut self, names: NameTable) {
        self.names = names;
    }

    pub fn set_local(&mut self, local: Vec<IpAddr>) {
        self.filter.set_local(local.clone());
        self.local = local;
    }

    pub fn set_filter(&mut self, filter: FilterSpec) {
        self.filter.set_rules(filter);
    }

    /// The kernel's netfilter has its rules in place and filters from now on.
    pub fn hand_to_netfilter(&mut self) {
        self.netfilter = true;
    }

    pub fn guard_tls_ports(&mut self, idle: &[u16]) {
        self.guarded = idle.iter().copied().collect();
    }

    /// Rebuilds the peer index and routing tables after `self.peers` changes.
    fn rebuild_indexes(&mut self) {
        self.peer_index.clear();
        self.host_routes.clear();
        self.subnet_routes.clear();
        self.last_route = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            self.peer_index.insert(peer.key, idx);
            for &prefix in &peer.allowed {
                let is_host = (prefix.is_ipv4() && prefix.prefix_len() == 32)
                    || (!prefix.is_ipv4() && prefix.prefix_len() == 128);
                if is_host {
                    self.host_routes.insert(prefix.addr(), idx);
                } else {
                    self.subnet_routes.push((prefix, idx));
                }
            }
        }
        self.subnet_routes
            .sort_by_key(|(a, _)| std::cmp::Reverse(a.prefix_len()));
    }

    /// Makes the peers exactly `peers`. An existing peer with an empty `endpoint` keeps its current endpoint;
    /// existing sessions are unchanged.
    pub fn sync_peers(&mut self, peers: &[PeerSpec]) {
        let mut next = Vec::with_capacity(peers.len());
        for spec in peers {
            let mut peer = match self.peers.iter().position(|p| p.key == spec.public_key) {
                Some(i) => self.peers.swap_remove(i),
                None => Peer::new(spec),
            };
            peer.allowed.clone_from(&spec.allowed_ips);
            if spec.endpoint.is_some() {
                peer.endpoint = spec.endpoint;
                peer.port = UdpPort::WireGuard;
            }
            next.push(peer);
        }
        self.peers = next;
        self.rebuild_indexes();
        self.sessions.sync(peers);
    }

    pub fn set_endpoint(
        &mut self,
        key: &X25519PublicKey,
        endpoint: SocketAddr,
    ) -> Result<(), UnknownPeer> {
        let peer = self.peer_mut(key).ok_or(UnknownPeer)?;
        // The path layer reaches it from the WireGuard port: a peer's obfuscated port among them
        peer.endpoint = Some(endpoint);
        peer.port = UdpPort::WireGuard;
        Ok(())
    }

    /// The same as "delete the peer and add it back" on the kernel: the session and counters are reset, and
    /// the next packet triggers a new handshake.
    pub fn rehandshake(&mut self, spec: &PeerSpec) -> Result<(), UnknownPeer> {
        let peer = self.peer_mut(&spec.public_key).ok_or(UnknownPeer)?;
        *peer = Peer::new(spec);
        self.rebuild_indexes();
        self.sessions.reset(spec);
        Ok(())
    }

    /// [`DataPlane::handshake_now`](crate::dataplane::DataPlane::handshake_now). A peer without an
    /// endpoint in `spec` stays where it is, on the port it came in on.
    pub fn handshake_now(&mut self, spec: &PeerSpec, now: Instant, out: &mut Vec<Action>) {
        let mut peer = Peer::new(spec);
        let before = self.peers.iter().position(|p| p.key == spec.public_key);
        if let Some(before) = before.map(|i| self.peers.swap_remove(i))
            && spec.endpoint.is_none()
        {
            peer.endpoint = before.endpoint;
            peer.port = before.port;
        }
        self.peers.push(peer);
        self.rebuild_indexes();
        self.sessions.reset(spec);
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.handshake(&spec.public_key, &mut outputs);
        self.apply(&mut outputs, now, out);
        self.outputs = outputs;
    }

    fn last_handshake(&self, key: &X25519PublicKey, now: SystemTime) -> Option<SystemTime> {
        self.sessions
            .since_handshake(key)
            .and_then(|d| now.checked_sub(d))
    }

    pub fn stats(&self, now: SystemTime) -> Vec<PeerStat> {
        self.peers
            .iter()
            .map(|p| PeerStat {
                public_key: p.key,
                endpoint: p.endpoint,
                port: p.port,
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
                last_handshake: self.last_handshake(&p.key, now),
            })
            .collect()
    }

    /// A packet received on the WireGuard port: what comes from a peer's obfuscated port is opened
    /// with that peer's key first, and dropped when it does not open.
    pub fn from_udp(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        if let Some(codec) = self.peer_obfs.get_mut(&from) {
            let mut opened = std::mem::take(&mut self.opened);
            if codec
                .obfuscator
                .unwrap(now_ms, &mut codec.salts, datagram, &mut opened)
                .is_ok()
            {
                self.receive(UdpPort::WireGuard, from, &opened, now, out);
            }
            self.opened = opened;
            return;
        }
        self.receive(UdpPort::WireGuard, from, datagram, now, out);
    }

    /// A datagram received on this machine's obfuscated port: opened with this machine's key, and
    /// dropped without an answer when it does not open (hard rule 2).
    pub fn from_obfs(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(codec) = self.own_obfs.as_mut() else {
            return;
        };
        let mut opened = std::mem::take(&mut self.opened);
        if codec
            .obfuscator
            .unwrap(now_ms, &mut codec.salts, datagram, &mut opened)
            .is_ok()
        {
            self.receive(UdpPort::Obfs, from, &opened, now, out);
        }
        self.opened = opened;
    }

    /// A probe message from the engine, sent from `port` (design/userspace.md section 4.1).
    pub fn probe_out(
        &mut self,
        port: UdpPort,
        to: SocketAddr,
        data: Vec<u8>,
        out: &mut Vec<Action>,
    ) {
        self.udp(port, to, BytesMut::from(data.as_slice()), out);
    }

    /// What came in on `port`, opened where it was obfuscated, is demultiplexed as on the WireGuard
    /// port (design/userspace.md section 4.1).
    fn receive(
        &mut self,
        port: UdpPort,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        // The mesh's own messages are not WireGuard's: they reach the mesh from an idle TLS loopback
        // port too, as the kernel's copy rule takes them before its guard (design/mesh.md section 7.1)
        if let Some(kind) = datagram.first()
            && WG_PORT_MESSAGES.contains(kind)
        {
            if has_message_length(datagram) {
                out.push(Action::Probe {
                    port,
                    from,
                    data: datagram.to_vec(),
                });
            }
            return;
        }
        if from.ip().is_loopback() && self.guarded.contains(&from.port()) {
            return;
        }
        match datagram.first() {
            Some(1 | 2) => {
                if !self.handshakes.admit(from.ip(), now) {
                    return;
                }
            }
            Some(3 | 4) => {}
            _ => return,
        }
        if datagram[0] == WG_COOKIE_REPLY && datagram.len() == WG_COOKIE_LEN {
            out.push(Action::Probe {
                port,
                from,
                data: datagram.to_vec(),
            });
        }
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.receive(from, datagram, &mut outputs);
        let mut authenticated = None;
        for o in outputs.drain(..) {
            match o {
                Output::Authenticated { peer, from } => {
                    if let Some(p) = self.peer_mut(&peer) {
                        p.endpoint = Some(from);
                        p.port = port;
                        p.rx_bytes += datagram.len() as u64;
                        authenticated = Some(peer);
                    }
                }
                // An answer to what just came in goes back the way it came
                Output::SendTo { to, datagram } => {
                    if let Some(p) = authenticated.and_then(|k| self.peer_mut(&k)) {
                        p.tx_bytes += datagram.len() as u64;
                    }
                    self.udp(port, to, datagram, out);
                }
                Output::SendToPeer { peer, datagram } => self.send_to_peer(&peer, datagram, out),
                Output::Deliver { peer, packet } => self.deliver(&peer, packet, now, out),
            }
        }
        self.outputs = outputs;
    }

    /// A packet read from the TUN: traffic from this machine to the mesh.
    pub fn from_tun(&mut self, packet: &[u8], now: Instant, out: &mut Vec<Action>) {
        let Some(ip) = packet::parse(packet) else {
            return;
        };
        if let (Some(port), Transport::Tcp { src_port, .. }) = (self.forward_port, ip.transport)
            && src_port == port
            && self.local.contains(&ip.src)
        {
            self.forward_out(packet, &ip, now, out);
            return;
        }
        // macOS routes this machine's own mesh address into the utun (design/userspace.md section 4):
        // a DNS query is answered here, anything else is handed back with its checksum filled in
        if self.local.contains(&ip.dst) {
            if let packet::Transport::Udp {
                src_port,
                dst_port: crate::dns::PORT,
            } = ip.transport
            {
                let reply = packet::udp_payload(packet, &ip)
                    .and_then(|query| crate::dns::answer(query, &self.names))
                    .and_then(|reply| {
                        packet::udp(ip.dst, crate::dns::PORT, ip.src, src_port, &reply)
                    });
                out.extend(reply.map(|p| Action::Tun(BytesMut::from(p.as_slice()))));
                return;
            }
            let mut back = BytesMut::from(&packet[..ip.len]);
            packet::fill_checksum(&mut back);
            out.push(Action::Tun(back));
            return;
        }
        let Some(key) = self.route(ip.dst) else {
            return;
        };
        // With the kernel's netfilter, the kernel has filtered this packet, as in `deliver`
        if !self.netfilter && !self.filter.outbound(&ip, now) {
            return;
        }
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.send(&key, &packet[..ip.len], &mut outputs);
        self.apply(&mut outputs, now, out);
        self.outputs = outputs;
    }

    /// Advances the session timers and cleans up expired connections. Called once every
    /// [`super::session::TIMER_TICK`].
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Action>) {
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.tick(&mut outputs);
        self.apply(&mut outputs, now, out);
        self.outputs = outputs;
        self.filter.expire(now);
        self.redirects.expire(now);
    }

    /// A datagram that came back on a UDP flow through this smart gateway: it goes to the member as
    /// from the target it sent to.
    pub fn from_flow(
        &mut self,
        member: SocketAddr,
        target: SocketAddr,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(packet) = packet::udp(
            target.ip(),
            target.port(),
            member.ip(),
            member.port(),
            payload,
        ) else {
            return;
        };
        let Some(key) = self.route(member.ip()) else {
            return;
        };
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.send(&key, &packet, &mut outputs);
        self.apply(&mut outputs, now, out);
        self.outputs = outputs;
    }

    fn apply(&mut self, outputs: &mut Vec<Output>, now: Instant, out: &mut Vec<Action>) {
        for o in outputs.drain(..) {
            match o {
                Output::SendToPeer { peer, datagram } => self.send_to_peer(&peer, datagram, out),
                Output::SendTo { to, datagram } => {
                    let port = self
                        .peers
                        .iter()
                        .find(|p| p.endpoint == Some(to))
                        .map_or(UdpPort::WireGuard, |p| p.port);
                    self.udp(port, to, datagram, out);
                }
                Output::Deliver { peer, packet } => self.deliver(&peer, packet, now, out),
                Output::Authenticated { .. } => {}
            }
        }
    }

    fn peer_mut(&mut self, key: &X25519PublicKey) -> Option<&mut Peer> {
        let &idx = self.peer_index.get(key)?;
        self.peers.get_mut(idx)
    }

    /// Dropped when the peer has no endpoint yet (a `dial-only` peer waiting for it to connect first).
    fn send_to_peer(&mut self, key: &X25519PublicKey, datagram: BytesMut, out: &mut Vec<Action>) {
        let Some(peer) = self.peer_mut(key) else {
            return;
        };
        let Some(to) = peer.endpoint else {
            return;
        };
        peer.tx_bytes += datagram.len() as u64;
        let port = peer.port;
        self.udp(port, to, datagram, out);
    }

    /// Sends from `port`: wrapped with this machine's key from its obfuscated port, wrapped with the
    /// peer's key to a peer's obfuscated port, plain otherwise. What cannot be wrapped is dropped, as
    /// a lost packet.
    fn udp(&mut self, port: UdpPort, to: SocketAddr, datagram: BytesMut, out: &mut Vec<Action>) {
        let codec = match port {
            UdpPort::Obfs => self.own_obfs.as_ref(),
            UdpPort::WireGuard => self.peer_obfs.get(&to),
        };
        let datagram = match codec {
            Some(codec) => match codec.obfuscator.wrap_data_prefix(&mut self.rng, &datagram) {
                Ok(Some(prefix)) => {
                    let mut wrapped =
                        BytesMut::with_capacity(crate::obfs::SALT_LEN + datagram.len());
                    wrapped.extend_from_slice(&prefix);
                    wrapped.extend_from_slice(&datagram[16..]);
                    wrapped
                }
                Ok(None) => {
                    let mut wrapped =
                        Vec::with_capacity(datagram.len() + crate::obfs::MAX_OVERHEAD);
                    if codec
                        .obfuscator
                        .wrap(&mut self.rng, now_ms, &datagram, &mut wrapped)
                        .is_err()
                    {
                        return;
                    }
                    BytesMut::from(wrapped.as_slice())
                }
                Err(_) => return,
            },
            None if port == UdpPort::Obfs => return,
            None => datagram,
        };
        out.push(Action::Udp { port, to, datagram });
    }

    /// Longest prefix match: the longest prefix among the peer's `AllowedIPs` that contains `dst`.
    fn route(&mut self, dst: IpAddr) -> Option<X25519PublicKey> {
        if let Some((cached_dst, key)) = self.last_route
            && cached_dst == dst
        {
            return Some(key);
        }
        let idx = self.host_routes.get(&dst).copied().or_else(|| {
            self.subnet_routes
                .iter()
                .find(|(prefix, _)| prefix.contains(dst))
                .map(|(_, idx)| *idx)
        })?;
        let key = self.peers[idx].key;
        self.last_route = Some((dst, key));
        Some(key)
    }

    fn deliver(
        &mut self,
        key: &X25519PublicKey,
        mut packet: BytesMut,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(ip) = packet::parse(&packet) else {
            return;
        };
        let Some(&idx) = self.peer_index.get(key) else {
            return;
        };
        let peer = &self.peers[idx];
        // The source address is guaranteed by WireGuard's public key: only addresses this peer is allowed to use
        // are accepted
        if !peer.allowed.iter().any(|a| a.contains(ip.src)) {
            return;
        }
        // With the kernel's netfilter, the kernel filters what is for this machine and forwards the
        // rest (Edge, advertised routes, devices), as on kernel WireGuard
        if !self.netfilter {
            if !self.local.contains(&ip.dst) {
                if self.forwarding.iter().any(|p| p.contains(ip.dst)) {
                    self.forward_in(packet, &ip, now, out);
                }
                return;
            }
            // Only the data plane's own redirects reach the forwarding port (hard rule 2)
            let to_forwarder = matches!(
                (self.forward_port, ip.transport),
                (Some(port), Transport::Tcp { dst_port, .. }) if dst_port == port
            );
            if to_forwarder || !self.filter.inbound(&ip, now) {
                return;
            }
        }
        packet.truncate(ip.len);
        out.push(Action::Tun(packet));
    }

    /// A packet from a member to an advertised prefix, its source already checked: the rules decide
    /// on its original addresses and port, then a TCP connection is redirected to the forwarding
    /// port and a UDP datagram goes out through its flow. ICMP and fragments are not forwarded.
    fn forward_in(
        &mut self,
        mut packet: BytesMut,
        ip: &packet::Ip,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        match ip.transport {
            Transport::Tcp {
                src_port,
                dst_port,
                syn,
                ack,
                fin,
                rst,
            } => {
                let Some(port) = self.forward_port else {
                    return;
                };
                let Some(local) = self.local.iter().find(|a| a.is_ipv4() == ip.dst.is_ipv4())
                else {
                    return;
                };
                let local = SocketAddr::new(*local, port);
                let member = SocketAddr::new(ip.src, src_port);
                let target = SocketAddr::new(ip.dst, dst_port);
                let flags = Flags { syn, ack, fin, rst };
                let filter = &self.filter;
                let Some(mapped) = self
                    .redirects
                    .inbound(member, target, flags, now, || filter.allowed(ip))
                else {
                    return;
                };
                packet.truncate(ip.len);
                if packet::rewrite_tcp(&mut packet, SocketAddr::new(ip.src, mapped), local) {
                    out.push(Action::Tun(packet));
                }
            }
            Transport::Udp { src_port, dst_port } => {
                // Each datagram is matched, as the in-process filter matches what a member sends
                // to this machine
                if !self.filter.allowed(ip) {
                    return;
                }
                if let Some(payload) = packet::udp_payload(&packet, ip) {
                    out.push(Action::Forward {
                        member: SocketAddr::new(ip.src, src_port),
                        target: SocketAddr::new(ip.dst, dst_port),
                        payload: payload.to_vec(),
                    });
                }
            }
            _ => {}
        }
    }

    /// A packet this machine's TCP sends from the forwarding port: it goes to the member as from
    /// the target of its connection, and without a recorded connection it is dropped.
    fn forward_out(&mut self, packet: &[u8], ip: &packet::Ip, now: Instant, out: &mut Vec<Action>) {
        let Transport::Tcp {
            dst_port,
            syn,
            ack,
            fin,
            rst,
            ..
        } = ip.transport
        else {
            return;
        };
        let flags = Flags { syn, ack, fin, rst };
        let Some((target, member_port)) = self.redirects.outbound(ip.dst, dst_port, flags, now)
        else {
            return;
        };
        let mut packet = packet[..ip.len].to_vec();
        if !packet::rewrite_tcp(&mut packet, target, SocketAddr::new(ip.dst, member_port)) {
            return;
        }
        let Some(key) = self.route(ip.dst) else {
            return;
        };
        let mut outputs = std::mem::take(&mut self.outputs);
        outputs.clear();
        self.sessions.send(&key, &packet, &mut outputs);
        self.apply(&mut outputs, now, out);
        self.outputs = outputs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{FilterRule, Match};
    use crate::config::{ObfsPadding, ObfsSecret};
    use crate::key::{PresharedKey, PrivateKey};
    use crate::probe::{DIRECT_PROBE, OUTER_LEN, RELAY_PROBE, RELAY_REPLY};
    use crate::userspace::packet::build;
    use crate::userspace::session::Gotatun;
    use std::net::Ipv4Addr;

    const SYN: u8 = 0x02;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect(s)
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect(s)
    }

    struct Node {
        plane: Plane<Gotatun>,
        key: X25519PublicKey,
        mesh: IpAddr,
        at: SocketAddr,
    }

    fn node(mesh: &str, at: &str) -> Node {
        let private = PrivateKey::generate().expect("key");
        let mut plane = Plane::new(Gotatun::new(&private));
        plane.set_local(vec![ip(mesh)]);
        Node {
            plane,
            key: private.public_key(),
            mesh: ip(mesh),
            at: sa(at),
        }
    }

    fn spec(of: &Node, endpoint: Option<SocketAddr>) -> PeerSpec {
        PeerSpec {
            public_key: of.key,
            preshared_key: PresharedKey::from_bytes([7; 32]),
            allowed_ips: vec![IpPrefix::host(of.mesh)],
            endpoint,
            persistent_keepalive: None,
        }
    }

    /// a and b are peers of each other; `open` when b allows all connections from a.
    fn pair(open: bool) -> (Node, Node) {
        let mut a = node("100.88.0.1", "198.51.100.1:41820");
        let mut b = node("100.88.0.2", "198.51.100.2:41820");
        a.plane.sync_peers(&[spec(&b, Some(b.at))]);
        b.plane.sync_peers(&[spec(&a, None)]);
        if open {
            b.plane.set_filter(FilterSpec {
                rules: vec![FilterRule {
                    matches: vec![Match::Source(IpPrefix::host(a.mesh))],
                    accept: true,
                }],
                devices: vec![],
            });
        }
        (a, b)
    }

    /// Delivers UDP packets addressed to the other side back and forth between a and b until there are no new
    /// ones; returns the packets both sides wrote to the TUN.
    fn exchange(a: &mut Node, b: &mut Node, from_a: Vec<Action>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let now = Instant::now();
        let (mut tun_a, mut tun_b) = (Vec::new(), Vec::new());
        let mut pending: Vec<(bool, Action)> = from_a.into_iter().map(|x| (true, x)).collect();
        let mut rounds = 0;
        while let Some((by_a, action)) = pending.pop() {
            rounds += 1;
            assert!(rounds < 100, "packets keep bouncing");
            let (sender, receiver, tun) = if by_a {
                (&*a, &mut *b, &mut tun_b)
            } else {
                (&*b, &mut *a, &mut tun_a)
            };
            if let Action::Udp { to, datagram, .. } = action {
                assert_eq!(to, receiver.at);
                let mut out = Vec::new();
                receiver.plane.from_udp(sender.at, &datagram, now, &mut out);
                for o in out {
                    match o {
                        Action::Tun(p) => tun.push(p.to_vec()),
                        other => pending.push((!by_a, other)),
                    }
                }
            }
        }
        (tun_a, tun_b)
    }

    fn send(n: &mut Node, packet: &[u8]) -> Vec<Action> {
        let mut out = Vec::new();
        n.plane.from_tun(packet, Instant::now(), &mut out);
        out
    }

    #[test]
    fn a_packet_to_this_machines_own_address_goes_back_with_its_checksum() {
        let (mut a, _b) = pair(false);
        let whole = packet::udp(a.mesh, 50000, a.mesh, 8080, b"self").expect("fits");
        let mut unfilled = whole.clone();
        unfilled[26..28].copy_from_slice(&[0, 0]);
        let out = send(&mut a, &unfilled);
        assert!(
            matches!(out.as_slice(), [Action::Tun(p)] if *p == whole),
            "{out:?}"
        );
    }

    #[test]
    fn this_machines_own_dns_query_is_answered_in_the_data_plane() {
        let (mut a, _b) = pair(false);
        let at: Ipv4Addr = "100.88.0.2".parse().expect("ip");
        a.plane.set_names(
            [(
                "b".to_owned(),
                crate::dns::Addrs::both(at, "fd00:88::2".parse().expect("ip")),
            )]
            .into(),
        );
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["b", "nett", "internal"] {
            query.push(u8::try_from(label.len()).expect("short"));
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let packet = packet::udp(a.mesh, 50000, a.mesh, 53, &query).expect("fits");
        let out = send(&mut a, &packet);
        let [Action::Tun(reply)] = out.as_slice() else {
            panic!("{out:?}");
        };
        let ip = packet::parse(reply).expect("an IP packet");
        assert_eq!((ip.src, ip.dst), (a.mesh, a.mesh));
        assert_eq!(
            ip.transport,
            packet::Transport::Udp {
                src_port: 53,
                dst_port: 50000
            }
        );
        let answer = packet::udp_payload(reply, &ip).expect("payload");
        assert_eq!(&answer[answer.len() - 4..], &at.octets());
        // The reply carries a valid checksum: filling it in again changes nothing
        let mut again = reply.clone();
        packet::fill_checksum(&mut again);
        assert_eq!(&again, reply);
    }

    #[test]
    fn packets_cross_after_the_handshake_and_learn_the_endpoint() {
        let (mut a, mut b) = pair(true);
        let syn = build::tcp(a.mesh, 40000, b.mesh, 22, SYN);
        let out = send(&mut a, &syn);
        let (_, at_b) = exchange(&mut a, &mut b, out);
        assert_eq!(at_b, [syn]);
        // b learns a's endpoint from an authenticated packet
        let stat = &b.plane.stats(SystemTime::now())[0];
        assert_eq!(stat.endpoint, Some(a.at));
        assert!(stat.last_handshake.is_some() && stat.rx_bytes > 0 && stat.tx_bytes > 0);

        // Return direction: b's TCP reply (with ACK) is allowed directly on a, even if a has no rules at all
        let reply = build::tcp(b.mesh, 22, a.mesh, 40000, SYN | 0x10);
        let out = send(&mut b, &reply);
        let (_, at_a) = exchange(&mut b, &mut a, out);
        assert_eq!(at_a, [reply]);
    }

    /// The mesh subtracts its own messages from these counts to tell whether a pair is used
    /// (design/mesh.md section 7).
    #[test]
    fn a_message_is_counted_with_its_headers_and_padding() {
        let (mut a, mut b) = pair(true);
        let cross = |a: &mut Node, b: &mut Node, len: usize| {
            let packet = packet::udp(a.mesh, 41821, b.mesh, 41821, &vec![7; len]).expect("fits");
            let out = send(a, &packet);
            let (_, at_b) = exchange(a, b, out);
            assert_eq!(at_b, [packet]);
            let read = |n: &Node| n.plane.stats(SystemTime::now())[0].clone();
            (read(a).tx_bytes, read(b).rx_bytes)
        };
        let mut before = cross(&mut a, &mut b, 0);
        for len in [1, 4, 5, 13, 20, 21, 45, 100] {
            let after = cross(&mut a, &mut b, len);
            let counted = crate::traffic::counted(b.mesh, len);
            assert_eq!(
                (after.0 - before.0, after.1 - before.1),
                (counted, counted),
                "{len} bytes"
            );
            before = after;
        }
    }

    /// The forwarding port in the tests.
    const FORWARD_PORT: u16 = 41000;

    fn lan_host() -> IpAddr {
        ip("192.0.2.50")
    }

    /// g is a smart gateway without netfilter forwarding to 192.0.2.0/24, and m a member whose
    /// rules on g allow the host's TCP port 8080 and UDP port 53.
    fn gateway_pair() -> (Node, Node) {
        let mut m = node("100.88.0.2", "198.51.100.2:41820");
        let mut g = node("100.88.0.1", "198.51.100.1:41820");
        m.plane.sync_peers(&[PeerSpec {
            public_key: g.key,
            preshared_key: PresharedKey::from_bytes([7; 32]),
            allowed_ips: vec![
                IpPrefix::host(g.mesh),
                "192.0.2.0/24".parse().expect("prefix"),
            ],
            endpoint: Some(g.at),
            persistent_keepalive: None,
        }]);
        g.plane.sync_peers(&[spec(&m, None)]);
        let to_host = |protocol, port| FilterRule {
            matches: vec![
                Match::Source(IpPrefix::host(m.mesh)),
                Match::Destination(IpPrefix::host(lan_host())),
                Match::Port(nett_trust::payload::PortRange {
                    protocol,
                    first: port,
                    last: port,
                }),
            ],
            accept: true,
        };
        g.plane.set_filter(FilterSpec {
            rules: vec![
                to_host(nett_trust::payload::Protocol::Tcp, 8080),
                to_host(nett_trust::payload::Protocol::Udp, 53),
            ],
            devices: vec![],
        });
        g.plane
            .set_forwarding(vec!["192.0.2.0/24".parse().expect("prefix")]);
        g.plane.set_forward_port(Some(FORWARD_PORT));
        (m, g)
    }

    /// Like [`exchange`], but returns every action other than sending that each side took.
    fn exchange_actions(
        a: &mut Node,
        b: &mut Node,
        from_a: Vec<Action>,
    ) -> (Vec<Action>, Vec<Action>) {
        let now = Instant::now();
        let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
        let mut pending: Vec<(bool, Action)> = from_a.into_iter().map(|x| (true, x)).collect();
        while let Some((by_a, action)) = pending.pop() {
            let (sender, receiver, taken) = if by_a {
                (&*a, &mut *b, &mut at_b)
            } else {
                (&*b, &mut *a, &mut at_a)
            };
            if let Action::Udp { datagram, .. } = action {
                let mut out = Vec::new();
                receiver.plane.from_udp(sender.at, &datagram, now, &mut out);
                for o in out {
                    match o {
                        Action::Udp { .. } => pending.push((!by_a, o)),
                        other => taken.push(other),
                    }
                }
            }
        }
        (at_a, at_b)
    }

    /// A TCP packet with its checksum filled in, as a system sends it.
    fn tcp(src: IpAddr, sport: u16, dst: IpAddr, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = build::tcp(src, sport, dst, dport, flags);
        packet::fill_checksum(&mut p);
        p
    }

    fn checksum_holds(p: &[u8]) -> bool {
        let mut whole = p.to_vec();
        packet::fill_checksum(&mut whole);
        whole == p
    }

    /// A connection to a host behind a gateway without netfilter is redirected to the forwarding
    /// port, and the gateway's replies go back as from the host (design/mesh.md section 10.2).
    #[test]
    fn a_gateway_redirects_an_allowed_connection_and_translates_the_replies() {
        let (mut m, mut g) = gateway_pair();
        let syn = tcp(m.mesh, 40000, lan_host(), 8080, SYN);
        let out = send(&mut m, &syn);
        let (_, at_g) = exchange(&mut m, &mut g, out);
        let [redirected] = &at_g[..] else {
            panic!("one packet into the gateway's TUN: {at_g:?}");
        };
        let parsed = packet::parse(redirected).expect("parses");
        assert_eq!((parsed.src, parsed.dst), (m.mesh, g.mesh));
        let Transport::Tcp {
            src_port: mapped,
            dst_port: FORWARD_PORT,
            syn: true,
            ..
        } = parsed.transport
        else {
            panic!("to the forwarding port: {parsed:?}");
        };
        assert!(checksum_holds(redirected));
        assert_eq!(
            g.plane
                .redirects()
                .destination(SocketAddr::new(m.mesh, mapped)),
            Some(SocketAddr::new(lan_host(), 8080))
        );

        let syn_ack = tcp(g.mesh, FORWARD_PORT, m.mesh, mapped, SYN | 0x10);
        let out = send(&mut g, &syn_ack);
        let (_, at_m) = exchange(&mut g, &mut m, out);
        let [reply] = &at_m[..] else {
            panic!("one packet into the member's TUN: {at_m:?}");
        };
        let parsed = packet::parse(reply).expect("parses");
        assert_eq!((parsed.src, parsed.dst), (lan_host(), m.mesh));
        assert!(matches!(
            parsed.transport,
            Transport::Tcp {
                src_port: 8080,
                dst_port: 40000,
                ..
            }
        ));
        assert!(checksum_holds(reply));
    }

    #[test]
    fn a_gateway_forwards_nothing_the_rules_or_its_port_do_not_allow() {
        let (mut m, mut g) = gateway_pair();
        let blocked = [
            // No rule for the port, or for ICMP
            tcp(m.mesh, 40000, lan_host(), 2222, SYN),
            build::echo(m.mesh, lan_host(), true, 1),
            // A packet of no connection
            tcp(m.mesh, 40001, lan_host(), 8080, 0x10),
        ];
        for packet in &blocked {
            let out = send(&mut m, packet);
            let (_, at_g) = exchange_actions(&mut m, &mut g, out);
            assert!(at_g.is_empty(), "{:?}", packet::parse(packet));
        }
        // What the gateway's TCP sends from the forwarding port for no connection
        let stray = tcp(g.mesh, FORWARD_PORT, m.mesh, 1024, SYN | 0x10);
        assert!(send(&mut g, &stray).is_empty());

        // Straight to the forwarding port, even with a rule that allows everything from m
        g.plane.set_filter(FilterSpec {
            rules: vec![FilterRule {
                matches: vec![Match::Source(IpPrefix::host(m.mesh))],
                accept: true,
            }],
            devices: vec![],
        });
        let direct = tcp(m.mesh, 40002, g.mesh, FORWARD_PORT, SYN);
        let out = send_raw(&mut m, &g, &direct);
        assert!(exchange(&mut m, &mut g, out).1.is_empty());
        let other = tcp(m.mesh, 40002, g.mesh, 22, SYN);
        let out = send_raw(&mut m, &g, &other);
        assert_eq!(exchange(&mut m, &mut g, out).1, [other]);

        // Without the forwarding port bound, or once the prefix is no longer forwarded
        let allowed = tcp(m.mesh, 40003, lan_host(), 8080, SYN);
        g.plane.set_forward_port(None);
        let out = send(&mut m, &allowed);
        assert!(exchange(&mut m, &mut g, out).1.is_empty(), "port not bound");
        g.plane.set_forward_port(Some(FORWARD_PORT));
        g.plane.set_forwarding(Vec::new());
        let out = send(&mut m, &allowed);
        assert!(exchange(&mut m, &mut g, out).1.is_empty(), "prefix gone");
    }

    #[test]
    fn a_gateway_forwards_udp_through_a_flow_and_back() {
        let (mut m, mut g) = gateway_pair();
        let query = build::udp(m.mesh, 5353, lan_host(), 53);
        let out = send(&mut m, &query);
        let (_, at_g) = exchange_actions(&mut m, &mut g, out);
        let member = SocketAddr::new(m.mesh, 5353);
        let target = SocketAddr::new(lan_host(), 53);
        assert_eq!(
            at_g,
            [Action::Forward {
                member,
                target,
                payload: vec![0; 4],
            }]
        );
        let denied = build::udp(m.mesh, 5353, lan_host(), 54);
        let out = send(&mut m, &denied);
        assert!(exchange_actions(&mut m, &mut g, out).1.is_empty());

        let mut out = Vec::new();
        g.plane
            .from_flow(member, target, b"answer", Instant::now(), &mut out);
        let (_, at_m) = exchange(&mut g, &mut m, out);
        let [reply] = &at_m[..] else {
            panic!("one datagram for the member: {at_m:?}");
        };
        let parsed = packet::parse(reply).expect("parses");
        assert_eq!((parsed.src, parsed.dst), (lan_host(), m.mesh));
        assert_eq!(packet::udp_payload(reply, &parsed), Some(&b"answer"[..]));
    }

    const OBFS_KEY: ObfsSecret = ObfsSecret([5; 32]);
    const OBFS_PADDING: ObfsPadding = ObfsPadding { min: 8, max: 64 };

    /// b offers an obfuscated port, which a reaches from its WireGuard port with b's key.
    fn obfuscated_pair() -> (Node, Node, SocketAddr) {
        let (mut a, mut b) = pair(true);
        let port = sa("198.51.100.2:30000");
        b.plane.set_obfs(&ObfsSpec {
            port: Some(crate::config::ObfsPortDoc {
                port: port.port(),
                key: OBFS_KEY,
                padding: OBFS_PADDING,
            }),
            peers: vec![],
        });
        a.plane.set_obfs(&ObfsSpec {
            port: None,
            peers: vec![(port, OBFS_KEY, OBFS_PADDING)],
        });
        a.plane.set_endpoint(&b.key, port).expect("b is a peer");
        (a, b, port)
    }

    /// A plain WireGuard message: type 1 to 4 and three zero bytes.
    fn plain_wireguard(d: &[u8]) -> bool {
        d.len() >= 4 && (1..=4).contains(&d[0]) && d[1..4] == [0, 0, 0]
    }

    /// What an exchange left: the packets each side wrote to its TUN, and every datagram on the wire.
    #[derive(Default)]
    struct Crossed {
        tun_a: Vec<Vec<u8>>,
        tun_b: Vec<Vec<u8>>,
        wire: Vec<Vec<u8>>,
    }

    /// Carries a's datagrams to b's obfuscated port and b's back from it, as the network would, until
    /// there are none.
    fn exchange_obfs(
        a: &mut Node,
        b: &mut Node,
        port: SocketAddr,
        start: Vec<(bool, Action)>,
    ) -> Crossed {
        let now = Instant::now();
        let Crossed {
            mut tun_a,
            mut tun_b,
            mut wire,
        } = Crossed::default();
        let mut pending = start;
        let mut rounds = 0;
        while let Some((by_a, action)) = pending.pop() {
            rounds += 1;
            assert!(rounds < 100, "packets keep bouncing");
            let Action::Udp {
                port: from_port,
                to,
                datagram,
            } = action
            else {
                continue;
            };
            wire.push(datagram.to_vec());
            let mut out = Vec::new();
            if by_a {
                assert_eq!((from_port, to), (UdpPort::WireGuard, port));
                b.plane.from_obfs(a.at, &datagram, now, &mut out);
            } else {
                assert_eq!((from_port, to), (UdpPort::Obfs, a.at));
                a.plane.from_udp(port, &datagram, now, &mut out);
            }
            for o in out {
                match o {
                    Action::Tun(p) if by_a => tun_b.push(p.to_vec()),
                    Action::Tun(p) => tun_a.push(p.to_vec()),
                    other => pending.push((!by_a, other)),
                }
            }
        }
        Crossed { tun_a, tun_b, wire }
    }

    /// The tunnel crosses an obfuscated port wrapped both ways (design/userspace.md section 4.1): a
    /// wraps with b's key on its WireGuard port and opens what comes back from b's port; b opens
    /// with its key and answers through its port. What does not open there is dropped without an
    /// answer, a forged plain packet does not move b's replies to its WireGuard port, and once b's
    /// port goes away b answers from its WireGuard port again.
    #[test]
    fn an_obfuscated_port_carries_the_tunnel_wrapped_both_ways() {
        let (mut a, mut b, port) = obfuscated_pair();
        let syn = build::tcp(a.mesh, 40000, b.mesh, 22, SYN);
        let out = send(&mut a, &syn);
        let start = out.into_iter().map(|o| (true, o)).collect();
        let Crossed {
            tun_b: at_b, wire, ..
        } = exchange_obfs(&mut a, &mut b, port, start);
        assert_eq!(at_b, [syn]);
        assert!(wire.len() >= 3, "handshake and data: {}", wire.len());
        assert!(!wire.iter().any(|d| plain_wireguard(d)), "nothing plain");
        assert_eq!(b.plane.stats(SystemTime::now())[0].endpoint, Some(a.at));

        let now = Instant::now();
        let mut out = Vec::new();
        b.plane.from_obfs(a.at, &wire[0], now, &mut out);
        assert!(out.is_empty(), "a replay: {out:?}");
        let mut handshake = vec![1u8, 0, 0, 0];
        handshake.resize(148, 7);
        b.plane.from_obfs(a.at, &handshake, now, &mut out);
        assert!(out.is_empty(), "plain on the obfuscated port: {out:?}");
        let mut forged = vec![4u8, 0, 0, 0];
        forged.resize(96, 9);
        b.plane.from_udp(a.at, &forged, now, &mut out);
        assert!(out.is_empty(), "{out:?}");

        let reply = build::tcp(b.mesh, 22, a.mesh, 40000, SYN | 0x10);
        let out = send(&mut b, &reply);
        let start = out.into_iter().map(|o| (false, o)).collect();
        let Crossed {
            tun_a: at_a, wire, ..
        } = exchange_obfs(&mut a, &mut b, port, start);
        assert_eq!(at_a, std::slice::from_ref(&reply));
        assert!(!wire.iter().any(|d| plain_wireguard(d)));

        b.plane.set_obfs(&ObfsSpec::default());
        let out = send(&mut b, &reply);
        assert!(
            matches!(&out[..], [Action::Udp { port: UdpPort::WireGuard, to, datagram }]
                if *to == a.at && plain_wireguard(datagram)),
            "{out:?}"
        );
    }

    /// A probe goes back through the port it came in on (design/obfuscation.md section 6): wrapped
    /// to a peer's obfuscated port and opened from it, opened on this machine's port and answered
    /// through it; to anywhere else it stays plain, and with no port of its own nothing goes out
    /// through one.
    #[test]
    fn probes_go_back_through_the_port_they_came_in_on() {
        let (mut a, mut b, port) = obfuscated_pair();
        let now = Instant::now();
        let probe = vec![DIRECT_PROBE; OUTER_LEN];
        let mut out = Vec::new();
        a.plane
            .probe_out(UdpPort::WireGuard, port, probe.clone(), &mut out);
        let [Action::Udp { datagram, .. }] = &out[..] else {
            panic!("{out:?}");
        };
        assert_ne!(datagram, &probe, "wrapped");
        let mut at_b = Vec::new();
        b.plane.from_obfs(a.at, datagram, now, &mut at_b);
        assert_eq!(
            at_b,
            [Action::Probe {
                port: UdpPort::Obfs,
                from: a.at,
                data: probe.clone()
            }]
        );
        let reply = vec![crate::probe::DIRECT_REPLY; OUTER_LEN];
        let mut back = Vec::new();
        b.plane
            .probe_out(UdpPort::Obfs, a.at, reply.clone(), &mut back);
        let [
            Action::Udp {
                port: UdpPort::Obfs,
                datagram,
                ..
            },
        ] = &back[..]
        else {
            panic!("{back:?}");
        };
        let mut at_a = Vec::new();
        a.plane.from_udp(port, datagram, now, &mut at_a);
        assert_eq!(
            at_a,
            [Action::Probe {
                port: UdpPort::WireGuard,
                from: port,
                data: reply
            }]
        );

        let mut plain = Vec::new();
        a.plane.probe_out(
            UdpPort::WireGuard,
            sa("198.51.100.2:41820"),
            probe.clone(),
            &mut plain,
        );
        assert!(matches!(&plain[..], [Action::Udp { datagram, .. }] if *datagram == probe));
        let mut none = Vec::new();
        a.plane.probe_out(UdpPort::Obfs, b.at, probe, &mut none);
        assert!(none.is_empty(), "a has no obfuscated port");
    }

    #[test]
    fn denied_spoofed_and_misaddressed_packets_are_dropped() {
        let (mut a, mut b) = pair(false);
        // No rules: new connections are rejected
        let packet = build::tcp(a.mesh, 1, b.mesh, 22, SYN);
        let out = send(&mut a, &packet);
        assert!(exchange(&mut a, &mut b, out).1.is_empty());

        let (mut a, mut b) = pair(true);
        // a forges the source: b accepts only the addresses a is allowed to use
        let forged = build::udp(ip("100.88.0.9"), 1, b.mesh, 53);
        let out = send_raw(&mut a, &b, &forged);
        assert!(exchange(&mut a, &mut b, out).1.is_empty());
        // The destination is not b's address
        let elsewhere = build::udp(a.mesh, 1, ip("100.88.0.7"), 53);
        let out = send_raw(&mut a, &b, &elsewhere);
        assert!(exchange(&mut a, &mut b, out).1.is_empty());
        // Comparison: a normal packet on the same session gets through
        let ok = build::udp(a.mesh, 1, b.mesh, 53);
        let out = send(&mut a, &ok);
        assert_eq!(exchange(&mut a, &mut b, out).1, [ok]);
    }

    /// With the kernel's netfilter in place, a packet from an authenticated source goes to the TUN for
    /// the kernel to filter or forward (to an Edge container, an advertised route or a device), and
    /// the in-process filter is not asked; until then it denies (design/userspace.md section 4.2).
    #[test]
    fn with_netfilter_the_kernel_decides_what_comes_in() {
        let (mut a, mut b) = pair(false);
        let to_edge = build::udp(a.mesh, 1, ip("100.88.128.5"), 53);
        let new_connection = build::tcp(a.mesh, 1, b.mesh, 22, SYN);
        for packet in [&to_edge, &new_connection] {
            let out = send_raw(&mut a, &b, packet);
            assert!(exchange(&mut a, &mut b, out).1.is_empty(), "denied before");
        }
        b.plane.hand_to_netfilter();
        let out = send_raw(&mut a, &b, &to_edge);
        assert_eq!(
            exchange(&mut a, &mut b, out).1,
            std::slice::from_ref(&to_edge)
        );
        let out = send_raw(&mut a, &b, &new_connection);
        assert_eq!(exchange(&mut a, &mut b, out).1, [new_connection]);
        // The source is still WireGuard's to vouch for
        let forged = build::udp(ip("100.88.0.9"), 1, b.mesh, 53);
        let out = send_raw(&mut a, &b, &forged);
        assert!(exchange(&mut a, &mut b, out).1.is_empty(), "forged source");
    }

    /// Without going through a's path selection and filtering, encrypts a packet directly with the session of
    /// a and b: simulates a compromised member.
    fn send_raw(a: &mut Node, b: &Node, packet: &[u8]) -> Vec<Action> {
        let mut outputs = Vec::new();
        a.plane.sessions.send(&b.key, packet, &mut outputs);
        let mut out = Vec::new();
        a.plane.apply(&mut outputs, Instant::now(), &mut out);
        out
    }

    #[test]
    fn padding_is_stripped_before_the_tun() {
        let (mut a, mut b) = pair(true);
        // The length is not a multiple of 16: the session layer pads it, and it is stripped before writing to the
        // TUN
        let odd = build::echo(a.mesh, b.mesh, true, 1);
        assert_ne!(odd.len() % 16, 0);
        let out = send(&mut a, &odd);
        assert_eq!(exchange(&mut a, &mut b, out).1, [odd]);
    }

    #[test]
    fn probes_and_cookie_copies_go_to_the_engine() {
        let (_, mut b) = pair(true);
        let from = sa("203.0.113.5:41820");
        let now = Instant::now();
        let mut out = Vec::new();
        let mut probe = vec![DIRECT_PROBE; OUTER_LEN];
        b.plane.from_udp(from, &probe, now, &mut out);
        probe.truncate(OUTER_LEN - 1);
        b.plane.from_udp(from, &probe, now, &mut out);
        b.plane.from_udp(from, &[0x80; OUTER_LEN], now, &mut out);
        b.plane
            .from_udp(from, &[RELAY_PROBE; OUTER_LEN], now, &mut out);
        b.plane
            .from_udp(from, &[RELAY_REPLY; OUTER_LEN], now, &mut out);
        b.plane.from_udp(from, &[], now, &mut out);
        let mut cookie = vec![0u8; WG_COOKIE_LEN];
        cookie[0] = WG_COOKIE_REPLY;
        b.plane.from_udp(from, &cookie, now, &mut out);
        assert_eq!(
            out,
            [
                Action::Probe {
                    port: UdpPort::WireGuard,
                    from,
                    data: vec![DIRECT_PROBE; OUTER_LEN]
                },
                Action::Probe {
                    port: UdpPort::WireGuard,
                    from,
                    data: vec![RELAY_REPLY; OUTER_LEN]
                },
                Action::Probe {
                    port: UdpPort::WireGuard,
                    from,
                    data: cookie
                }
            ]
        );
    }

    #[test]
    fn handshake_floods_are_capped_per_source_and_in_total() {
        let start = Instant::now();
        let mut budget = HandshakeBudget::new(start);
        let flooder = ip("203.0.113.66");
        let admitted = (0..10_000).filter(|_| budget.admit(flooder, start)).count();
        assert_eq!(admitted, HANDSHAKES_PER_SOURCE as usize);
        // The flood used up its own quota and other sources are not affected
        assert!(budget.admit(ip("198.51.100.3"), start));
        // Counting starts over in the next second
        assert!(budget.admit(flooder, start + BUDGET_WINDOW));

        // Many sources: the total does not exceed the overall limit, and the source table does not exceed its
        // upper limit
        let mut budget = HandshakeBudget::new(start);
        let mut total = 0;
        for i in 0..20_000u32 {
            let src = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            total += (0..4).filter(|_| budget.admit(src, start)).count();
        }
        assert_eq!(total, HANDSHAKES_TOTAL as usize);
        assert!(budget.sources.len() <= HANDSHAKE_SOURCES);
    }

    #[test]
    fn over_budget_handshakes_get_no_response() {
        let (mut a, mut b) = pair(true);
        let packet = build::udp(a.mesh, 1, b.mesh, 53);
        let out = send(&mut a, &packet);
        let Some(Action::Udp { datagram, .. }) = out.first().cloned() else {
            panic!("handshake initiation");
        };
        let now = Instant::now();
        let mut at_b = Vec::new();
        // Flood: garbage packets of type 1 use up this source's quota (they get no response themselves)
        let mut junk = vec![0x5a; 148];
        junk[0] = 1;
        for _ in 0..HANDSHAKES_PER_SOURCE {
            b.plane
                .from_udp(sa("203.0.113.66:5000"), &junk, now, &mut at_b);
        }
        assert!(at_b.is_empty(), "{at_b:?}");
        // After the limit is exceeded, even valid handshakes from the same source are not handed to the session
        // layer, with no response
        b.plane
            .from_udp(sa("203.0.113.66:5000"), &datagram, now, &mut at_b);
        assert!(at_b.is_empty(), "{at_b:?}");
        // Another source (a's real address) completes the handshake as usual
        assert_eq!(exchange(&mut a, &mut b, out).1, [packet]);
    }

    #[test]
    fn idle_tls_ports_are_dropped() {
        let (mut a, mut b) = pair(true);
        let packet = build::udp(a.mesh, 1, b.mesh, 53);
        let out = send(&mut a, &packet);
        let Some(Action::Udp { datagram, .. }) = out.first().cloned() else {
            panic!("handshake initiation");
        };
        b.plane.guard_tls_ports(&[50000]);
        let mut at_b = Vec::new();
        b.plane
            .from_udp(sa("127.0.0.1:50000"), &datagram, Instant::now(), &mut at_b);
        assert!(at_b.is_empty());
        b.plane
            .from_udp(sa("127.0.0.1:50001"), &datagram, Instant::now(), &mut at_b);
        assert!(!at_b.is_empty(), "other loopback ports are used by TLS");
        // A probe message from an idle TLS port still reaches the mesh: a through reply comes
        // back over the TLS connection of a candidate not in use (ADR 0029), as the kernel's copy rule
        // takes it before its guard
        let mut at_b = Vec::new();
        let mut reply = [0u8; OUTER_LEN];
        reply[0] = crate::probe::THROUGH_REPLY;
        b.plane
            .from_udp(sa("127.0.0.1:50000"), &reply, Instant::now(), &mut at_b);
        assert!(
            matches!(at_b.as_slice(), [Action::Probe { from, .. }] if *from == sa("127.0.0.1:50000")),
            "{at_b:?}"
        );
    }

    /// The end that just got the key its peer has already starts the handshake where the peer was,
    /// through the port it came in on: a peer behind a NAT that reached this machine's obfuscated port
    /// is reached through no other (design/mesh.md section 4.3).
    #[test]
    fn a_handshake_starts_at_once_where_the_peer_was() {
        let (mut a, mut b, port) = obfuscated_pair();
        let packet = build::udp(a.mesh, 1, b.mesh, 53);
        let start = send(&mut a, &packet)
            .into_iter()
            .map(|o| (true, o))
            .collect();
        assert_eq!(exchange_obfs(&mut a, &mut b, port, start).tun_b, [packet]);
        // a lost its session
        a.plane.rehandshake(&spec(&b, Some(port))).expect("a peer");

        let mut out = Vec::new();
        b.plane
            .handshake_now(&spec(&a, None), Instant::now(), &mut out);
        assert!(
            matches!(out[..], [Action::Udp { port: UdpPort::Obfs, to, .. }] if to == a.at),
            "{out:?}"
        );
        let start = out.into_iter().map(|o| (false, o)).collect();
        exchange_obfs(&mut a, &mut b, port, start);
        let last = |n: &Node| n.plane.stats(SystemTime::now())[0].last_handshake;
        assert!(last(&a).is_some() && last(&b).is_some());

        let reply = build::udp(b.mesh, 53, a.mesh, 1);
        let start = send(&mut b, &reply)
            .into_iter()
            .map(|o| (false, o))
            .collect();
        assert_eq!(exchange_obfs(&mut a, &mut b, port, start).tun_a, [reply]);

        // A peer it did not have is added, and handshaken with where `peer` says
        let stranger = node("100.88.0.5", "198.51.100.5:41820");
        let mut out = Vec::new();
        b.plane.handshake_now(
            &spec(&stranger, Some(stranger.at)),
            Instant::now(),
            &mut out,
        );
        assert!(
            matches!(out[..], [Action::Udp { port: UdpPort::WireGuard, to, .. }] if to == stranger.at),
            "{out:?}"
        );
        assert_eq!(b.plane.stats(SystemTime::now()).len(), 2);
    }

    #[test]
    fn sync_keeps_learned_endpoints_and_rehandshake_resets() {
        let (mut a, mut b) = pair(true);
        let packet = build::udp(a.mesh, 1, b.mesh, 53);
        let out = send(&mut a, &packet);
        exchange(&mut a, &mut b, out);
        b.plane.sync_peers(&[spec(&a, None)]);
        let stat = b.plane.stats(SystemTime::now()).remove(0);
        assert_eq!(stat.endpoint, Some(a.at));
        assert!(stat.last_handshake.is_some());

        b.plane.rehandshake(&spec(&a, None)).expect("known peer");
        let stat = b.plane.stats(SystemTime::now()).remove(0);
        assert_eq!(
            (stat.endpoint, stat.last_handshake, stat.rx_bytes),
            (None, None, 0)
        );
        let unknown = node("100.88.0.5", "198.51.100.5:41820");
        assert_eq!(b.plane.rehandshake(&spec(&unknown, None)), Err(UnknownPeer));
        assert_eq!(
            b.plane.set_endpoint(&unknown.key, unknown.at),
            Err(UnknownPeer)
        );

        b.plane.sync_peers(&[]);
        assert!(b.plane.stats(SystemTime::now()).is_empty());
    }

    #[test]
    fn longest_prefix_selects_the_peer() {
        let (mut a, b) = pair(true);
        let c = node("100.88.0.3", "198.51.100.3:41820");
        let mut wide = spec(&b, Some(b.at));
        wide.allowed_ips
            .push("192.0.2.0/24".parse().expect("prefix"));
        let mut narrow = spec(&c, Some(c.at));
        narrow
            .allowed_ips
            .push("192.0.2.10/32".parse().expect("prefix"));
        a.plane.sync_peers(&[wide, narrow]);
        let to =
            |a: &mut Node, dst: &str| match send(a, &build::udp(a.mesh, 1, ip(dst), 53)).first() {
                Some(Action::Udp { to, .. }) => Some(*to),
                _ => None,
            };
        assert_eq!(to(&mut a, "192.0.2.10"), Some(c.at));
        assert_eq!(to(&mut a, "192.0.2.11"), Some(b.at));
        assert_eq!(to(&mut a, "198.18.0.1"), None);
    }
}
