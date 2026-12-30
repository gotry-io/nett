//! Connection forwarding on a smart gateway without nftables (design/mesh.md section 10.2, ADR
//! 0033). The data plane redirects each TCP connection the rules allow to an advertised prefix to
//! the forwarding port on this machine's mesh address, with a source port unique among the
//! connections it forwards, and records the original addresses in [`Redirects`]. The forwarder
//! looks up the record when it accepts the connection and dials the original destination. Each
//! UDP flow has one socket connected to its destination.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use nett_core::prefix::IpPrefix;

/// Forwarded connections at once on this machine, over all served ports and the forwarding port. A
/// new connection beyond it waits until one closes: the browsers and proxies on the other end take a
/// closed connection as a failed request (architecture.md section 13.2).
pub const MAX_CONNECTIONS: usize = 1024;
/// A connection whose handshake has not completed is forgotten after this long without a packet,
/// as NetBird's tracker does (v0.85.0 `client/firewall/uspfilter/conntrack/tcp.go`,
/// `TCPHandshakeTimeout`) and Linux's for a half-open connection (v7.3
/// `net/netfilter/nf_conntrack_proto_tcp.c`, `SYN_RECV`).
pub const OPENING_IDLE: Duration = Duration::from_secs(60);
/// An open connection is forgotten after this long without a packet. The forwarder's TCP
/// keepalive probes a connection after 60 seconds without traffic, so a live one is never idle
/// this long: only one whose ends have both gone is.
pub const OPEN_IDLE: Duration = Duration::from_secs(5 * 60);
/// A connection both sides have closed, or one has reset, is kept this long for its last packets,
/// at least as long as the gateway's own TCP keeps the connection's last state (Linux v7.3
/// `include/net/tcp.h`, `TCP_TIMEWAIT_LEN`; 30 seconds on macOS, twice `net.inet.tcp.msl`). While
/// the table is full, these give their place to a new connection first, the oldest first, as
/// NetBird's tracker evicts its closed entries first.
pub const CLOSED_LINGER: Duration = Duration::from_secs(60);
/// The source ports the redirected connections get, taken in turn: a port comes back only after
/// the others, long after this machine's TCP has let go of the connection that had it.
const PORTS: std::ops::RangeInclusive<u16> = 1024..=u16::MAX;

/// UDP flows forwarded at once; when full, the least recently used closes.
pub const MAX_FLOWS: usize = 256;
/// A UDP flow closes after this long without a datagram either way.
pub const FLOW_IDLE: Duration = Duration::from_secs(120);

/// The TCP flags that move a forwarded connection along.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The member has sent its SYN; its ACK has not come yet.
    Opening,
    Open {
        member_fin: bool,
        gateway_fin: bool,
    },
    Closed {
        since: Instant,
    },
}

#[derive(Debug, Clone, Copy)]
struct Connection {
    /// The member's address and port, as it opened the connection.
    member: SocketAddr,
    /// The address and port the member connected to.
    target: SocketAddr,
    state: State,
    seen: Instant,
}

#[derive(Debug, Default)]
struct Table {
    /// By the source port the connection has toward the forwarding port.
    by_port: HashMap<u16, Connection>,
    /// The port each connection has, by its member and its target.
    by_original: HashMap<(SocketAddr, SocketAddr), u16>,
    next_port: u16,
}

/// The TCP connections being redirected to the forwarding port, shared by the data plane thread,
/// which records and translates them, and the forwarder, which looks them up as it accepts them.
#[derive(Debug, Default)]
pub struct Redirects(Mutex<Table>);

impl Redirects {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        // The table stays whole through a panic elsewhere: every change is one map operation
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The original destination of the connection the forwarder accepted from `peer`, where the
    /// data plane redirected one from there; `None` for any other connection.
    pub fn destination(&self, peer: SocketAddr) -> Option<SocketAddr> {
        let table = self.table();
        let c = table.by_port.get(&peer.port())?;
        (c.member.ip() == peer.ip() && !matches!(c.state, State::Closed { .. })).then_some(c.target)
    }

    /// Connections recorded now.
    pub fn len(&self) -> usize {
        self.table().by_port.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A packet from `member` to `target`: the source port it goes to the forwarding port with, or
    /// `None` to drop it. A SYN opens a connection when `admit` says the rules allow it and there
    /// is a place; any other packet belongs to a recorded connection or is dropped.
    pub(crate) fn inbound(
        &self,
        member: SocketAddr,
        target: SocketAddr,
        flags: Flags,
        now: Instant,
        admit: impl FnOnce() -> bool,
    ) -> Option<u16> {
        let mut table = self.table();
        let existing = table.by_original.get(&(member, target)).copied();
        if flags.syn && !flags.ack {
            match existing.and_then(|p| table.by_port.get(&p).map(|c| (p, c.state))) {
                // The member sends its SYN again
                Some((port, State::Opening)) => {
                    table.touch(port, now);
                    return Some(port);
                }
                // A new connection on the addresses of one that has ended
                Some((port, _)) => table.remove(port),
                None => {}
            }
            if !admit() {
                return None;
            }
            return table.open(member, target, now);
        }
        let port = existing?;
        let c = table.by_port.get_mut(&port)?;
        c.seen = now;
        c.state = match c.state {
            _ if flags.rst => State::Closed { since: now },
            State::Opening if flags.ack => State::Open {
                member_fin: flags.fin,
                gateway_fin: false,
            },
            State::Open {
                gateway_fin,
                member_fin,
            } => closing(member_fin || flags.fin, gateway_fin, now),
            other => other,
        };
        Some(port)
    }

    /// A packet this machine's TCP sends from the forwarding port to `member`'s `port`: the
    /// connection's target and the member's own port, or `None` to drop it.
    pub(crate) fn outbound(
        &self,
        member: IpAddr,
        port: u16,
        flags: Flags,
        now: Instant,
    ) -> Option<(SocketAddr, u16)> {
        let mut table = self.table();
        let c = table.by_port.get_mut(&port)?;
        if c.member.ip() != member {
            return None;
        }
        c.seen = now;
        c.state = match c.state {
            _ if flags.rst => State::Closed { since: now },
            State::Open {
                member_fin,
                gateway_fin,
            } => closing(member_fin, gateway_fin || flags.fin, now),
            other => other,
        };
        Some((c.target, c.member.port()))
    }

    /// Forgets connections idle past their bound and closed ones past their linger.
    pub(crate) fn expire(&self, now: Instant) {
        self.table().retain(|c| match c.state {
            State::Opening => now.saturating_duration_since(c.seen) < OPENING_IDLE,
            State::Open { .. } => now.saturating_duration_since(c.seen) < OPEN_IDLE,
            State::Closed { since } => now.saturating_duration_since(since) < CLOSED_LINGER,
        });
    }

    /// Forgets connections whose target is outside `prefixes`: narrowing takes effect at once.
    pub(crate) fn retain(&self, prefixes: &[IpPrefix]) {
        self.table()
            .retain(|c| prefixes.iter().any(|p| p.contains(c.target.ip())));
    }
}

/// A connection that has a FIN from both sides is closed.
fn closing(member_fin: bool, gateway_fin: bool, now: Instant) -> State {
    if member_fin && gateway_fin {
        State::Closed { since: now }
    } else {
        State::Open {
            member_fin,
            gateway_fin,
        }
    }
}

impl Table {
    fn touch(&mut self, port: u16, now: Instant) {
        if let Some(c) = self.by_port.get_mut(&port) {
            c.seen = now;
        }
    }

    fn remove(&mut self, port: u16) {
        if let Some(c) = self.by_port.remove(&port) {
            self.by_original.remove(&(c.member, c.target));
        }
    }

    fn retain(&mut self, mut keep: impl FnMut(&Connection) -> bool) {
        let gone: Vec<u16> = self
            .by_port
            .iter()
            .filter(|(_, c)| !keep(c))
            .map(|(p, _)| *p)
            .collect();
        for port in gone {
            self.remove(port);
        }
    }

    /// Records a new connection under a free port; while the table is full, a closed connection
    /// gives its place, and without one the new connection waits (`None`).
    fn open(&mut self, member: SocketAddr, target: SocketAddr, now: Instant) -> Option<u16> {
        if self.by_port.len() >= MAX_CONNECTIONS {
            let oldest = self
                .by_port
                .iter()
                .filter_map(|(p, c)| match c.state {
                    State::Closed { since } => Some((since, *p)),
                    _ => None,
                })
                .min()?;
            self.remove(oldest.1);
        }
        let port = self.free_port()?;
        self.by_port.insert(
            port,
            Connection {
                member,
                target,
                state: State::Opening,
                seen: now,
            },
        );
        self.by_original.insert((member, target), port);
        Some(port)
    }

    fn free_port(&mut self) -> Option<u16> {
        let span = usize::from(*PORTS.end() - *PORTS.start()) + 1;
        for _ in 0..span {
            let port = self.next_port.max(*PORTS.start());
            self.next_port = port.checked_add(1).unwrap_or(*PORTS.start());
            if !self.by_port.contains_key(&port) {
                return Some(port);
            }
        }
        None
    }
}

/// UDP flows through this smart gateway: a socket per member and target, connected to the target
/// from this machine's own address, so only the target's datagrams come back on it. Owned by the
/// data plane thread, which waits on the sockets with its others.
#[derive(Debug, Default)]
pub(crate) struct Flows {
    flows: HashMap<(SocketAddr, SocketAddr), (UdpSocket, Instant)>,
}

impl Flows {
    /// Sends `payload` from `member` on to `target`, opening the flow when it is new. A datagram that
    /// cannot be sent is dropped, as a network drops it.
    pub(crate) fn send(
        &mut self,
        member: SocketAddr,
        target: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) {
        let key = (member, target);
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS
                && let Some(oldest) = self.flows.iter().min_by_key(|(_, (_, seen))| *seen)
            {
                let oldest = *oldest.0;
                self.flows.remove(&oldest);
            }
            match open(target) {
                Ok(socket) => {
                    self.flows.insert(key, (socket, now));
                }
                Err(error) => {
                    tracing::debug!(%target, %error, "opening a UDP flow through the gateway");
                    return;
                }
            }
        }
        if let Some((socket, seen)) = self.flows.get_mut(&key) {
            *seen = now;
            let _ = socket.send(payload);
        }
    }

    /// The flows and their sockets, for the data plane thread to wait on.
    pub(crate) fn sockets(&self) -> impl Iterator<Item = ((SocketAddr, SocketAddr), &UdpSocket)> {
        self.flows.iter().map(|(key, (socket, _))| (*key, socket))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub(crate) fn socket(&self, key: &(SocketAddr, SocketAddr)) -> Option<&UdpSocket> {
        self.flows.get(key).map(|(socket, _)| socket)
    }

    /// A datagram came back on the flow.
    pub(crate) fn touch(&mut self, key: &(SocketAddr, SocketAddr), now: Instant) {
        if let Some((_, seen)) = self.flows.get_mut(key) {
            *seen = now;
        }
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.flows
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < FLOW_IDLE);
    }

    /// Closes the flows whose target is outside `prefixes`.
    pub(crate) fn retain(&mut self, prefixes: &[IpPrefix]) {
        self.flows
            .retain(|(_, target), _| prefixes.iter().any(|p| p.contains(target.ip())));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.flows.len()
    }
}

/// A non-blocking UDP socket connected to `target`, with the address and port the system picks.
fn open(target: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = match target {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0))?;
    socket.connect(target)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect(s)
    }

    const SYN: Flags = Flags {
        syn: true,
        ack: false,
        fin: false,
        rst: false,
    };
    const ACK: Flags = Flags {
        syn: false,
        ack: true,
        fin: false,
        rst: false,
    };
    const FIN: Flags = Flags {
        syn: false,
        ack: true,
        fin: true,
        rst: false,
    };
    const RST: Flags = Flags {
        syn: false,
        ack: false,
        fin: false,
        rst: true,
    };

    fn member(port: u16) -> SocketAddr {
        SocketAddr::new("100.88.0.2".parse().expect("ip"), port)
    }

    fn host() -> SocketAddr {
        sa("192.0.2.50:8080")
    }

    /// Opens a connection from `member(port)` and completes its handshake.
    fn open_one(r: &Redirects, port: u16, now: Instant) -> u16 {
        let mapped = r
            .inbound(member(port), host(), SYN, now, || true)
            .expect("opened");
        r.outbound(member(port).ip(), mapped, Flags { syn: true, ..ACK }, now)
            .expect("SYN-ACK");
        r.inbound(member(port), host(), ACK, now, || true)
            .expect("ACK");
        mapped
    }

    #[test]
    fn a_connection_is_translated_both_ways_and_found_by_the_forwarder() {
        let r = Redirects::default();
        let now = Instant::now();
        let mapped = open_one(&r, 40000, now);
        assert_eq!(
            r.destination(SocketAddr::new(member(0).ip(), mapped)),
            Some(host())
        );
        // From another address with the same port, or another port: no record
        assert_eq!(
            r.destination(SocketAddr::new(sa("192.0.2.9:1").ip(), mapped)),
            None
        );
        assert_eq!(r.destination(member(mapped.wrapping_add(1))), None);
        assert_eq!(
            r.outbound(member(0).ip(), mapped, ACK, now),
            Some((host(), 40000))
        );
        // A SYN sent again keeps its port, without asking the rules again; a packet of no
        // connection is dropped
        let opening = r
            .inbound(member(40001), host(), SYN, now, || true)
            .expect("opening");
        assert_ne!(opening, mapped);
        assert_eq!(
            r.inbound(member(40001), host(), SYN, now, || false),
            Some(opening)
        );
        assert_eq!(r.inbound(member(40002), host(), ACK, now, || true), None);
    }

    #[test]
    fn what_the_rules_do_not_admit_is_not_recorded() {
        let r = Redirects::default();
        assert_eq!(
            r.inbound(member(40000), host(), SYN, Instant::now(), || false),
            None
        );
        assert!(r.is_empty());
    }

    #[test]
    fn a_closed_connection_lingers_and_then_goes() {
        let r = Redirects::default();
        let now = Instant::now();
        let mapped = open_one(&r, 40000, now);
        r.inbound(member(40000), host(), FIN, now, || true)
            .expect("member FIN");
        r.outbound(member(0).ip(), mapped, FIN, now)
            .expect("gateway FIN");
        // The forwarder no longer takes it, while its last packets are still translated
        assert_eq!(r.destination(SocketAddr::new(member(0).ip(), mapped)), None);
        r.expire(now + CLOSED_LINGER - Duration::from_secs(1));
        assert!(
            r.inbound(member(40000), host(), ACK, now, || true)
                .is_some()
        );
        r.expire(now + CLOSED_LINGER);
        assert!(r.is_empty());

        let mapped = open_one(&r, 40001, now);
        r.outbound(member(0).ip(), mapped, RST, now).expect("reset");
        r.expire(now + CLOSED_LINGER);
        assert!(r.is_empty());
    }

    #[test]
    fn idle_connections_are_forgotten() {
        let r = Redirects::default();
        let now = Instant::now();
        r.inbound(member(40000), host(), SYN, now, || true)
            .expect("opening");
        open_one(&r, 40001, now);
        r.expire(now + OPENING_IDLE);
        assert_eq!(r.len(), 1, "the handshake that did not complete");
        r.expire(now + OPEN_IDLE - Duration::from_secs(1));
        assert_eq!(r.len(), 1);
        r.expire(now + OPEN_IDLE);
        assert!(r.is_empty());
    }

    /// While the table is full a new connection waits, unless a closed one gives its place.
    #[test]
    fn a_full_table_makes_new_connections_wait() {
        let r = Redirects::default();
        let now = Instant::now();
        let ports: Vec<u16> = (0..MAX_CONNECTIONS)
            .map(|i| open_one(&r, 20000 + u16::try_from(i).expect("port"), now))
            .collect();
        assert_eq!(r.len(), MAX_CONNECTIONS);
        let late = member(60000);
        assert_eq!(r.inbound(late, host(), SYN, now, || true), None);
        r.outbound(member(0).ip(), ports[7], RST, now)
            .expect("reset");
        let given = r.inbound(late, host(), SYN, now, || true).expect("a place");
        assert_eq!(r.len(), MAX_CONNECTIONS);
        assert!(!ports[..7].contains(&given));
    }

    #[test]
    fn a_new_connection_on_the_addresses_of_an_ended_one_gets_a_new_port() {
        let r = Redirects::default();
        let now = Instant::now();
        let first = open_one(&r, 40000, now);
        r.inbound(member(40000), host(), RST, now, || true)
            .expect("reset");
        let second = open_one(&r, 40000, now);
        assert_ne!(first, second);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn narrowed_prefixes_drop_their_connections() {
        let r = Redirects::default();
        let now = Instant::now();
        open_one(&r, 40000, now);
        r.retain(&["192.0.2.0/24".parse().expect("prefix")]);
        assert_eq!(r.len(), 1);
        r.retain(&["198.51.100.0/24".parse().expect("prefix")]);
        assert!(r.is_empty());
    }

    #[test]
    fn udp_flows_are_bounded_and_close_when_idle() {
        let echo = UdpSocket::bind("127.0.0.1:0").expect("echo");
        let target = echo.local_addr().expect("addr");
        let mut flows = Flows::default();
        let now = Instant::now();
        flows.send(member(1), target, b"ping", now);
        let mut buf = [0u8; 16];
        let (n, from) = echo.recv_from(&mut buf).expect("received");
        assert_eq!(&buf[..n], b"ping");
        echo.send_to(b"pong", from).expect("answered");
        let socket = flows.socket(&(member(1), target)).expect("flow");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        socket.set_nonblocking(false).expect("blocking");
        assert_eq!(socket.recv(&mut buf).expect("reply"), 4);

        for i in 0..MAX_FLOWS {
            let port = 2 + u16::try_from(i).expect("port");
            flows.send(member(port), target, b"x", now + Duration::from_millis(1));
        }
        assert_eq!(flows.len(), MAX_FLOWS);
        assert!(
            flows.socket(&(member(1), target)).is_none(),
            "the least recently used went first"
        );
        flows.expire(now + Duration::from_millis(1) + FLOW_IDLE);
        assert_eq!(flows.len(), 0);
    }
}
