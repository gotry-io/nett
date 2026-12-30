//! A Mac as a smart gateway (design/mesh.md section 10.2), run as the daemon runs it: a signed
//! desired state, the runtime, a real utun and the system's own TCP. Only the WireGuard port is on
//! loopback, where a member played by the test sends from.

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::time::Instant;

use nett_trust::payload::{
    AccessRule, MeshAddresses, NodePolicy, PortRange, Protocol, Role, RuleAction,
};

use super::*;
use crate::config::MeshPrefixes;
use crate::dataplane::PeerSpec;
use crate::engine::Engine;
use crate::event::LogSink;
use crate::kex::{Exchange, Pair};
use crate::key::{PresharedKey, PrivateKey};
use crate::run::{Applier as _, Delivery};
use crate::runtime::Runtime;
use crate::testutil::{Mesh, node_id, validated};
use crate::userspace::UserspaceDataPlane;
use crate::userspace::packet::{self, Transport, build};
use crate::userspace::plane::{Action, Plane};
use crate::userspace::session::Gotatun;

const GATEWAY: u8 = 1;
const MEMBER: u8 = 2;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// The macOS backend with its underlay sockets on loopback.
struct OnLoopback(MacTun);

impl Platform for OnLoopback {
    type Tun = Utun;

    fn create(&mut self, spec: &InterfaceSpec) -> Result<Utun, DataPlaneError> {
        self.0.create(spec)
    }
    fn configure(&mut self, spec: &InterfaceSpec) -> Result<(), DataPlaneError> {
        self.0.configure(spec)
    }
    fn bind_underlay(&self, port: u16) -> io::Result<UdpSocket> {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
    }
    fn bind_tunnel(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        self.0.bind_tunnel(addr)
    }
    fn listen_tunnel(&self, addr: SocketAddr) -> io::Result<TcpListener> {
        self.0.listen_tunnel(addr)
    }
    fn sync_routes(&mut self, routes: &[IpPrefix]) -> Result<Vec<IpPrefix>, DataPlaneError> {
        self.0.sync_routes(routes)
    }
}

/// A member with the advertised address in its gateway's `AllowedIPs`; the test is its system.
struct Member {
    plane: Plane<Gotatun>,
    socket: UdpSocket,
    arrived: VecDeque<Vec<u8>>,
}

impl Member {
    fn act(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Udp { to, datagram, .. } => {
                    self.socket.send_to(&datagram, to).expect("to the gateway");
                }
                Action::Tun(packet) => self.arrived.push_back(packet.to_vec()),
                _ => {}
            }
        }
    }

    fn send(&mut self, packet: &[u8]) {
        let mut out = Vec::new();
        self.plane.from_tun(packet, Instant::now(), &mut out);
        self.act(out);
    }

    /// The next packet through the tunnel that `wanted` picks, within `limit`.
    fn receive<T>(
        &mut self,
        limit: Duration,
        mut wanted: impl FnMut(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let start = Instant::now();
        let mut buf = vec![0u8; 2048];
        loop {
            while let Some(packet) = self.arrived.pop_front() {
                let mut whole = packet.clone();
                packet::fill_checksum(&mut whole);
                assert_eq!(whole, packet, "a checksum the member's system accepts");
                if let Some(found) = wanted(&packet) {
                    return Some(found);
                }
            }
            if start.elapsed() >= limit {
                return None;
            }
            let mut out = Vec::new();
            match self.socket.recv_from(&mut buf) {
                Ok((n, from)) => self
                    .plane
                    .from_udp(from, &buf[..n], Instant::now(), &mut out),
                Err(_) => self.plane.tick(Instant::now(), &mut out),
            }
            self.act(out);
        }
    }
}

/// The member's end of one TCP connection, without retransmission: loopback loses nothing.
struct Connection {
    from: SocketAddr,
    to: SocketAddr,
    next: u32,
    expected: u32,
}

/// What arrives on a connection: the flags, the sequence number and the payload.
type Segment = (u8, u32, Vec<u8>);

impl Connection {
    /// Opens a connection from `from` to `to`, its SYN sent again every second as a system does;
    /// `None` when no answer comes within `limit`.
    fn open(
        member: &mut Member,
        from: SocketAddr,
        to: SocketAddr,
        limit: Duration,
    ) -> Option<Self> {
        let mut connection = Self {
            from,
            to,
            next: 1000,
            expected: 0,
        };
        let start = Instant::now();
        while start.elapsed() < limit {
            connection.send(member, SYN, b"");
            let answer = connection.receive(member, Duration::from_secs(1));
            if let Some((flags, sequence, _)) = answer {
                assert_eq!(flags, SYN | ACK, "{to} accepts");
                connection.next += 1;
                connection.expected = sequence.wrapping_add(1);
                connection.send(member, ACK, b"");
                return Some(connection);
            }
        }
        None
    }

    fn send(&self, member: &mut Member, flags: u8, payload: &[u8]) {
        let mut p = build::tcp(
            self.from.ip(),
            self.from.port(),
            self.to.ip(),
            self.to.port(),
            flags,
        );
        let tcp = p.len() - 20;
        p[tcp + 4..tcp + 8].copy_from_slice(&self.next.to_be_bytes());
        p[tcp + 8..tcp + 12].copy_from_slice(&self.expected.to_be_bytes());
        p[tcp + 14..tcp + 16].copy_from_slice(&u16::MAX.to_be_bytes());
        p.extend_from_slice(payload);
        let len = u16::try_from(p.len()).expect("short");
        p[2..4].copy_from_slice(&len.to_be_bytes());
        // The header's checksum over its new length
        p[10..12].fill(0);
        let mut sum: u32 = p[..tcp]
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let sum = !u16::try_from(sum).expect("folded");
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        packet::fill_checksum(&mut p);
        member.send(&p);
    }

    fn receive(&self, member: &mut Member, limit: Duration) -> Option<Segment> {
        member.receive(limit, |p| {
            let ip = packet::parse(p)?;
            let Transport::Tcp {
                src_port, dst_port, ..
            } = ip.transport
            else {
                return None;
            };
            let ours = SocketAddr::new(ip.src, src_port) == self.to
                && SocketAddr::new(ip.dst, dst_port) == self.from;
            let tcp = usize::from(p[0] & 0x0f) * 4;
            let data = tcp + usize::from(p[tcp + 12] >> 4) * 4;
            let sequence = u32::from_be_bytes(p[tcp + 4..tcp + 8].try_into().expect("4 bytes"));
            ours.then(|| (p[tcp + 13], sequence, p[data..ip.len].to_vec()))
        })
    }

    /// Sends `request` and returns what comes back until the other end closes.
    fn exchange(&mut self, member: &mut Member, request: &[u8]) -> Vec<u8> {
        self.send(member, PSH | ACK, request);
        self.next += u32::try_from(request.len()).expect("short");
        let mut reply = Vec::new();
        loop {
            let (flags, sequence, payload) = self
                .receive(member, Duration::from_secs(5))
                .expect("the reply, then the end of the connection");
            if sequence != self.expected {
                continue;
            }
            reply.extend_from_slice(&payload);
            self.expected = self
                .expected
                .wrapping_add(u32::try_from(payload.len()).expect("short"));
            if flags & FIN != 0 {
                self.expected = self.expected.wrapping_add(1);
                self.send(member, FIN | ACK, b"");
                return reply;
            }
            if !payload.is_empty() {
                self.send(member, ACK, b"");
            }
        }
    }
}

/// Addresses of the test's own mesh, apart from any mesh this Mac is in.
fn addresses(n: u8) -> MeshAddresses {
    MeshAddresses {
        ipv4: format!("100.127.88.{n}").parse().expect("ipv4"),
        ipv6: format!("fd00:127:88::{n}").parse().expect("ipv6"),
    }
}

/// This Mac's own address on the interface that carries its default route: the LAN host of the test.
fn lan_address() -> IpAddr {
    let socket = MacTun::open()
        .expect("routing socket")
        .bind_underlay(0)
        .expect("underlay");
    let elsewhere = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
    socket
        .connect((elsewhere, 9))
        .expect("a default route on this machine");
    socket.local_addr().expect("local").ip().to_canonical()
}

/// The member's key exchange with the gateway, which answers once its desired state is in effect.
fn agree(socket: &UdpSocket, mut exchange: Exchange, gateway: SocketAddr) -> PresharedKey {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        let pair = Pair {
            path: gateway,
            again: false,
            active: true,
            session: false,
            heard: true,
        };
        let now_ms = nett_core::time::unix_ms(std::time::SystemTime::now());
        if let Some(request) = exchange.poll(Instant::now(), now_ms, &pair) {
            let _ = socket.send_to(&request, gateway);
        }
        if let Ok((n, _)) = socket.recv_from(&mut buf)
            && let Some((agreed, _)) = exchange.on_response(&buf[..n], Instant::now())
        {
            return agreed.key;
        }
    }
    panic!("the gateway answers no key request");
}

/// Requires root, as `macos_utun_smoke`.
#[test]
#[ignore = "needs root"]
fn a_mac_forwards_to_the_routes_it_advertises() {
    let lan = lan_address();
    let allowed = TcpListener::bind((lan, 0)).expect("a service on the LAN");
    let denied = TcpListener::bind((lan, 0)).expect("a service no rule names");
    let echo = UdpSocket::bind((lan, 0)).expect("a UDP service on the LAN");
    let port = |addr: io::Result<SocketAddr>| addr.expect("bound").port();
    let (tcp_port, denied_port) = (port(allowed.local_addr()), port(denied.local_addr()));
    let udp_port = port(echo.local_addr());

    let mesh = Mesh::new(&[GATEWAY, MEMBER]);
    let keys = [GATEWAY, MEMBER].map(|_| PrivateKey::generate().expect("key"));
    let policy = |n: u8, roles: Vec<Role>| {
        let mut policy: NodePolicy = mesh.policy(n, 1);
        policy.roles = roles;
        policy.addresses.mesh = addresses(n);
        mesh.material_for(policy, keys[usize::from(n) - 1].public_key())
    };
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the member's port");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("timeout");
    let wireguard = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.local_addr())
        .expect("a free port");
    let route = IpPrefix::host(lan);
    let one = |protocol, port| PortRange {
        protocol,
        first: port,
        last: port,
    };

    let mut doc = mesh.desired(
        GATEWAY,
        vec![
            policy(GATEWAY, vec![Role::SubnetRouter]),
            policy(MEMBER, vec![]),
        ],
    );
    doc.listen_port = Some(wireguard.port());
    doc.prefixes = MeshPrefixes {
        ipv4: "100.127.88.0/24".parse().expect("prefix"),
        ipv6: "fd00:127:88::/48".parse().expect("prefix"),
    };
    doc.paths[0].candidates = vec![crate::config::Candidate::Direct {
        endpoint: socket.local_addr().expect("bound"),
    }];
    doc.access_rules = Some(mesh.sign(&mesh.rules_doc(
        1,
        vec![AccessRule {
            action: RuleAction::Allow,
            from: vec![IpPrefix::host(addresses(MEMBER).ipv4.into())],
            to: vec![route],
            ports: vec![one(Protocol::Tcp, tcp_port), one(Protocol::Udp, udp_port)],
        }],
    )));
    doc.advertised_routes = vec![mesh.sign(&mesh.routes_doc(GATEWAY, 1, &[&route.to_string()]))];

    let [gateway_key, member_key] = keys;
    let gateway_public = gateway_key.public_key();
    let exchange = Exchange::new(&member_key, &gateway_public).expect("exchange");
    let mut member = Member {
        plane: Plane::new(Gotatun::new(&member_key)),
        socket,
        arrived: VecDeque::new(),
    };
    member.plane.set_local(vec![addresses(MEMBER).ipv4.into()]);
    let gateway_mesh = IpPrefix::host(addresses(GATEWAY).ipv4.into());
    // The forwarder's runtime, on a thread of its own as in the daemon
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let handle = runtime.handle().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let forwarder = std::thread::spawn(move || {
        let _ = runtime.block_on(stopped);
    });
    let platform = OnLoopback(MacTun::open().expect("routing socket"));
    let mut gateway = Runtime::spawn(
        Engine::new(
            node_id(GATEWAY),
            gateway_key,
            UserspaceDataPlane::new(platform),
        ),
        LogSink,
        SystemClock,
        0,
        handle,
    )
    .expect("the gateway");
    gateway.apply(Delivery {
        desired: Ok(validated(doc)),
        limits: Ok(crate::limits::Limits::default()),
        reply: None,
    });

    member.plane.sync_peers(&[PeerSpec {
        public_key: gateway_public,
        preshared_key: agree(&member.socket, exchange, wireguard),
        allowed_ips: vec![gateway_mesh, route],
        endpoint: Some(wireguard),
        persistent_keepalive: None,
    }]);

    // TCP: the service sees the Mac's own address, and its answer reaches the member as from the
    // advertised address
    let service = std::thread::spawn(move || {
        let (mut stream, from) = allowed.accept().expect("a connection");
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).expect("the request");
        stream.write_all(b"from the LAN").expect("the reply");
        (from.ip(), request)
    });
    let from = |port| SocketAddr::new(addresses(MEMBER).ipv4.into(), port);
    let mut connection = Connection::open(
        &mut member,
        from(40_000),
        SocketAddr::new(lan, tcp_port),
        Duration::from_secs(10),
    )
    .expect("the advertised address answers");
    assert_eq!(connection.exchange(&mut member, b"ping"), b"from the LAN");
    assert_eq!(service.join().expect("the service"), (lan, *b"ping"));

    // UDP, through a flow of its own
    let service = std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        let (n, from) = echo.recv_from(&mut buf).expect("a datagram");
        echo.send_to(&buf[..n], from).expect("the answer");
        from.ip()
    });
    let query = packet::udp(from(40_001).ip(), 40_001, lan, udp_port, b"query").expect("fits");
    member.send(&query);
    let answer = member.receive(Duration::from_secs(5), |p| {
        let ip = packet::parse(p)?;
        (ip.src == lan).then(|| packet::udp_payload(p, &ip).map(<[u8]>::to_vec))?
    });
    assert_eq!(answer.as_deref(), Some(&b"query"[..]));
    assert_eq!(service.join().expect("the service"), lan);

    // A port no rule names: nothing answers, and nothing reaches the service
    assert!(
        Connection::open(
            &mut member,
            from(40_002),
            SocketAddr::new(lan, denied_port),
            Duration::from_secs(2),
        )
        .is_none()
    );
    denied.set_nonblocking(true).expect("nonblocking");
    assert_eq!(
        denied.accept().expect_err("no connection").kind(),
        io::ErrorKind::WouldBlock
    );

    gateway.shutdown().expect("the gateway stops");
    let _ = stop.send(());
    forwarder.join().expect("the forwarder");
}
