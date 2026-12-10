//! The DNS responder (design/names-and-diagnostics.md section 2, mesh.md section 11): on UDP port 53
//! of this machine's mesh addresses it answers `A` and `AAAA` for the names under `nett.internal`,
//! from the names in the desired state and the addresses this machine verified. Other names are
//! refused, except that a mobile gateway forwards them for the devices that come through it
//! (section 2.1); the responder never recurses.

use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom as _, SystemRandom};
use rustix::event::{PollFd, PollFlags, Timespec, poll};

/// The suffix of every name the responder answers.
pub const SUFFIX: &str = "nett.internal";
pub const PORT: u16 = 53;
/// Queries and the responder's own replies are at most this long.
const MAX_MESSAGE: usize = 512;
/// Time to live of every answer, in seconds.
const TTL: u32 = 60;
/// Queries per second the responder takes in total; above that they are dropped.
const MAX_RATE: u32 = 1000;
/// How long a wait lasts before the thread checks whether it should stop and expires queries.
const POLL: Duration = Duration::from_millis(500);
/// Datagrams read from one socket each time it is ready, so one busy socket does not starve the
/// others.
const BATCH: usize = 64;
/// Stack of the responder thread: it handles one small message at a time.
const STACK: usize = 64 * 1024;

/// The longest reply passed on from the upstream server.
const MAX_FORWARDED: usize = 4096;
/// Forwarded queries waiting for their reply, in all and from one device.
const MAX_IN_FLIGHT: usize = 256;
const MAX_IN_FLIGHT_DEVICE: usize = 32;
/// A forwarded query without a reply after this long is answered `SERVFAIL`.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the upstream server read from the resolver configuration is used before it is read
/// again.
const UPSTREAM_REFRESH: Duration = Duration::from_secs(10);
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The resolver configuration is read only up to this size.
const MAX_RESOLV_CONF: u64 = 64 * 1024;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// The addresses a name resolves to: both of a member or a device, one of an alias that points
/// into an advertised route.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Addrs {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl Addrs {
    pub fn both(v4: Ipv4Addr, v6: Ipv6Addr) -> Self {
        Self {
            v4: Some(v4),
            v6: Some(v6),
        }
    }

    pub fn one(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self {
                v4: Some(v4),
                v6: None,
            },
            IpAddr::V6(v6) => Self {
                v4: None,
                v6: Some(v6),
            },
        }
    }
}

/// The names the responder answers, in lower case, and their addresses.
pub type NameTable = HashMap<String, Addrs>;

/// A standard query with one question.
struct Question {
    labels: Vec<String>,
    qtype: u16,
    qclass: u16,
    /// Where the question, with its type and class, ends.
    end: usize,
}

impl Question {
    fn parse(query: &[u8]) -> Option<Self> {
        if query.len() < 12 || query.len() > MAX_MESSAGE {
            return None;
        }
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let count = |i: usize| u16::from_be_bytes([query[i], query[i + 1]]);
        let is_query = flags & 0x8000 == 0;
        let opcode = (flags >> 11) & 0xf;
        // One question, nothing else but an optional EDNS record
        if !is_query
            || opcode != 0
            || count(4) != 1
            || count(6) != 0
            || count(8) != 0
            || count(10) > 1
        {
            return None;
        }
        let (labels, end) = read_name(query, 12)?;
        let qtype = u16::from_be_bytes([*query.get(end)?, *query.get(end + 1)?]);
        let qclass = u16::from_be_bytes([*query.get(end + 2)?, *query.get(end + 3)?]);
        Some(Self {
            labels,
            qtype,
            qclass,
            end: end + 4,
        })
    }

    /// The labels before the suffix, or `None` for a name outside it.
    fn host(&self) -> Option<&[String]> {
        let suffix: Vec<&str> = SUFFIX.split('.').collect();
        let n = self.labels.len().checked_sub(suffix.len())?;
        (self.qclass == CLASS_IN && self.labels[n..] == suffix[..]).then(|| &self.labels[..n])
    }
}

/// The reply to one query, or `None` when the query gets no reply at all.
pub fn answer(query: &[u8], names: &NameTable) -> Option<Vec<u8>> {
    let q = Question::parse(query)?;
    reply_to(query, &q, names)
}

fn reply_to(query: &[u8], q: &Question, names: &NameTable) -> Option<Vec<u8>> {
    let (rcode, records) = match q.host() {
        None => (RCODE_REFUSED, Vec::new()),
        Some([name]) => match names.get(name.as_str()) {
            Some(addrs) => (0, records_for(q.qtype, *addrs)),
            None => (RCODE_NXDOMAIN, Vec::new()),
        },
        // The suffix itself exists; nothing deeper does
        Some([]) => (0, Vec::new()),
        Some(_) => (RCODE_NXDOMAIN, Vec::new()),
    };
    let rd = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    let mut out = Vec::with_capacity(MAX_MESSAGE);
    out.extend_from_slice(&query[..2]);
    // A response, authoritative, recursion desired copied, recursion not available
    out.extend_from_slice(&(0x8400 | rd | u16::from(rcode)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(records.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..q.end]);
    for rdata in &records {
        // The name points back at the question
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    (out.len() <= MAX_MESSAGE).then_some(out)
}

/// `SERVFAIL` for a query whose header and question are `head`: the forwarder could not get it
/// answered.
fn servfail(head: &[u8]) -> Vec<u8> {
    let mut out = head.to_vec();
    let rd = u16::from_be_bytes([head[2], head[3]]) & 0x0100;
    // A response, recursion desired copied, recursion available: the device asked a forwarder
    out[2..4].copy_from_slice(&(0x8080 | rd | u16::from(RCODE_SERVFAIL)).to_be_bytes());
    out[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out
}

fn records_for(qtype: u16, addrs: Addrs) -> Vec<Vec<u8>> {
    match qtype {
        TYPE_A => addrs.v4.map(|a| a.octets().to_vec()).into_iter().collect(),
        TYPE_AAAA => addrs.v6.map(|a| a.octets().to_vec()).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// The labels of an uncompressed name starting at `at`, lower case, and the offset after it.
fn read_name(msg: &[u8], mut at: usize) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    let mut total = 0usize;
    loop {
        let len = usize::from(*msg.get(at)?);
        at += 1;
        if len == 0 {
            return Some((labels, at));
        }
        // A compression pointer or a reserved label type has no place in a question
        if len > 63 {
            return None;
        }
        total += len + 1;
        if total > 255 {
            return None;
        }
        let label = msg.get(at..at + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += len;
    }
}

/// What the engine gives the responder after every applied desired state.
#[derive(Debug, Default)]
struct Shared {
    names: Arc<NameTable>,
    /// Addresses of the devices that come through this machine: only their queries are forwarded.
    devices: Arc<BTreeSet<IpAddr>>,
}

/// The responder thread. Dropping it stops the thread.
pub struct DnsServer {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DnsServer {
    /// Binds UDP port `port` on each of `addrs` (this machine's mesh addresses) and starts answering.
    pub fn spawn(addrs: &[IpAddr], port: u16) -> std::io::Result<Self> {
        Self::spawn_with(addrs, port, Upstream::system())
    }

    fn spawn_with(addrs: &[IpAddr], port: u16, upstream: Upstream) -> std::io::Result<Self> {
        let sockets = addrs
            .iter()
            .map(|a| {
                let socket = UdpSocket::bind(SocketAddr::new(*a, port))?;
                socket.set_nonblocking(true)?;
                Ok(socket)
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        let shared: Arc<Mutex<Shared>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            std::thread::Builder::new()
                .name("nett-dns".into())
                .stack_size(STACK)
                .spawn(move || serve(&sockets, &shared, &stop, Forwarder::new(upstream)))?
        };
        Ok(Self {
            shared,
            stop,
            thread: Some(thread),
        })
    }

    /// Replaces the names it answers and the devices it forwards for.
    pub fn set_names(&self, names: NameTable, devices: BTreeSet<IpAddr>) {
        if let Ok(mut shared) = self.shared.lock() {
            *shared = Shared {
                names: Arc::new(names),
                devices: Arc::new(devices),
            };
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(sockets: &[UdpSocket], shared: &Mutex<Shared>, stop: &AtomicBool, mut fwd: Forwarder) {
    let own: Vec<SocketAddr> = sockets.iter().filter_map(|s| s.local_addr().ok()).collect();
    let mut buf = vec![0u8; MAX_FORWARDED + 1];
    let (mut window, mut taken) = (Instant::now(), 0u32);
    let timeout = Timespec::try_from(POLL).unwrap_or(Timespec {
        tv_sec: 0,
        tv_nsec: 500_000_000,
    });
    while !stop.load(Ordering::Relaxed) {
        let ready: Vec<bool> = {
            let mut fds: Vec<PollFd> = sockets
                .iter()
                .map(|s| PollFd::new(s, PollFlags::IN))
                .collect();
            if let Some(up) = fwd.socket() {
                fds.push(PollFd::new(up, PollFlags::IN));
            }
            if poll(&mut fds, Some(&timeout)).is_err() {
                continue;
            }
            fds.iter()
                .map(|f| f.revents().contains(PollFlags::IN))
                .collect()
        };
        if shared.lock().map_or(true, |s| s.devices.is_empty()) {
            fwd.close();
        }
        let now = Instant::now();
        for (via, socket) in sockets.iter().enumerate() {
            if !ready.get(via).copied().unwrap_or(false) {
                continue;
            }
            for _ in 0..BATCH {
                let (len, from) = match socket.recv_from(&mut buf[..=MAX_MESSAGE]) {
                    Ok(got) => got,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => continue,
                };
                if window.elapsed() >= Duration::from_secs(1) {
                    (window, taken) = (Instant::now(), 0);
                }
                if taken >= MAX_RATE {
                    continue;
                }
                let query = &buf[..len];
                let Some(q) = Question::parse(query) else {
                    continue;
                };
                taken += 1;
                // Read for each query once it has arrived: a query sent after the names or the
                // devices changed is judged by the new ones, also within a batch
                let (names, devices) = shared
                    .lock()
                    .map(|s| (Arc::clone(&s.names), Arc::clone(&s.devices)))
                    .unwrap_or_default();
                if q.host().is_none() && devices.contains(&from.ip()) {
                    if let Some(reply) = fwd.forward(query, q.end, via, from, &own, now) {
                        let _ = socket.send_to(&reply, from);
                    }
                } else if let Some(reply) = reply_to(query, &q, &names) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        }
        if ready.get(sockets.len()).copied().unwrap_or(false) {
            fwd.receive(sockets, &mut buf);
        }
        fwd.expire(sockets, now);
    }
}

/// Where the forwarder finds its upstream server: the resolver configuration and the port.
#[derive(Debug, Clone)]
struct Upstream {
    conf: PathBuf,
    port: u16,
}

impl Upstream {
    fn system() -> Self {
        Self {
            conf: PathBuf::from(RESOLV_CONF),
            port: PORT,
        }
    }

    /// The first `nameserver` in the configuration that is not this responder itself.
    fn read(&self, own: &[SocketAddr]) -> Option<SocketAddr> {
        let text = read_limited(&self.conf)?;
        first_nameserver(&text, self.port, own)
    }
}

fn read_limited(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_RESOLV_CONF)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn first_nameserver(text: &str, port: u16, own: &[SocketAddr]) -> Option<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("nameserver"), Some(ip)) => ip.parse::<IpAddr>().ok(),
                _ => None,
            }
        })
        .map(|ip| SocketAddr::new(ip, port))
        .find(|server| !server.ip().is_unspecified() && !own.contains(server))
}

/// A query sent on and not answered yet.
struct Pending {
    device: SocketAddr,
    /// Which of the responder's sockets it came in on, and goes back out of.
    via: usize,
    /// Its header with the device's ID, and its question: enough to answer `SERVFAIL`.
    head: Vec<u8>,
    deadline: Instant,
}

/// The upstream server in use and the socket connected to it.
struct Connected {
    server: SocketAddr,
    socket: UdpSocket,
}

/// Forwards the queries of a gateway's devices to the gateway's own resolver
/// (design/names-and-diagnostics.md section 2.1).
struct Forwarder {
    upstream: Upstream,
    connected: Option<Connected>,
    /// When the resolver configuration was last read.
    read_at: Option<Instant>,
    /// By the ID the forwarder gave the query.
    pending: HashMap<u16, Pending>,
    rng: SystemRandom,
}

impl Forwarder {
    fn new(upstream: Upstream) -> Self {
        Self {
            upstream,
            connected: None,
            read_at: None,
            pending: HashMap::new(),
            rng: SystemRandom::new(),
        }
    }

    fn socket(&self) -> Option<&UdpSocket> {
        self.connected.as_ref().map(|c| &c.socket)
    }

    /// No device comes through this machine: no socket beyond the mesh, nothing in flight.
    fn close(&mut self) {
        self.connected = None;
        self.read_at = None;
        self.pending.clear();
    }

    /// Sends `query` on for `device`; returns a reply to give it at once when it cannot be sent.
    /// A query over the limits gets nothing: the device asks again.
    fn forward(
        &mut self,
        query: &[u8],
        question_end: usize,
        via: usize,
        device: SocketAddr,
        own: &[SocketAddr],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let from_device = self
            .pending
            .values()
            .filter(|p| p.device.ip() == device.ip())
            .count();
        if self.pending.len() >= MAX_IN_FLIGHT || from_device >= MAX_IN_FLIGHT_DEVICE {
            return None;
        }
        let head = query[..question_end].to_vec();
        let id = self.new_id()?;
        let Some(socket) = self.connect(own, now) else {
            return Some(servfail(&head));
        };
        let mut out = query.to_vec();
        out[..2].copy_from_slice(&id.to_be_bytes());
        if socket.send(&out).is_err() {
            return Some(servfail(&head));
        }
        self.pending.insert(
            id,
            Pending {
                device,
                via,
                head,
                deadline: now + FORWARD_TIMEOUT,
            },
        );
        None
    }

    /// The socket connected to the upstream server, reading the configuration again when it is
    /// due; a socket to a server that changed is replaced, and its queries expire.
    fn connect(&mut self, own: &[SocketAddr], now: Instant) -> Option<&UdpSocket> {
        if self
            .read_at
            .is_none_or(|t| now.duration_since(t) >= UPSTREAM_REFRESH)
        {
            self.read_at = Some(now);
            match self.upstream.read(own) {
                Some(server) if self.connected.as_ref().map(|c| c.server) != Some(server) => {
                    self.connected = open(server).ok().map(|socket| Connected { server, socket });
                }
                Some(_) => {}
                None => self.connected = None,
            }
        }
        self.socket()
    }

    /// An ID that no query in flight has.
    fn new_id(&self) -> Option<u16> {
        for _ in 0..16 {
            let mut bytes = [0u8; 2];
            self.rng.fill(&mut bytes).ok()?;
            let id = u16::from_be_bytes(bytes);
            if !self.pending.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Passes the upstream server's replies back to the devices that asked. The socket is
    /// connected, so only that server's datagrams arrive; a reply counts only for an ID in flight.
    fn receive(&mut self, sockets: &[UdpSocket], buf: &mut [u8]) {
        let Some(connected) = &self.connected else {
            return;
        };
        for _ in 0..BATCH {
            let len = match connected.socket.recv(buf) {
                Ok(len) => len,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => continue,
            };
            if !(12..=MAX_FORWARDED).contains(&len) || buf[2] & 0x80 == 0 {
                continue;
            }
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            let Some(p) = self.pending.remove(&id) else {
                continue;
            };
            buf[..2].copy_from_slice(&p.head[..2]);
            if let Some(socket) = sockets.get(p.via) {
                let _ = socket.send_to(&buf[..len], p.device);
            }
        }
    }

    /// Answers `SERVFAIL` to the queries whose time is up.
    fn expire(&mut self, sockets: &[UdpSocket], now: Instant) {
        self.pending.retain(|_, p| {
            if now < p.deadline {
                return true;
            }
            if let Some(socket) = sockets.get(p.via) {
                let _ = socket.send_to(&servfail(&p.head), p.device);
            }
            false
        });
    }
}

fn open(server: SocketAddr) -> std::io::Result<UdpSocket> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(server)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// A standard query with recursion desired for `name`, or `None` when a label is empty or longer
/// than 63 bytes.
fn encode_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..=63).contains(l))?;
        q.push(len);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(q)
}

/// Asks the responder at `server` for the IPv4 address of `name`, as `nett doctor` does: the
/// address in its answer, or `None` when it does not answer within `wait` or answers without one.
pub fn lookup_ipv4(server: SocketAddr, name: &str, wait: Duration) -> Option<Ipv4Addr> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).ok()?;
    socket.set_read_timeout(Some(wait)).ok()?;
    let id = u16::try_from(std::process::id() & 0xffff).unwrap_or(0x6e74);
    let query = encode_query(id, name, TYPE_A)?;
    socket.send_to(&query, server).ok()?;
    let mut buf = [0u8; MAX_MESSAGE];
    let (len, from) = socket.recv_from(&mut buf).ok()?;
    let reply = &buf[..len];
    // The same ID, a response with no error, and one answer after the echoed question
    if from != server || reply.len() < query.len() || reply[..2] != query[..2] {
        return None;
    }
    if reply[2] & 0x80 == 0 || reply[3] & 0x0f != 0 || reply[6..8] == [0, 0] {
        return None;
    }
    // The answer: name pointer, type, class, time to live, length, then four bytes of address
    let rdata = reply.get(query.len() + 12..query.len() + 16)?;
    let rtype = reply.get(query.len() + 2..query.len() + 4)?;
    (rtype == TYPE_A.to_be_bytes()).then(|| Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        encode_query(0x1234, name, qtype).expect("a valid name")
    }

    fn table() -> NameTable {
        [
            (
                "nas".to_owned(),
                Addrs::both(
                    "100.88.0.6".parse().expect("v4"),
                    "fd00:88::6".parse().expect("v6"),
                ),
            ),
            (
                "printer".to_owned(),
                Addrs::one("192.0.2.20".parse().expect("v4")),
            ),
        ]
        .into()
    }

    fn rcode(reply: &[u8]) -> u8 {
        reply[3] & 0x0f
    }

    fn answers(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[6], reply[7]])
    }

    #[test]
    fn members_resolve_under_the_suffix() {
        let reply = answer(&query("NAS.nett.internal", TYPE_A), &table()).expect("reply");
        assert_eq!(&reply[..2], &[0x12, 0x34], "the query's id");
        assert_eq!(reply[2] & 0x84, 0x84, "a response, authoritative");
        assert_eq!((rcode(&reply), answers(&reply)), (0, 1));
        assert_eq!(&reply[reply.len() - 4..], &[100, 88, 0, 6]);
        let v6 = answer(&query("nas.nett.internal", TYPE_AAAA), &table()).expect("reply");
        assert_eq!(answers(&v6), 1);
        assert_eq!(
            &v6[v6.len() - 16..],
            &"fd00:88::6".parse::<Ipv6Addr>().expect("v6").octets()
        );
        let other = answer(&query("nas.nett.internal", 16), &table()).expect("reply");
        assert_eq!((rcode(&other), answers(&other)), (0, 0), "TXT: no records");
    }

    /// An alias into an advertised route has the one address it points at
    #[test]
    fn a_name_with_one_address_answers_only_its_family() {
        let v4 = answer(&query("printer.nett.internal", TYPE_A), &table()).expect("reply");
        assert_eq!((rcode(&v4), answers(&v4)), (0, 1));
        assert_eq!(&v4[v4.len() - 4..], &[192, 0, 2, 20]);
        let v6 = answer(&query("printer.nett.internal", TYPE_AAAA), &table()).expect("reply");
        assert_eq!((rcode(&v6), answers(&v6)), (0, 0), "no IPv6 address");
    }

    #[test]
    fn only_the_suffix_is_answered() {
        let unknown = answer(&query("mac.nett.internal", TYPE_A), &table()).expect("reply");
        assert_eq!(rcode(&unknown), RCODE_NXDOMAIN);
        let deeper = answer(&query("a.nas.nett.internal", TYPE_A), &table()).expect("reply");
        assert_eq!(rcode(&deeper), RCODE_NXDOMAIN);
        let elsewhere = answer(&query("example.com", TYPE_A), &table()).expect("reply");
        assert_eq!((rcode(&elsewhere), answers(&elsewhere)), (RCODE_REFUSED, 0));
        let suffix = answer(&query("nett.internal", TYPE_A), &table()).expect("reply");
        assert_eq!((rcode(&suffix), answers(&suffix)), (0, 0));
    }

    #[test]
    fn malformed_queries_get_no_reply() {
        assert!(answer(&[0; 11], &table()).is_none(), "too short");
        assert!(answer(&[0; 600], &table()).is_none(), "too long");
        let mut response = query("nas.nett.internal", TYPE_A);
        response[2] |= 0x80;
        assert!(answer(&response, &table()).is_none(), "a response");
        let mut two = query("nas.nett.internal", TYPE_A);
        two[5] = 2;
        assert!(answer(&two, &table()).is_none(), "two questions");
        let mut pointer = query("nas.nett.internal", TYPE_A);
        pointer[12] = 0xc0;
        assert!(
            answer(&pointer, &table()).is_none(),
            "a compression pointer"
        );
        let truncated = &query("nas.nett.internal", TYPE_A)[..20];
        assert!(answer(truncated, &table()).is_none(), "cut short");
    }

    #[test]
    fn the_upstream_server_is_the_first_nameserver_that_is_not_this_responder() {
        let own: Vec<SocketAddr> = vec!["100.88.0.5:53".parse().expect("own")];
        let conf = "# generated\nsearch example.com\nnameserver 100.88.0.5\n\
                    nameserver fe80::1%eth0\nnameserver 0.0.0.0\nnameserver 127.0.0.53\n\
                    nameserver 192.0.2.1\n";
        assert_eq!(
            first_nameserver(conf, 53, &own),
            Some("127.0.0.53:53".parse().expect("server"))
        );
        assert_eq!(first_nameserver("search example.com\n", 53, &own), None);
    }

    fn free_port() -> u16 {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("free port");
        probe.local_addr().expect("addr").port()
    }

    fn client() -> UdpSocket {
        let c = UdpSocket::bind("127.0.0.1:0").expect("client");
        c.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        c
    }

    fn recv(c: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = [0u8; 1024];
        c.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }

    /// A resolver configuration in its own directory, naming `server` with the port the test's
    /// upstream listens on.
    fn upstream_at(dir: &Path, server: SocketAddr) -> Upstream {
        let conf = dir.join("resolv.conf");
        std::fs::write(&conf, format!("nameserver {}\n", server.ip())).expect("written");
        Upstream {
            conf,
            port: server.port(),
        }
    }

    #[test]
    fn the_responder_answers_on_its_socket() {
        let port = free_port();
        let server = DnsServer::spawn(&["127.0.0.1".parse().expect("ip")], port).expect("bound");
        server.set_names(table(), BTreeSet::new());
        let c = client();
        c.send_to(&query("nas.nett.internal", TYPE_A), ("127.0.0.1", port))
            .expect("sent");
        let reply = recv(&c).expect("answered");
        assert_eq!(&reply[reply.len() - 4..], &[100, 88, 0, 6]);
        let at: SocketAddr = ("127.0.0.1".parse::<IpAddr>().expect("ip"), port).into();
        let wait = Duration::from_secs(2);
        assert_eq!(
            lookup_ipv4(at, "nas.nett.internal", wait),
            Some("100.88.0.6".parse().expect("ip"))
        );
        assert_eq!(lookup_ipv4(at, "other.nett.internal", wait), None);
        drop(server);
    }

    /// A gateway forwards a name outside the mesh for its devices only, and the reply comes back
    /// with the device's ID; a datagram with an ID not in flight is not passed on
    #[test]
    fn a_gateway_forwards_for_its_devices_only() {
        let dir = tempfile::tempdir().expect("dir");
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        upstream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let up_at = upstream.local_addr().expect("addr");
        let port = free_port();
        let server = DnsServer::spawn_with(
            &["127.0.0.1".parse().expect("ip")],
            port,
            upstream_at(dir.path(), up_at),
        )
        .expect("bound");
        let device = client();
        let at = ("127.0.0.1", port);

        // Not a device yet: refused, and nothing reaches the upstream server
        server.set_names(table(), BTreeSet::new());
        device
            .send_to(&query("example.com", TYPE_A), at)
            .expect("sent");
        let refused = recv(&device).expect("refused");
        assert_eq!(rcode(&refused), RCODE_REFUSED);

        server.set_names(table(), [device.local_addr().expect("a").ip()].into());
        device
            .send_to(&query("example.com", TYPE_A), at)
            .expect("sent");
        let mut buf = [0u8; 512];
        let (n, from) = upstream.recv_from(&mut buf).expect("forwarded");
        let forwarded = buf[..n].to_vec();
        assert_eq!(
            &forwarded[2..],
            &query("example.com", TYPE_A)[2..],
            "as it came"
        );
        // A reply with another ID first: dropped
        let mut stray = forwarded.clone();
        stray[2] |= 0x80;
        stray[0] ^= 0xff;
        upstream.send_to(&stray, from).expect("stray");
        let mut reply = forwarded.clone();
        reply[2] |= 0x80;
        reply[3] |= 0x80;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        reply[7] = 1;
        upstream.send_to(&reply, from).expect("reply");
        let got = recv(&device).expect("passed on");
        assert_eq!(&got[..2], &[0x12, 0x34], "the device's own ID");
        assert_eq!(&got[got.len() - 4..], &[192, 0, 2, 7]);
        assert_eq!(&got[2..], &reply[2..], "otherwise as the server sent it");

        // Names in the mesh are still answered here
        device
            .send_to(&query("nas.nett.internal", TYPE_A), at)
            .expect("sent");
        let local = recv(&device).expect("answered");
        assert_eq!(&local[local.len() - 4..], &[100, 88, 0, 6]);
        drop(server);
    }

    /// The limits on queries in flight hold, and a query without a reply in time gets `SERVFAIL`
    #[test]
    fn forwarded_queries_are_bounded_and_expire() {
        let dir = tempfile::tempdir().expect("dir");
        let silent = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        let mut fwd = Forwarder::new(upstream_at(dir.path(), silent.local_addr().expect("addr")));
        let responder = UdpSocket::bind("127.0.0.1:0").expect("responder");
        let device = client();
        let other = client();
        let own = [responder.local_addr().expect("own")];
        let now = Instant::now();
        let q = query("example.com", TYPE_A);
        let end = Question::parse(&q).expect("parsed").end;
        let addr = |c: &UdpSocket| c.local_addr().expect("addr");
        for _ in 0..MAX_IN_FLIGHT_DEVICE + 5 {
            assert!(fwd.forward(&q, end, 0, addr(&device), &own, now).is_none());
        }
        assert_eq!(
            fwd.pending.len(),
            MAX_IN_FLIGHT_DEVICE,
            "one device's limit"
        );
        // Another port of the same address is the same device
        let mut same_ip = addr(&other);
        same_ip.set_port(addr(&device).port().wrapping_add(1));
        fwd.forward(&q, end, 0, same_ip, &own, now);
        assert_eq!(fwd.pending.len(), MAX_IN_FLIGHT_DEVICE);

        fwd.expire(std::slice::from_ref(&responder), now + FORWARD_TIMEOUT);
        assert!(fwd.pending.is_empty());
        let failed = recv(&device).expect("SERVFAIL");
        assert_eq!(&failed[..2], &[0x12, 0x34]);
        assert_eq!((failed[2] & 0x80, rcode(&failed)), (0x80, RCODE_SERVFAIL));
        assert_eq!(&failed[12..], &q[12..], "the question");

        // The limit for all devices together
        for i in 0..MAX_IN_FLIGHT + 5 {
            let device: SocketAddr = (
                Ipv4Addr::new(100, 88, 1, u8::try_from(i % 250).expect("small")),
                5000,
            )
                .into();
            fwd.forward(&q, end, 0, device, &own, now);
        }
        assert_eq!(fwd.pending.len(), MAX_IN_FLIGHT);
        fwd.close();
        assert!(fwd.pending.is_empty() && fwd.socket().is_none());
    }

    /// Without an upstream server the device is told at once
    #[test]
    fn no_upstream_server_is_servfail() {
        let dir = tempfile::tempdir().expect("dir");
        let conf = dir.path().join("resolv.conf");
        std::fs::write(&conf, "search example.com\n").expect("written");
        let mut fwd = Forwarder::new(Upstream { conf, port: 53 });
        let q = query("example.com", TYPE_A);
        let end = Question::parse(&q).expect("parsed").end;
        let reply = fwd
            .forward(
                &q,
                end,
                0,
                "127.0.0.1:5000".parse().expect("a"),
                &[],
                Instant::now(),
            )
            .expect("SERVFAIL");
        assert_eq!(rcode(&reply), RCODE_SERVFAIL);
    }
}
