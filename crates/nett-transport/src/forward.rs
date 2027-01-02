//! Forwarding between loopback ports and TLS connections (design/mesh.md section 5.3).
//!
//! It runs in the nett daemon, which asks the mesh for its configuration (ADR 0013). One task per
//! TLS relay: it connects to the relay when the first packet arrives and stays connected afterwards
//! (keepalive every 25 seconds, i.e. a standby connection), and reconnects when a packet arrives
//! after a disconnect. The first message on a connection must be a relay probe sent by the mesh
//! (the relay authenticates it from this): a new connection with no probe waiting asks the mesh
//! for one, and until it arrives other packets are held in a bounded queue.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use nett_core::transport::{
    MAX_MESSAGE, ObfsTarget, RELAY_PROBE, RELAY_REPLY, TlsCheck, TlsTarget, TransportConfig,
};
use nett_mesh::helper::HelperSource;
use nett_mesh::loopback::LoopbackPorts;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use crate::client;
use crate::queue::{self, SEND_QUEUE};

/// WebSocket keepalive interval (design/mesh.md section 5.3).
pub const KEEPALIVE: Duration = Duration::from_secs(25);
/// Connections to a relay start at most this often: one that closes after it ran for longer, as when
/// a reverse proxy in front of the relay reloads, is replaced with the next packet, and one that
/// failed is tried again no sooner.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// While a relay keeps failing for the same reason, the failure is logged again at warn this long
/// after it last was.
const REPEAT_WARNING: Duration = Duration::from_secs(600);
/// After a relay's loopback port failed, for example while another process still holds it, it is
/// opened again after a delay that starts here and doubles up to [`REOPEN_MAX`].
const REOPEN_DELAY: Duration = Duration::from_secs(1);
const REOPEN_MAX: Duration = Duration::from_secs(60);
/// Number of packets held before the connection is authenticated: they go to the connection's send
/// queue, which keeps as many.
const MAX_HELD: usize = SEND_QUEUE;
/// How long a packet is worth holding: the mesh counts a probe as lost after 10 seconds and sends a
/// key request anew, WireGuard its handshake after 5, and a relay takes no probe older than 30
/// (design/mesh.md section 7.2).
const HELD_FOR: Duration = Duration::from_secs(10);
/// The queue of messages a connection hands to the forwarding task.
const EVENT_QUEUE: usize = 256;
/// A connection is replaced when nothing has come back on it for this long after a ping, or while it
/// takes nothing more. The mesh counts a probe as lost after 10 seconds (design/mesh.md section 7),
/// and a WireGuard peer that only receives sends a keepalive every 10: a working connection behind a
/// deep queue is heard from sooner.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a connection that ends may take to say so: one that takes nothing more is dropped.
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum ready packets coalesced into one WebSocket/TLS flush (~15.7 KiB at 1312 B/packet,
/// fitting inside a single 16 KiB TLS record). Never waits for more packets to arrive.
const FLUSH_BATCH: usize = 12;
/// Interval for asking the mesh whether it has a new configuration: each question is a message to
/// its worker thread.
const CONFIG_POLL: Duration = Duration::from_secs(1);

/// The current configuration; `None` while there is none yet. The worker thread answers within its
/// query timeout; a busy one is asked again.
async fn fetch(
    mesh: &Arc<dyn HelperSource + Sync>,
) -> Result<Option<TransportConfig>, tokio::task::JoinError> {
    let mesh = Arc::clone(mesh);
    tokio::task::spawn_blocking(move || mesh.transport().flatten()).await
}

/// Runs until `shutdown` completes. When there is no configuration yet it waits; when the
/// configuration changes, targets that stay keep their task and connection, and only the ones that
/// changed are started or stopped. A new target serves the loopback port the mesh opened for it
/// ahead (`ports`), so what WireGuard sent there before the task started is not lost. A
/// configuration that cannot be applied leaves the running transports as they are: they may be the
/// only path this machine has.
pub async fn run(
    mesh: Arc<dyn HelperSource + Sync>,
    ports: Arc<LoopbackPorts>,
    shutdown: impl Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    let mut current: Option<TransportConfig> = None;
    // Reported once each, not at every poll
    let mut refused: Option<TransportConfig> = None;
    let mut asking_failed = false;
    let mut tls = Vec::new();
    let mut obfs = Vec::new();
    let mut poll = tokio::time::interval(CONFIG_POLL);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = poll.tick() => {
                let config = match fetch(&mesh).await {
                    Ok(config) => {
                        asking_failed = false;
                        config
                    }
                    Err(error) => {
                        if !std::mem::replace(&mut asking_failed, true) {
                            tracing::error!(%error, "asking the mesh for the transport config; the running transports stay as they are");
                        }
                        continue;
                    }
                };
                let Some(config) = config else { continue };
                if current.as_ref() == Some(&config) || refused.as_ref() == Some(&config) {
                    continue;
                }
                if let Err(error) = config.validate() {
                    tracing::error!(%error, "refused the transport config from the mesh; the running transports stay as they are");
                    refused = Some(config);
                    continue;
                }
                refused = None;
                // Every task forwards to WireGuard's port through the interface: when those change,
                // every target starts again
                let same_base = current.as_ref().is_some_and(|c| {
                    (c.wireguard_port, c.interface) == (config.wireguard_port, config.interface)
                });
                tls.retain(|(t, _)| same_base && config.targets.contains(t));
                obfs.retain(|(t, _)| same_base && config.obfs.contains(t));
                let wireguard = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), config.wireguard_port);
                let start = |target: Target| {
                    PortTask(tokio::spawn(target.run(wireguard, config.interface, ports.clone())))
                };
                start_missing(&mut tls, &config.targets, |t| start(Target::Tls(t, mesh.clone())));
                start_missing(&mut obfs, &config.obfs, |t| start(Target::Obfs(t)));
                tracing::info!(
                    targets = config.targets.len(),
                    obfuscated = config.obfs.len(),
                    "transport config applied"
                );
                current = Some(config);
            }
        }
    }
}

/// A forwarding task that stops with its supervisor: when `run` returns or is dropped, the task
/// ends and its loopback port closes, where dropping the bare `JoinHandle` would leave it running.
struct PortTask(JoinHandle<()>);

impl Drop for PortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn start_missing<T: Clone + PartialEq>(
    running: &mut Vec<(T, PortTask)>,
    targets: &[T],
    start: impl Fn(T) -> PortTask,
) {
    for target in targets {
        if !running.iter().any(|(active, _)| active == target) {
            running.push((target.clone(), start(target.clone())));
        }
    }
}

/// The loopback port of a target: the one the mesh opened ahead, or opened here.
async fn loopback_port(ports: &LoopbackPorts, listen: SocketAddr) -> std::io::Result<UdpSocket> {
    match ports.take(listen) {
        Some(socket) => UdpSocket::from_std(socket),
        None => {
            let socket = UdpSocket::bind(listen).await?;
            nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
            Ok(socket)
        }
    }
}

/// A configured port lives until its target is removed. Only TLS needs to ask
/// the mesh for a fresh authentication probe when it reconnects.
pub(crate) enum Target {
    Tls(TlsTarget, Arc<dyn HelperSource + Sync>),
    Obfs(ObfsTarget),
}

impl Target {
    pub(crate) async fn run(
        self,
        wireguard: SocketAddr,
        interface: Option<u32>,
        ports: Arc<LoopbackPorts>,
    ) {
        let (listen, stopped) = match &self {
            Self::Tls(t, _) => (t.listen, "TLS transport for this relay stopped"),
            Self::Obfs(t) => (t.listen, "obfuscated transport for this port stopped"),
        };
        let mut delay = REOPEN_DELAY;
        loop {
            let started = Instant::now();
            let result = match loopback_port(&ports, listen).await {
                Ok(socket) => match &self {
                    Self::Tls(t, mesh) => {
                        forward_tls(t, wireguard, interface, socket, mesh.as_ref()).await
                    }
                    Self::Obfs(t) => {
                        crate::obfuscated::forward(t, wireguard, interface, socket).await
                    }
                },
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                // A port that worked for a while starts over from the shortest delay.
                if started.elapsed() > REOPEN_MAX {
                    delay = REOPEN_DELAY;
                }
                tracing::warn!(%listen, %error, retry_in = ?delay, "{stopped}");
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(REOPEN_MAX);
        }
    }
}

enum Out {
    Data(Vec<u8>),
    Ping,
}

enum Event {
    Connected(queue::Sender<Out>),
    /// A connection could not be made, for this reason.
    Failed(String),
    Message(Vec<u8>),
    Closed,
}

struct Link {
    tx: queue::Sender<Out>,
    /// A relay probe has already been sent on this connection.
    authenticated: bool,
}

/// The attempts to connect to one relay that failed since it was last connected. The mesh's probes
/// of the relay pace the attempts, every second while it looks for a path (design/mesh.md section
/// 7), so a relay that keeps failing for one reason is logged at warn when that reason appears and
/// again every [`REPEAT_WARNING`], and each attempt at debug.
#[derive(Debug, Default)]
struct Failures {
    /// The reason last logged at warn, and when.
    warned: Option<(String, Instant)>,
    /// Failed attempts since that warning.
    since_warning: u32,
    /// Failed attempts since the last connection.
    total: u32,
}

impl Failures {
    /// Records an attempt that failed for `reason`; when it is to be logged at warn, returns the
    /// attempts that failed since the warning before it, this one included.
    fn failed(&mut self, reason: &str, now: Instant) -> Option<u32> {
        self.total = self.total.saturating_add(1);
        self.since_warning = self.since_warning.saturating_add(1);
        let due = self.warned.as_ref().is_none_or(|(last, at)| {
            last != reason || now.saturating_duration_since(*at) >= REPEAT_WARNING
        });
        if !due {
            return None;
        }
        self.warned = Some((reason.to_owned(), now));
        Some(std::mem::take(&mut self.since_warning))
    }

    /// A connection was made: returns how many attempts failed before it, and starts over.
    fn connected(&mut self) -> u32 {
        std::mem::take(self).total
    }
}

async fn forward_tls(
    target: &TlsTarget,
    wireguard: SocketAddr,
    interface: Option<u32>,
    udp: UdpSocket,
    mesh: &(dyn HelperSource + Sync),
) -> std::io::Result<()> {
    let connector = client::connector(&target.check).map_err(std::io::Error::other)?;
    let (events_tx, mut events) = mpsc::channel(EVENT_QUEUE);
    let mut link: Option<Link> = None;
    let mut connecting = false;
    let mut next_attempt = Instant::now();
    let mut failures = Failures::default();
    let mut held = Held::default();
    // The mesh port that sent the probe: relay replies go back to it
    let mut probe_source: Option<SocketAddr> = None;
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut pending = Vec::with_capacity(SEND_QUEUE);
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    loop {
        tokio::select! {
            ready = udp.readable() => {
                ready?;
                for _ in 0..SEND_QUEUE {
                    let (len, from) = match udp.try_recv_from(&mut buf) {
                        Ok(got) => got,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    };
                    // Forward only packets sent by this machine
                    if !from.ip().is_loopback() || len == 0 {
                        continue;
                    }
                    let data = buf[..len].to_vec();
                    let probe = data[0] == RELAY_PROBE;
                    if probe {
                        probe_source = Some(from);
                    }
                    match link.as_mut() {
                        Some(l) if l.authenticated => {
                            pending.push(Out::Data(data));
                        }
                        Some(l) if probe => {
                            l.tx.first(Out::Data(data));
                            l.authenticated = true;
                            flush(l, &mut held);
                        }
                        _ => {
                            let now = Instant::now();
                            held.push(data, now);
                            if link.is_none() && !connecting && now >= next_attempt {
                                connecting = true;
                                next_attempt = now + RECONNECT_DELAY;
                                tokio::spawn(connection(
                                    target.connect,
                                    target.check.clone(),
                                    interface,
                                    connector.clone(),
                                    events_tx.clone(),
                                ));
                            }
                        }
                    }
                }
                if !pending.is_empty()
                    && let Some(l) = link.as_ref()
                {
                    l.tx.push_batch(&mut pending);
                } else {
                    pending.clear();
                }
                // The connection takes what was queued before the next packets push it out
                tokio::task::yield_now().await;
            }
            Some(first) = events.recv() => {
                let mut next = Some(first);
                for _ in 0..SEND_QUEUE {
                    let Some(event) = next.take() else { break };
                    match event {
                        Event::Connected(tx) => {
                            connecting = false;
                            match failures.connected() {
                                0 => tracing::info!(relay = %target.connect, "TLS relay connected"),
                                failed => tracing::info!(
                                    relay = %target.connect,
                                    failed_attempts = failed,
                                    "TLS relay connected"
                                ),
                            }
                            let mut l = Link { tx, authenticated: false };
                            // The first message is a held probe; the rest follow in arrival order. Without
                            // one the relay forwards nothing yet, so the mesh sends one now rather than at
                            // its next probe of this relay, which can be seconds away
                            if let Some(first) = held.take_probe(Instant::now()) {
                                l.tx.first(Out::Data(first));
                                l.authenticated = true;
                                flush(&l, &mut held);
                            } else {
                                mesh.tls_connected(target.listen);
                            }
                            link = Some(l);
                        }
                        Event::Failed(error) => {
                            connecting = false;
                            match failures.failed(&error, Instant::now()) {
                                Some(attempts) => {
                                    tracing::warn!(%error, attempts, "TLS relay connection failed");
                                }
                                None => tracing::debug!(%error, "TLS relay connection failed"),
                            }
                        }
                        Event::Message(data) => {
                            let to = if data.first() == Some(&RELAY_REPLY) { probe_source } else { Some(wireguard) };
                            if let Some(to) = to {
                                drop(udp.try_send_to(&data, to));
                            }
                        }
                        Event::Closed => {
                            link = None;
                        }
                    }
                    next = events.try_recv().ok();
                }
            }
            _ = keepalive.tick() => {
                if let Some(l) = &link {
                    l.tx.push(Out::Ping);
                }
            }
        }
    }
}

/// The packets waiting for a connection, in arrival order.
#[derive(Default)]
struct Held(VecDeque<(Instant, Vec<u8>)>);

impl Held {
    fn push(&mut self, data: Vec<u8>, now: Instant) {
        self.expire(now);
        if self.0.len() >= MAX_HELD {
            self.0.pop_front();
        }
        self.0.push_back((now, data));
    }

    /// The oldest relay probe still worth sending.
    fn take_probe(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.expire(now);
        let probe = self
            .0
            .iter()
            .position(|(_, d)| d.first() == Some(&RELAY_PROBE))?;
        self.0.remove(probe).map(|(_, data)| data)
    }

    fn expire(&mut self, now: Instant) {
        self.0
            .retain(|(at, _)| now.saturating_duration_since(*at) < HELD_FOR);
    }
}

fn flush(link: &Link, held: &mut Held) {
    held.expire(Instant::now());
    for (_, data) in held.0.drain(..) {
        link.tx.push(Out::Data(data));
    }
}

/// One connection to a relay: after connecting, hands received binary messages to the forwarding
/// task, and writes the forwarding task's packets to the connection.
async fn connection(
    addr: SocketAddr,
    check: TlsCheck,
    interface: Option<u32>,
    connector: TlsConnector,
    events: mpsc::Sender<Event>,
) {
    let ws = match client::connect(addr, &check, interface, &connector).await {
        Ok(ws) => ws,
        Err(error) => {
            drop(events.send(Event::Failed(error.to_string())).await);
            return;
        }
    };
    let (tx, mut rx) = queue::queue();
    if events.send(Event::Connected(tx)).await.is_err() {
        return;
    }
    let reason = carry(ws, &mut rx, &events).await;
    tracing::info!(relay = %addr, reason, "TLS relay connection closed");
    drop(events.send(Event::Closed).await);
}

/// Why a connection ends that is taken as dead.
const SILENT: &str = "nothing comes back on it";

/// Carries messages both ways over one connection until it ends, and says why it did. Each way goes
/// on by itself: while the connection takes nothing more, what arrives on it is still read. A line
/// can go dead with neither end told, so each probe of the relay is followed by a ping on the
/// connection itself, and when nothing at all comes back within [`ANSWER_TIMEOUT`] the connection
/// ends (design/mesh.md section 5.3).
async fn carry<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    rx: &mut queue::Receiver<Out>,
    events: &mpsc::Sender<Event>,
) -> &'static str {
    let (mut sink, mut source) = ws.split();
    // Counts what has come in, so the sending way can tell whether anything did since
    let heard = AtomicU64::new(0);
    let incoming = async {
        while let Some(Ok(message)) = source.next().await {
            heard.fetch_add(1, Ordering::Relaxed);
            match message {
                Message::Binary(data) => {
                    if events.send(Event::Message(data.to_vec())).await.is_err() {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
        "ended by the far end"
    };
    let outgoing = async {
        // When the last ping was sent, and what had come in by then
        let mut pinged: Option<(tokio::time::Instant, u64)> = None;
        let mut batch = Vec::with_capacity(FLUSH_BATCH);
        loop {
            // A ping that something has followed is answered
            pinged = pinged.filter(|(_, before)| heard.load(Ordering::Relaxed) == *before);
            let due = pinged.map(|(at, _)| at + ANSWER_TIMEOUT);
            let first = tokio::select! {
                out = rx.recv() => out,
                () = tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)),
                    if due.is_some() =>
                {
                    if pinged.is_some_and(|(_, before)| heard.load(Ordering::Relaxed) == before) {
                        return SILENT;
                    }
                    continue;
                }
            };
            let Some(first) = first else {
                return "its port closed";
            };
            batch.clear();
            batch.push(first);
            // Coalesce any packets already waiting into one TLS/TCP flush without delaying single
            // packets
            rx.try_drain(&mut batch, FLUSH_BATCH);
            let mut need_ping = false;
            let mut fed = false;
            for out in batch.drain(..) {
                match out {
                    Out::Data(data) => {
                        if data.first() == Some(&RELAY_PROBE) {
                            need_ping = true;
                        }
                        if let Err(reason) = feed(&mut sink, Message::binary(data), &heard).await {
                            return reason;
                        }
                        fed = true;
                    }
                    Out::Ping => {
                        need_ping = true;
                    }
                }
            }
            if need_ping && pinged.is_none() {
                pinged = Some((tokio::time::Instant::now(), heard.load(Ordering::Relaxed)));
                let ping = Message::Ping(Vec::new().into());
                if let Err(reason) = feed(&mut sink, ping, &heard).await {
                    return reason;
                }
                fed = true;
            }
            if fed && let Err(reason) = flush_sink(&mut sink, &heard).await {
                return reason;
            }
        }
    };
    let reason = tokio::select! {
        reason = incoming => reason,
        reason = outgoing => reason,
    };
    drop(tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await);
    reason
}

/// Waits until `io` completes; an error says why the connection is to end: it failed, or nothing
/// came in either for [`ANSWER_TIMEOUT`]. A slow line alone may need longer than that: the system
/// takes more only once a good part of a large buffer has gone out.
async fn wait_io<E>(
    io: impl Future<Output = Result<(), E>>,
    heard: &AtomicU64,
) -> Result<(), &'static str> {
    tokio::pin!(io);
    loop {
        let before = heard.load(Ordering::Relaxed);
        match tokio::time::timeout(ANSWER_TIMEOUT, &mut io).await {
            Ok(sent) => return sent.map_err(|_| "it failed"),
            Err(_) if heard.load(Ordering::Relaxed) == before => return Err(SILENT),
            Err(_) => {}
        }
    }
}

async fn feed<S: AsyncRead + AsyncWrite + Unpin>(
    sink: &mut SplitSink<WebSocketStream<S>, Message>,
    message: Message,
    heard: &AtomicU64,
) -> Result<(), &'static str> {
    wait_io(sink.feed(message), heard).await
}

async fn flush_sink<S: AsyncRead + AsyncWrite + Unpin>(
    sink: &mut SplitSink<WebSocketStream<S>, Message>,
    heard: &AtomicU64,
) -> Result<(), &'static str> {
    wait_io(sink.flush(), heard).await
}

#[cfg(test)]
mod tests {
    use nett_core::transport::CertFingerprint;
    use nett_mesh::helper::RelayAssignment;

    use super::*;

    /// The mesh answering for the forwarding that runs inside it.
    struct Mesh(std::sync::Mutex<TransportConfig>);

    impl HelperSource for Mesh {
        fn relay(&self) -> Option<Option<RelayAssignment>> {
            Some(None)
        }

        fn tls_entry(&self, _: CertFingerprint) -> Option<Option<nett_mesh::helper::EntryListen>> {
            Some(None)
        }

        fn transport(&self) -> Option<Option<TransportConfig>> {
            Some(Some(self.0.lock().expect("config").clone()))
        }

        fn tls_connected(&self, _: SocketAddr) {}
    }

    /// The mesh's probes pace the attempts to connect to a relay, every second while it looks for a
    /// path, so a relay that keeps failing for one reason is warned about when the reason appears
    /// and every ten minutes after, with the attempts in between; a connection starts over.
    #[test]
    fn a_relay_failing_the_same_way_is_warned_about_once_per_reason() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut failures = Failures::default();
        assert_eq!(failures.failed("refused", at(0)), Some(1));
        for s in 1..REPEAT_WARNING.as_secs() {
            assert_eq!(failures.failed("refused", at(s)), None, "second {s}");
        }
        assert_eq!(
            failures.failed("refused", at(REPEAT_WARNING.as_secs())),
            Some(600)
        );
        assert_eq!(
            failures.failed("timed out", at(REPEAT_WARNING.as_secs() + 1)),
            Some(1)
        );
        assert_eq!(failures.connected(), 602);
        assert_eq!(failures.failed("timed out", at(700)), Some(1));
    }

    /// A connection that takes nothing more for now is still read: with a line slower one way than
    /// the other, waiting for the slow way held the fast one to its pace, and two ends that each
    /// wait for the other to read would both stop.
    #[tokio::test]
    async fn the_relay_is_read_while_what_goes_to_it_waits() {
        let (near, mut far) = pair(1024).await;
        let (tx, mut rx) = queue::queue();
        let (events, mut received) = mpsc::channel(EVENT_QUEUE);
        tokio::spawn(async move { carry(near, &mut rx, &events).await });
        for n in 0..20u8 {
            // More than the connection holds, and the far end reads none of it
            tx.push(Out::Data(vec![4; 1400]));
            let message = tokio::time::timeout(Duration::from_secs(2), async {
                far.send(Message::binary(vec![4, n])).await.expect("sent");
                received.recv().await
            });
            match message.await {
                Ok(Some(Event::Message(data))) => assert_eq!(data, [4, n]),
                _ => panic!("message {n} was not read"),
            }
        }
    }

    /// Both ends of a connection that holds `size` bytes each way, the member's first.
    async fn pair(
        size: usize,
    ) -> (
        WebSocketStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (near, far) = tokio::io::duplex(size);
        (
            WebSocketStream::from_raw_socket(near, Role::Client, None).await,
            WebSocketStream::from_raw_socket(far, Role::Server, None).await,
        )
    }

    /// A line can go dead with neither end told, as when a router restarts and forgets the
    /// connection. The relay then answers nothing, or the connection takes nothing more; either way
    /// it ends, so the next packet makes a new one, rather than when the system gives up on it after
    /// a quarter of an hour.
    #[tokio::test(start_paused = true)]
    async fn a_relay_connection_gone_silent_is_given_up() {
        let (events, _received) = mpsc::channel(EVENT_QUEUE);
        // The second connection holds less than the packet: not even a ping gets onto it
        for (size, packet) in [(64 * 1024, vec![RELAY_PROBE; 64]), (16, vec![4; 1400])] {
            let (near, _silent) = pair(size).await;
            let (tx, mut rx) = queue::queue();
            tx.push(Out::Data(packet));
            let start = tokio::time::Instant::now();
            let ended = tokio::time::timeout(KEEPALIVE * 10, carry(near, &mut rx, &events)).await;
            assert!(ended.is_ok(), "still held after {:?}", start.elapsed());
            assert!(start.elapsed() <= ANSWER_TIMEOUT + CLOSE_TIMEOUT);
        }
    }

    /// A relay that answers keeps its connection, however little there is to carry: no probe or
    /// packet comes back here, only what the far end's WebSocket library sends by itself.
    #[tokio::test(start_paused = true)]
    async fn a_relay_connection_that_is_only_quiet_is_kept() {
        let (near, mut far) = pair(64 * 1024).await;
        let (events, _received) = mpsc::channel(EVENT_QUEUE);
        let (tx, mut rx) = queue::queue();
        let carried = tokio::spawn(async move { carry(near, &mut rx, &events).await });
        tokio::spawn(async move { while let Some(Ok(_)) = far.next().await {} });
        for _ in 0..20 {
            tx.push(Out::Data(vec![RELAY_PROBE; 64]));
            tokio::time::sleep(KEEPALIVE).await;
            tx.push(Out::Ping);
            tokio::time::sleep(KEEPALIVE).await;
            assert!(!carried.is_finished());
        }
    }

    /// What waited too long for a connection is dropped: a relay refuses an old probe, and with it the
    /// connection it was to authenticate.
    #[test]
    fn a_packet_held_too_long_is_not_sent() {
        let start = Instant::now();
        let mut held = Held::default();
        held.push(vec![RELAY_PROBE, 1], start);
        held.push(vec![4, 2], start);
        held.push(vec![RELAY_PROBE, 3], start + HELD_FOR / 2);
        assert_eq!(
            held.take_probe(start + HELD_FOR),
            Some(vec![RELAY_PROBE, 3])
        );
        assert!(held.0.is_empty());
        held.push(vec![RELAY_PROBE, 4], start);
        assert_eq!(held.take_probe(start + HELD_FOR), None);
    }

    /// A slow line can take longer than the limit to make room for the next packet. It works all the
    /// same while something comes back on it, as the keepalives of a WireGuard peer that only
    /// receives do every 10 seconds, so its connection is kept.
    #[tokio::test(start_paused = true)]
    async fn a_relay_connection_that_is_slow_is_kept() {
        let (near, mut far) = pair(256).await;
        let (events, mut received) = mpsc::channel(EVENT_QUEUE);
        let (tx, mut rx) = queue::queue();
        let carried = tokio::spawn(async move { carry(near, &mut rx, &events).await });
        for data in [vec![RELAY_PROBE; 64], vec![4; 1400]] {
            tx.push(Out::Data(data));
        }
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            far.send(Message::binary(vec![4; 32])).await.expect("open");
            assert!(received.recv().await.is_some());
        }
        assert!(!carried.is_finished(), "{:?}", carried.await);
    }

    /// Inside the mesh (macOS) the forwarding takes the mesh's configuration: a
    /// packet sent to the loopback port it names makes it connect to that relay
    #[tokio::test]
    async fn forwarding_in_the_mesh_process_follows_its_configuration() {
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("relay");
        let free = std::net::UdpSocket::bind("127.0.0.1:0").expect("free port");
        let listen = free.local_addr().expect("address");
        drop(free);
        let config = TransportConfig {
            wireguard_port: 51820,
            targets: vec![TlsTarget {
                listen,
                connect: relay.local_addr().expect("relay address"),
                check: TlsCheck::Fingerprint(CertFingerprint([0; 32])),
            }],
            interface: None,
            obfs: vec![],
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let forwarding = tokio::spawn(run(
            Arc::new(Mesh(config.into())),
            Arc::default(),
            async move {
                let _ = stopped.await;
            },
        ));
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("sender");
        let deadline = Instant::now() + Duration::from_secs(5);
        let connected = loop {
            assert!(
                Instant::now() < deadline,
                "the forwarding never connected to the relay"
            );
            wireguard
                .send_to(&[RELAY_PROBE, 1, 2, 3], listen)
                .await
                .expect("send");
            if let Ok(accepted) =
                tokio::time::timeout(Duration::from_millis(100), relay.accept()).await
            {
                break accepted;
            }
        };
        assert!(connected.expect("accepted").1.ip().is_loopback());
        drop(stop);
        forwarding.await.expect("stopped cleanly");
    }

    /// Where the relay sees the packets sent to `listen` come from.
    async fn source(wireguard: &UdpSocket, relay: &UdpSocket, listen: SocketAddr) -> SocketAddr {
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "nothing reached the relay");
            wireguard
                .send_to(&[RELAY_PROBE, 1, 2, 3], listen)
                .await
                .expect("send");
            if let Ok(Ok((_, from))) =
                tokio::time::timeout(Duration::from_millis(100), relay.recv_from(&mut buf)).await
            {
                return from;
            }
        }
    }

    /// A configuration the transport refuses leaves the running ports as they are; stopping the
    /// supervisor closes them.
    #[tokio::test]
    async fn a_refused_configuration_keeps_the_running_ports() {
        let free = std::net::UdpSocket::bind("127.0.0.1:0").expect("free port");
        let listen = free.local_addr().expect("address");
        drop(free);
        let config = TransportConfig {
            wireguard_port: 51820,
            targets: vec![TlsTarget {
                listen,
                connect: "127.0.0.1:443".parse().expect("address"),
                check: TlsCheck::Fingerprint(CertFingerprint([0; 32])),
            }],
            interface: None,
            obfs: vec![],
        };
        let mesh = Arc::new(Mesh(config.into()));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let forwarding = tokio::spawn(run(mesh.clone(), Arc::default(), async move {
            let _ = stopped.await;
        }));
        tokio::time::timeout(CONFIG_POLL * 3, async {
            while UdpSocket::bind(listen).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the target's port opens");
        mesh.0.lock().expect("config").wireguard_port = 0;
        tokio::time::sleep(CONFIG_POLL * 3).await;
        assert!(!forwarding.is_finished(), "the supervisor keeps running");
        assert!(
            UdpSocket::bind(listen).await.is_err(),
            "the running port stays open"
        );
        drop(stop);
        forwarding.await.expect("stopped cleanly");
        tokio::time::timeout(CONFIG_POLL, async {
            while UdpSocket::bind(listen).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("stopping the supervisor closes its ports");
    }

    /// A target that stays keeps its task and its connection when another target is added: the
    /// relay of the first sees the same socket before and after the change.
    #[tokio::test]
    async fn a_target_that_stays_keeps_its_task_when_others_change() {
        use nett_core::transport::{ObfsKeyBytes, ObfsPadding};
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let free = || {
            std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|s| s.local_addr())
                .expect("free port")
        };
        let target = |listen| ObfsTarget {
            listen,
            connect: relay.local_addr().expect("relay address"),
            key: ObfsKeyBytes([4; 32]),
            padding: ObfsPadding { min: 8, max: 64 },
        };
        let (first, second) = (target(free()), target(free()));
        let config = |obfs: Vec<ObfsTarget>| TransportConfig {
            wireguard_port: 51820,
            targets: vec![],
            interface: None,
            obfs,
        };
        let mesh = Arc::new(Mesh(config(vec![first.clone()]).into()));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let forwarding = tokio::spawn(run(mesh.clone(), Arc::default(), async move {
            let _ = stopped.await;
        }));
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("sender");
        let before = source(&wireguard, &relay, first.listen).await;
        *mesh.0.lock().expect("config") = config(vec![first.clone(), second]);
        tokio::time::sleep(CONFIG_POLL * 2).await;
        assert_eq!(
            source(&wireguard, &relay, first.listen).await,
            before,
            "the first target's task was started again"
        );
        drop(stop);
        forwarding.await.expect("stopped cleanly");
    }

    /// A loopback port another process still holds is opened once that process lets it go
    #[tokio::test]
    async fn a_port_held_by_another_process_is_opened_once_free() {
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("relay");
        let holder = std::net::UdpSocket::bind("127.0.0.1:0").expect("holder");
        let listen = holder.local_addr().expect("address");
        let config = TransportConfig {
            wireguard_port: 51820,
            targets: vec![TlsTarget {
                listen,
                connect: relay.local_addr().expect("relay address"),
                check: TlsCheck::Fingerprint(CertFingerprint([0; 32])),
            }],
            interface: None,
            obfs: vec![],
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let forwarding = tokio::spawn(run(
            Arc::new(Mesh(config.into())),
            Arc::default(),
            async move {
                let _ = stopped.await;
            },
        ));
        // The forwarding meets the held port first
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(holder);
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("sender");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                Instant::now() < deadline,
                "the port was not opened after it was let go"
            );
            wireguard
                .send_to(&[RELAY_PROBE, 1, 2, 3], listen)
                .await
                .expect("send");
            if tokio::time::timeout(Duration::from_millis(100), relay.accept())
                .await
                .is_ok()
            {
                break;
            }
        }
        drop(stop);
        forwarding.await.expect("stopped cleanly");
    }
}
