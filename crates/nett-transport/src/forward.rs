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
use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use nett_core::transport::{
    MAX_MESSAGE, ObfsTarget, RELAY_PROBE, RELAY_REPLY, TlsCheck, TlsTarget, TransportConfig,
};
use nett_mesh::helper::HelperSource;
use nett_mesh::loopback::LoopbackPorts;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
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
/// The queue of messages a connection hands to the forwarding task.
const EVENT_QUEUE: usize = 256;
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
    let mut held: VecDeque<Vec<u8>> = VecDeque::new();
    // The mesh port that sent the probe: relay replies go back to it
    let mut probe_source: Option<SocketAddr> = None;
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    loop {
        tokio::select! {
            received = udp.recv_from(&mut buf) => {
                let (len, from) = received?;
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
                        l.tx.push(Out::Data(data));
                    }
                    Some(l) if probe => {
                        l.tx.first(Out::Data(data));
                        l.authenticated = true;
                        flush(l, &mut held);
                    }
                    _ => {
                        hold(&mut held, data);
                        let now = Instant::now();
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
            Some(event) = events.recv() => match event {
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
                    if let Some(i) = held.iter().position(|d| d.first() == Some(&RELAY_PROBE))
                        && let Some(first) = held.remove(i)
                    {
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
            },
            _ = keepalive.tick() => {
                if let Some(l) = &link {
                    l.tx.push(Out::Ping);
                }
            }
        }
    }
}

fn hold(held: &mut VecDeque<Vec<u8>>, data: Vec<u8>) {
    if held.len() >= MAX_HELD {
        held.pop_front();
    }
    held.push_back(data);
}

fn flush(link: &Link, held: &mut VecDeque<Vec<u8>>) {
    for data in held.drain(..) {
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
    let (mut sink, mut source) = ws.split();
    loop {
        tokio::select! {
            incoming = source.next() => match incoming {
                Some(Ok(Message::Binary(data))) => {
                    if events.send(Event::Message(data.to_vec())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => break,
            },
            outgoing = rx.recv() => {
                let message = match outgoing {
                    Some(Out::Data(data)) => Message::binary(data),
                    Some(Out::Ping) => Message::Ping(Vec::new().into()),
                    None => break,
                };
                if sink.send(message).await.is_err() {
                    break;
                }
            }
        }
    }
    tracing::info!(relay = %addr, "TLS relay connection closed");
    drop(sink.close().await);
    drop(events.send(Event::Closed).await);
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

    /// A loopback port another process still holds, as the separate adapter of an older version
    /// does during an upgrade, is opened once that process lets it go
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
