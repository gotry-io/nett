//! The relay's two sides (ADR 0032, design/mesh.md section 5.2): the relay in the nett daemon, which
//! asks the mesh in the same process for its assignment every second and applies changes in place,
//! and nett-relay, the relay's public TCP entry, which asks the daemon over the helper socket
//! (design/status.md section 3.1) for its ports. Neither depends on the daemon's connection to the
//! Hub.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use nett_core::transport::CertFingerprint;
use nett_mesh::config::ObfsPortDoc;
use nett_mesh::helper::{FETCH_INTERVAL, HelperSource, RelayAssignment, TlsEntry, fetch_tls_entry};
use tokio::sync::mpsc;

use crate::cert::{CertError, RelayCert};
use crate::entry::{
    QuicIngress, TlsIngress, TlsSetupError, cert_acceptor, quic_endpoint, quic_server_config,
    tls_listener,
};
use crate::relay::{AssignedMember, AssignmentError, Relay};
use crate::server::{ASSIGNMENT_QUEUE, Assignment, ObfsIngress, serve};

/// How often the relay in the daemon asks the mesh for its assignment, as the transports do.
const ASSIGNMENT_POLL: Duration = Duration::from_secs(1);
/// After the relay's ports could not be opened, how long before it tries again, doubling up to the
/// longest.
const RETRY_DELAY: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Cert(#[from] CertError),
    #[error(transparent)]
    Tls(#[from] TlsSetupError),
    #[error("the relay assignment from the nett service is not valid: {0}")]
    Assignment(#[from] AssignmentError),
    #[error("the relay assignment's obfuscation padding is not valid: {0}")]
    Obfs(#[from] nett_mesh::obfs::ObfsError),
    #[error("binding {what} port {port}: {source}")]
    Bind {
        what: &'static str,
        port: u16,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "listening on {addr} for the reverse proxy: {source}; it must be an address of this machine"
    )]
    Proxied {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("relay socket: {0}")]
    Io(#[from] std::io::Error),
}

/// The obfuscated port of an assignment, on every address (design/obfuscation.md section 2).
pub async fn obfs_ingress(doc: &ObfsPortDoc) -> Result<ObfsIngress, ServiceError> {
    let socket =
        tokio::net::UdpSocket::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), doc.port))
            .await
            .map_err(|source| ServiceError::Bind {
                what: "the obfuscated",
                port: doc.port,
                source,
            })?;
    let key = nett_mesh::obfs::ObfsKey::from_bytes(doc.key.0);
    Ok(ObfsIngress {
        socket,
        obfuscator: nett_mesh::obfs::Obfuscator::new(&key, doc.padding)?,
        rng: nett_mesh::obfs::ObfsRng::new(),
        salts: nett_mesh::obfs::Salts::default(),
        members: std::collections::HashMap::new(),
    })
}

/// Runs the relay in the nett daemon until `shutdown` completes: while the mesh assigns this machine
/// a relay, it serves the assignment's ports, and a change of ports opens the new ones in place.
/// `state` is the file the bindings are saved to and restored from; `handoff` holds the loopback
/// port nett-relay hands TLS connections to, 0 while there is none. Ports that cannot be opened are
/// tried again with backoff, so the relay comes up once the cause goes away.
pub async fn run_in_daemon(
    mesh: Arc<dyn HelperSource + Sync>,
    state: PathBuf,
    handoff: Arc<AtomicU16>,
    shutdown: impl Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    let mut delay = RETRY_DELAY;
    loop {
        let Some(assignment) = wait_for_assignment(&mesh, &mut shutdown).await else {
            return;
        };
        let (relay, udp, handoff_socket, obfs) = match open(&assignment).await {
            Ok(opened) => opened,
            Err(error) => {
                tracing::warn!(%error, retry_in = ?delay, "the relay could not start");
                tokio::select! {
                    () = &mut shutdown => return,
                    () = tokio::time::sleep(delay) => {}
                }
                delay = (delay * 2).min(RETRY_MAX);
                continue;
            }
        };
        delay = RETRY_DELAY;
        let port = handoff_socket
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map_or(0, |a| a.port());
        handoff.store(port, Ordering::Release);
        let (tx, rx) = mpsc::channel(ASSIGNMENT_QUEUE);
        let (reopen_tx, mut reopen) = mpsc::channel::<()>(1);
        let follower = tokio::spawn(follow(mesh.clone(), assignment, tx, reopen_tx));
        let mut stopped = false;
        let stop = async {
            tokio::select! {
                () = &mut shutdown => stopped = true,
                Some(()) = reopen.recv() => {}
            }
        };
        let served = serve(
            udp,
            handoff_socket,
            obfs,
            relay,
            Some(state.clone()),
            Some(rx),
            stop,
        )
        .await;
        follower.abort();
        handoff.store(0, Ordering::Release);
        if let Err(error) = served {
            tracing::warn!(%error, "the relay stopped; starting it again");
        }
        if stopped {
            return;
        }
    }
}

/// Waits until the mesh assigns a relay; `None` when `shutdown` completes first.
async fn wait_for_assignment(
    mesh: &Arc<dyn HelperSource + Sync>,
    shutdown: &mut std::pin::Pin<&mut impl Future<Output = ()>>,
) -> Option<RelayAssignment> {
    let mut poll = tokio::time::interval(ASSIGNMENT_POLL);
    loop {
        tokio::select! {
            () = shutdown.as_mut() => return None,
            _ = poll.tick() => {
                if let Some(Some(a)) = ask(mesh).await {
                    return Some(a);
                }
            }
        }
    }
}

/// The relay, and the sockets of its ports: the relay port, the hand-off port when it serves TLS,
/// and the obfuscated port when it offers one.
async fn open(
    assignment: &RelayAssignment,
) -> Result<
    (
        Relay,
        tokio::net::UdpSocket,
        Option<tokio::net::UdpSocket>,
        Option<ObfsIngress>,
    ),
    ServiceError,
> {
    let first = convert(assignment);
    let relay = Relay::new(&first.members, &first.connections)?;
    let port = assignment.port;
    let udp = tokio::net::UdpSocket::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port))
        .await
        .map_err(|source| ServiceError::Bind {
            what: "the UDP relay",
            port,
            source,
        })?;
    let handoff = if assignment.tls_port.is_some() || assignment.quic_port.is_some() {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
        Some(socket)
    } else {
        None
    };
    let obfs = match &assignment.obfs {
        Some(doc) => {
            let mut ingress = obfs_ingress(doc).await?;
            ingress.set_members(&first.member_ports);
            Some(ingress)
        }
        None => None,
    };
    tracing::info!(
        udp = port,
        tls = ?assignment.tls_port,
        quic = ?assignment.quic_port,
        obfs = ?assignment.obfs.as_ref().map(|o| o.port),
        members = first.members.len(),
        links = first.connections.len(),
        "relay started"
    );
    Ok((relay, udp, handoff, obfs))
}

/// Asks the mesh again every second and passes on changed assignments; a change of ports, of the
/// obfuscation key or padding, or the end of the assignment, reopens the relay.
async fn follow(
    mesh: Arc<dyn HelperSource + Sync>,
    mut current: RelayAssignment,
    tx: mpsc::Sender<Assignment>,
    reopen: mpsc::Sender<()>,
) {
    let mut poll = tokio::time::interval(ASSIGNMENT_POLL);
    poll.tick().await;
    loop {
        poll.tick().await;
        let Some(next) = ask(&mesh).await else {
            continue;
        };
        let Some(next) = next else {
            tracing::info!("this machine no longer relays; the relay stops");
            let _ = reopen.try_send(());
            return;
        };
        if next == current {
            continue;
        }
        if (next.port, next.tls_port, next.quic_port)
            != (current.port, current.tls_port, current.quic_port)
            || next.obfs != current.obfs
        {
            tracing::info!(
                udp = next.port,
                tls = ?next.tls_port,
                quic = ?next.quic_port,
                obfs = ?next.obfs.as_ref().map(|o| o.port),
                "relay ports changed; opening the new ones"
            );
            let _ = reopen.try_send(());
            return;
        }
        // Dropped when the queue is full: the next round sends the latest one again
        if tx.try_send(convert(&next)).is_ok() {
            current = next;
        }
    }
}

/// One question to the mesh's thread, on a blocking thread; `None` when it is busy.
async fn ask(mesh: &Arc<dyn HelperSource + Sync>) -> Option<Option<RelayAssignment>> {
    let mesh = mesh.clone();
    tokio::task::spawn_blocking(move || mesh.relay())
        .await
        .ok()
        .flatten()
}

/// How nett-relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// `shutdown` completed.
    Shutdown,
    /// The TLS port or the address it listens on behind a reverse proxy changed, or the relay no
    /// longer serves TLS: the service manager starts nett-relay again on the new one, or nett-node
    /// stops it.
    PortsChanged,
}

/// Runs nett-relay, the relay's TLS entry, until `shutdown` completes or where it listens changes:
/// on the relay's TLS port with `cert`, or behind a reverse proxy on the local address the daemon
/// gives, as plain WebSocket (design/mesh.md section 5.3). It hands each connection to the relay in
/// the daemon (ADR 0032), at the hand-off port the daemon gives now.
pub async fn run_entry(
    helpers: PathBuf,
    cert: RelayCert,
    shutdown: impl Future<Output = ()>,
) -> Result<Ended, ServiceError> {
    let fingerprint = cert.fingerprint();
    tracing::info!(%fingerprint, "relay TLS certificate");
    tokio::pin!(shutdown);
    // Wait for the ports: the service may start before the mesh has its desired state, or before
    // the relay in the daemon has opened its hand-off port
    let entry = loop {
        if let Some(e) = fetch(&helpers, fingerprint).await {
            break e;
        }
        tokio::select! {
            () = &mut shutdown => return Ok(Ended::Shutdown),
            () = tokio::time::sleep(FETCH_INTERVAL) => {}
        }
    };
    let tls = if entry.tls_port == 0 {
        None
    } else {
        Some(match entry.proxied {
            Some(addr) => TlsIngress {
                listener: tls_listener(addr)
                    .map_err(|source| ServiceError::Proxied { addr, source })?,
                acceptor: None,
            },
            None => TlsIngress {
                listener: tls_listener(SocketAddr::new(
                    Ipv6Addr::UNSPECIFIED.into(),
                    entry.tls_port,
                ))
                .map_err(|source| ServiceError::Bind {
                    what: "the TLS",
                    port: entry.tls_port,
                    source,
                })?,
                acceptor: Some(cert_acceptor(&cert)?),
            },
        })
    };
    let quic = match entry.quic_port {
        Some(port) => {
            let config = quic_server_config(&cert)?;
            let endpoint =
                quic_endpoint(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port), config)
                    .map_err(|source| ServiceError::Bind {
                        what: "the QUIC",
                        port,
                        source,
                    })?;
            Some(QuicIngress { endpoint })
        }
        None => None,
    };
    tracing::info!(
        tls = entry.tls_port,
        quic = ?entry.quic_port,
        proxied = ?entry.proxied,
        handoff = entry.handoff_port,
        "relay entry started"
    );
    let handoff = Arc::new(AtomicU16::new(entry.handoff_port));
    let (changed_tx, mut changed) = mpsc::channel::<()>(1);
    let watcher = tokio::spawn(watch(
        helpers,
        fingerprint,
        (entry.tls_port, entry.proxied, entry.quic_port),
        handoff.clone(),
        changed_tx,
    ));
    let mut ended = Ended::Shutdown;
    let stop = async {
        tokio::select! {
            () = &mut shutdown => {}
            Some(()) = changed.recv() => ended = Ended::PortsChanged,
        }
    };
    let served = crate::entry::serve(tls, quic, handoff, stop).await;
    watcher.abort();
    served?;
    Ok(ended)
}

/// Asks the daemon again every 5 seconds, which also keeps the fingerprint reported, and follows its
/// hand-off port, which changes when the daemon restarts; a change of where nett-relay listens, or
/// the end of the TLS/QUIC entry, ends nett-relay.
async fn watch(
    helpers: PathBuf,
    fingerprint: CertFingerprint,
    listen: (u16, Option<SocketAddr>, Option<u16>),
    handoff: Arc<AtomicU16>,
    changed: mpsc::Sender<()>,
) {
    let mut tick = tokio::time::interval(FETCH_INTERVAL);
    tick.tick().await;
    loop {
        tick.tick().await;
        match fetch_answer(&helpers, fingerprint).await {
            Some(Some(next)) if (next.tls_port, next.proxied, next.quic_port) == listen => {
                if handoff.swap(next.handoff_port, Ordering::AcqRel) != next.handoff_port {
                    tracing::info!(
                        handoff = next.handoff_port,
                        "the relay's hand-off port changed"
                    );
                }
            }
            // The daemon is unreachable or busy, or restarting: keep serving what it gave
            None => {}
            Some(_) => {
                tracing::info!("the relay's entry ports changed; restarting");
                let _ = changed.try_send(());
                return;
            }
        }
    }
}

/// The TLS entry's ports, when the daemon gives them.
async fn fetch(helpers: &Path, fingerprint: CertFingerprint) -> Option<TlsEntry> {
    fetch_answer(helpers, fingerprint).await.flatten()
}

/// One question over the helper socket, on a blocking thread: `None` when the daemon cannot be
/// reached, `Some(None)` when it gives no TLS entry right now.
async fn fetch_answer(helpers: &Path, fingerprint: CertFingerprint) -> Option<Option<TlsEntry>> {
    let path = helpers.to_owned();
    match tokio::task::spawn_blocking(move || fetch_tls_entry(&path, fingerprint)).await {
        Ok(Ok(entry)) => Some(entry),
        Ok(Err(error)) => {
            tracing::debug!(%error, "asking for the relay's TLS entry");
            None
        }
        Err(_) => None,
    }
}

/// The assignment as the relay serves it: a member that offers an obfuscated port is reached there
/// when this relay offers one too, from that port (design/obfuscation.md section 2).
fn convert(a: &RelayAssignment) -> Assignment {
    let member_port = |m: &nett_mesh::helper::AssignedMember| {
        let obfs = m.obfs.as_ref().filter(|_| a.obfs.is_some())?;
        Some((
            SocketAddr::new(m.address?.ip(), obfs.port),
            obfs.key.clone(),
            obfs.padding,
        ))
    };
    Assignment {
        members: a
            .members
            .iter()
            .map(|m| {
                let port = member_port(m);
                AssignedMember {
                    public_key: m.public_key,
                    address: port.as_ref().map(|p| p.0).or(m.address),
                    obfs: port.is_some(),
                    token: m.token.clone(),
                }
            })
            .collect(),
        connections: a.links.iter().map(|[x, y]| (*x, *y)).collect(),
        member_ports: a.members.iter().filter_map(member_port).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;

    /// While the daemon starts again it cannot give the relay's ports yet: nett-relay goes on, so its
    /// connections stay open, takes the new hand-off port, and ends only when it hears that the relay
    /// serves no TLS (design/status.md section 3.1).
    #[tokio::test(start_paused = true)]
    async fn nett_relay_outlasts_a_daemon_that_starts_again() {
        let dir = tempfile::Builder::new()
            .prefix("nett-relay-service-")
            .tempdir()
            .expect("temp dir");
        let cert = RelayCert::load_or_create(&dir.path().join("cert")).expect("cert");
        let port = std::net::TcpListener::bind("[::]:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let entry = |handoff: u16| {
            format!(r#"{{"v":1,"entry":{{"tls_port":{port},"handoff_port":{handoff}}}}}"#)
        };
        let starting = r#"{"v":1,"error":{"code":"busy","message":"starting"}}"#.to_owned();
        let withdrawn = r#"{"v":1,"entry":null}"#.to_owned();
        let answers = [
            entry(50001),
            starting.clone(),
            starting,
            entry(50002),
            withdrawn,
        ];
        let questions = answers.len();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let socket = dir.path().join("helpers.sock");
        let listener = UnixListener::bind(&socket).expect("socket");
        let count = asked.clone();
        std::thread::spawn(move || {
            for answer in answers {
                let (stream, _) = listener.accept().expect("accept");
                count.fetch_add(1, Ordering::AcqRel);
                let mut request = String::new();
                BufReader::new(&stream)
                    .read_line(&mut request)
                    .expect("request");
                (&stream).write_all(answer.as_bytes()).expect("reply");
            }
        });
        let ended = run_entry(socket, cert, std::future::pending())
            .await
            .expect("served");
        assert_eq!(ended, Ended::PortsChanged);
        assert_eq!(asked.load(Ordering::Acquire), questions, "it ended early");
    }
}
