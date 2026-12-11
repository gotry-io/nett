//! Served ports (design/mesh.md section 12.1, ADR 0028): TCP connections that reach this machine's
//! mesh addresses on a port its signed node policy serves are forwarded unchanged to the same port on
//! `127.0.0.1`, for services that listen only on loopback. The access rules have already decided who
//! may connect; this side makes sure that only connections that came through the mesh reach loopback.
//!
//! The forwarding port of a smart gateway without nftables (design/mesh.md section 10.2, ADR 0033)
//! takes the connections the data plane redirected there and connects each to its original
//! destination, with the same bounds: its connections and the served ones share one bound.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use nett_core::prefix::IpPrefix;
use nett_trust::payload::ServedPort;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::userspace::forward::Redirects;

/// Forwarded connections at once on this machine, over all served ports and the forwarding port. A
/// new connection beyond it waits until one closes: the browsers and proxies on the other end take a
/// closed connection as a failed request (architecture.md section 13.2).
pub const MAX_CONNECTIONS: usize = 1024;
/// The listen queue of each port, as long as the bound, so the system holds every handshake the
/// bound lets through. Beyond a shorter queue the system answers a burst with SYN cookies and drops
/// a final ACK that finds the queue full: the client counts itself connected while this machine
/// has no connection until the client sends again, and a protocol whose server speaks first waits.
/// HAProxy passes its `maxconn` to `listen()` (v3.2.0 `doc/configuration.txt`, `backlog`) and Go
/// the system's limit (go1.25.0 `src/net/sock_linux.go`), where Rust's standard library passes 128.
/// The system caps it at `net.core.somaxconn`: 4096 by default on Linux (v5.4
/// `include/linux/socket.h`), 65535 on DSM 7.2, 128 on macOS (architecture.md section 13.2).
const BACKLOG: i32 = 1024;
const _: () = assert!(BACKLOG as usize == MAX_CONNECTIONS);
/// Buffer in each direction of a forwarded connection.
const BUFFER: usize = 8 * 1024;
/// How long connecting to the service or the destination may take, as in Tailscale's `tailscale
/// serve`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP keepalive on both sides: a connection whose peer has gone closes after the idle time plus
/// the lost probes, about 90 seconds; one whose peers are still there stays open however long it is
/// idle.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_PROBES: u32 = 3;
/// After accepting fails (out of file descriptors, for example), the wait before accepting again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// How often the log says that connections wait for the bound: each waiting one does not get a line.
const FULL_REPORT: Duration = Duration::from_secs(60);

/// The ports being forwarded, on the async runtime given at creation. Dropping it stops every port
/// and closes their connections.
pub struct Served {
    handle: Handle,
    permits: Arc<Semaphore>,
    ports: BTreeMap<ServedPort, Vec<JoinHandle<()>>>,
    /// The forwarding port's listeners, while this machine forwards connections to its routes.
    forwarding: Vec<JoinHandle<()>>,
}

impl Served {
    pub fn new(handle: Handle) -> Self {
        Self {
            handle,
            permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            ports: BTreeMap::new(),
            forwarding: Vec::new(),
        }
    }

    /// The ports being forwarded now.
    pub fn ports(&self) -> impl Iterator<Item = ServedPort> + '_ {
        self.ports.keys().copied()
    }

    /// Starts forwarding `port` from `listeners`, bound to this machine's mesh addresses on the mesh
    /// interface. A connection whose peer is outside `mesh` (the mesh prefixes) is closed at once.
    pub fn start(
        &mut self,
        port: ServedPort,
        listeners: Vec<std::net::TcpListener>,
        mesh: &[IpPrefix],
    ) -> io::Result<()> {
        let _runtime = self.handle.enter();
        let listeners = listeners
            .into_iter()
            .map(listening)
            .collect::<io::Result<Vec<_>>>()?;
        let target = Target::Served {
            port: port.port,
            mesh: mesh.to_vec(),
        };
        let tasks = self.spawn(listeners, &target);
        self.stop(port);
        self.ports.insert(port, tasks);
        Ok(())
    }

    /// Starts the forwarding port from `listeners`, bound to the mesh addresses on the mesh
    /// interface: a connection the data plane recorded in `redirects` is connected to its original
    /// destination, and any other is closed at once. TCP keepalive is set on the listeners, so the
    /// connections they accept have it from the start, even those waiting for a place.
    pub fn forward(
        &mut self,
        listeners: Vec<std::net::TcpListener>,
        redirects: Arc<Redirects>,
    ) -> io::Result<()> {
        let _runtime = self.handle.enter();
        let listeners = listeners
            .into_iter()
            .map(|l| {
                keepalive(&l)?;
                listening(l)
            })
            .collect::<io::Result<Vec<_>>>()?;
        self.stop_forwarding();
        self.forwarding = self.spawn(listeners, &Target::Redirected(redirects));
        Ok(())
    }

    /// Stops the forwarding port and closes its connections.
    pub fn stop_forwarding(&mut self) {
        for task in self.forwarding.drain(..) {
            task.abort();
        }
    }

    fn spawn(&self, listeners: Vec<TcpListener>, target: &Target) -> Vec<JoinHandle<()>> {
        listeners
            .into_iter()
            .map(|listener| {
                self.handle
                    .spawn(accept(listener, target.clone(), Arc::clone(&self.permits)))
            })
            .collect()
    }

    /// Stops forwarding `port` and closes its connections.
    pub fn stop(&mut self, port: ServedPort) {
        for task in self.ports.remove(&port).into_iter().flatten() {
            task.abort();
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        for task in self.ports.values().flatten().chain(&self.forwarding) {
            task.abort();
        }
    }
}

/// Where a listener's connections go.
#[derive(Clone)]
enum Target {
    /// A port the node policy serves: the same port on `127.0.0.1`, for peers in the mesh prefixes.
    Served { port: u16, mesh: Vec<IpPrefix> },
    /// The forwarding port: the original destination of a connection the data plane redirected.
    Redirected(Arc<Redirects>),
}

impl Target {
    /// Where the connection from `peer` goes; `None` closes it at once.
    fn of(&self, peer: SocketAddr) -> Option<SocketAddr> {
        match self {
            Self::Served { port, mesh } => {
                from_mesh(peer.ip(), mesh).then_some(SocketAddr::from((Ipv4Addr::LOCALHOST, *port)))
            }
            Self::Redirected(redirects) => redirects.destination(peer),
        }
    }
}

/// Accepts connections on one listener. Its connections are tasks of its own set, so stopping the
/// listener closes them too. A connection that finds the bound full waits for a place, and the
/// listener accepts nothing more meanwhile: the next connections wait in the listen queue, and
/// beyond the queue the system drops their handshake for the client to send again.
async fn accept(listener: TcpListener, target: Target, permits: Arc<Semaphore>) {
    let port = listener.local_addr().map_or(0, |a| a.port());
    let mut connections = JoinSet::new();
    let mut reported = None::<tokio::time::Instant>;
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let Some(to) = target.of(peer) else {
                        tracing::debug!(%peer, port, "closed a connection that is not to be forwarded");
                        continue;
                    };
                    let permit = match Arc::clone(&permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            if reported.is_none_or(|at| at.elapsed() >= FULL_REPORT) {
                                tracing::warn!(port, limit = MAX_CONNECTIONS, "forwarded connections at their bound: new ones wait until one closes");
                                reported = Some(tokio::time::Instant::now());
                            }
                            place(&permits, &mut connections).await
                        }
                    };
                    connections.spawn(async move {
                        forward(stream, peer, to).await;
                        drop(permit);
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, port, "accepting on a served port");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Waits for a place under the bound, reaping this listener's connections as they end.
async fn place(permits: &Arc<Semaphore>, connections: &mut JoinSet<()>) -> OwnedSemaphorePermit {
    loop {
        tokio::select! {
            permit = Arc::clone(permits).acquire_owned() => {
                return permit.expect("the semaphore is never closed");
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Whether a peer address belongs to the mesh. A host elsewhere can address a packet to the mesh
/// address through another interface; a forged mesh source cannot complete the handshake, since the
/// reply to it is routed into the mesh interface.
fn from_mesh(peer: IpAddr, mesh: &[IpPrefix]) -> bool {
    let peer = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer, IpAddr::V4),
        IpAddr::V4(_) => peer,
    };
    mesh.iter().any(|p| p.contains(peer))
}

/// Copies one connection to `target` and back until either side closes it.
async fn forward(mut inbound: TcpStream, peer: SocketAddr, target: SocketAddr) {
    let mut outbound = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            tracing::debug!(%peer, %target, %error, "the destination did not take the connection");
            return;
        }
        Err(_) => {
            tracing::debug!(%peer, %target, "the destination did not answer within 10 seconds");
            return;
        }
    };
    for stream in [&inbound, &outbound] {
        // A proxy passes small writes on at once, as both ends would see them without it
        let _ = stream.set_nodelay(true);
        if let Err(error) = keepalive(stream) {
            tracing::debug!(%error, "setting TCP keepalive on a served connection");
        }
    }
    let _ =
        tokio::io::copy_bidirectional_with_sizes(&mut inbound, &mut outbound, BUFFER, BUFFER).await;
}

/// A listener bound on a mesh address, with the listen queue of [`BACKLOG`], on this runtime.
fn listening(listener: std::net::TcpListener) -> io::Result<TcpListener> {
    // Listening again only sets the queue's length
    rustix::net::listen(&listener, BACKLOG)?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

fn keepalive(socket: impl AsFd) -> io::Result<()> {
    use rustix::net::sockopt;
    sockopt::set_socket_keepalive(&socket, true)?;
    sockopt::set_tcp_keepidle(&socket, KEEPALIVE_IDLE)?;
    sockopt::set_tcp_keepintvl(&socket, KEEPALIVE_INTERVAL)?;
    sockopt::set_tcp_keepcnt(&socket, KEEPALIVE_PROBES)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn loopback_prefix() -> Vec<IpPrefix> {
        vec!["127.0.0.0/8".parse().expect("prefix")]
    }

    /// A burst of handshakes waits in the queue for the forwarder to take it, as many as the bound
    /// lets through: none is dropped for a full queue while the forwarder is busy. Linux only: macOS
    /// caps every queue at 128.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_listen_queue_holds_as_many_handshakes_as_the_bound() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let at = listener.local_addr().expect("address");
        // Never accepts: each handshake stays in the queue
        let _listener = listening(listener).expect("listening");
        let burst = 300;
        let mut clients = Vec::new();
        for i in 0..burst {
            match std::net::TcpStream::connect_timeout(&at, Duration::from_millis(500)) {
                Ok(client) => clients.push(client),
                Err(e) => panic!("handshake {i} of {burst} did not complete: {e}"),
            }
        }
        assert_eq!(clients.len(), burst);
    }

    /// A service on loopback that answers each line with the line reversed, and the port it is on.
    async fn service() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("service");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let reply: Vec<u8> = buf[..n].iter().rev().copied().collect();
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });
        (port, task)
    }

    /// The forwarder's listener: on loopback in tests, standing in for the mesh address.
    fn front() -> (std::net::TcpListener, SocketAddr) {
        let listener = std::net::TcpListener::bind("127.0.0.2:0")
            .or_else(|_| std::net::TcpListener::bind("127.0.0.1:0"))
            .expect("front");
        let addr = listener.local_addr().expect("addr");
        (listener, addr)
    }

    async fn round_trip(front: SocketAddr) -> io::Result<Vec<u8>> {
        let mut client = TcpStream::connect(front).await?;
        client.write_all(b"abc").await?;
        let mut reply = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .map_err(|_| io::Error::other("no reply"))??;
        Ok(reply.to_vec())
    }

    #[tokio::test]
    async fn connections_from_the_mesh_reach_the_service_on_loopback() {
        let (port, _service) = service().await;
        let (listener, front) = front();
        let mut served = Served::new(Handle::current());
        // The service's port number is what the forwarder dials on 127.0.0.1
        served
            .start(ServedPort::tcp(port), vec![listener], &loopback_prefix())
            .expect("started");
        assert_eq!(round_trip(front).await.expect("forwarded"), b"cba");
        assert_eq!(served.ports().collect::<Vec<_>>(), [ServedPort::tcp(port)]);

        // Stopping the port closes its listener
        served.stop(ServedPort::tcp(port));
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(round_trip(front).await.is_err());
    }

    #[tokio::test]
    async fn peers_outside_the_mesh_prefixes_are_closed_at_once() {
        let (port, _service) = service().await;
        let (listener, front) = front();
        let mut served = Served::new(Handle::current());
        let elsewhere: Vec<IpPrefix> = vec!["100.88.0.0/16".parse().expect("prefix")];
        served
            .start(ServedPort::tcp(port), vec![listener], &elsewhere)
            .expect("started");
        assert!(round_trip(front).await.is_err());
    }

    #[tokio::test]
    async fn a_service_that_is_not_listening_closes_the_mesh_connection() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
        let port = free.local_addr().expect("addr").port();
        drop(free);
        let (listener, front) = front();
        let mut served = Served::new(Handle::current());
        served
            .start(ServedPort::tcp(port), vec![listener], &loopback_prefix())
            .expect("started");
        let mut client = TcpStream::connect(front).await.expect("accepted");
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
    }

    /// A served port closed each connection beyond its bound, and a reverse proxy in front of it
    /// answered the request with an error. A connection beyond the bound waits, and is forwarded
    /// once one closes.
    #[tokio::test]
    async fn a_connection_beyond_the_bound_waits_until_one_closes() {
        let (port, _service) = service().await;
        let (listener, front) = front();
        listener.set_nonblocking(true).expect("nonblocking");
        let listener = TcpListener::from_std(listener).expect("listener");
        let permits = Arc::new(Semaphore::new(1));
        let target = Target::Served {
            port,
            mesh: loopback_prefix(),
        };
        let _accepting = tokio::spawn(accept(listener, target, permits));

        let mut first = TcpStream::connect(front).await.expect("first");
        first.write_all(b"abc").await.expect("first request");
        let mut reply = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), first.read_exact(&mut reply))
            .await
            .expect("first answered")
            .expect("first read");
        assert_eq!(&reply, b"cba");

        let mut second = TcpStream::connect(front).await.expect("second");
        second.write_all(b"xyz").await.expect("second request");
        let waiting =
            tokio::time::timeout(Duration::from_millis(300), second.read(&mut reply)).await;
        assert!(
            waiting.is_err(),
            "the second is not answered while the first holds the bound: {waiting:?}"
        );

        drop(first);
        tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut reply))
            .await
            .expect("second answered once the first closed")
            .expect("second read");
        assert_eq!(&reply, b"zyx");
    }

    /// The forwarding port takes only a connection the data plane redirected, and connects it to
    /// the destination it recorded (design/mesh.md section 10.2).
    #[tokio::test]
    async fn the_forwarding_port_connects_only_recorded_connections_to_their_destination() {
        use crate::userspace::forward::Flags;
        let (port, _service) = service().await;
        let (listener, front) = front();
        let redirects = Arc::new(Redirects::default());
        let mut served = Served::new(Handle::current());
        served
            .forward(vec![listener], Arc::clone(&redirects))
            .expect("started");

        // The data plane gives the connection a source port; the client takes it, as the
        // redirected packets carry it (the first free one where a port is in use here)
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let syn = Flags {
            syn: true,
            ..Flags::default()
        };
        let client = (40000..40016)
            .find_map(|member_port| {
                let member = SocketAddr::from((Ipv4Addr::LOCALHOST, member_port));
                let mapped =
                    redirects.inbound(member, target, syn, std::time::Instant::now(), || true)?;
                let socket = tokio::net::TcpSocket::new_v4().ok()?;
                socket
                    .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, mapped)))
                    .ok()?;
                Some(socket)
            })
            .expect("a recorded port to connect from");
        let mut client = client.connect(front).await.expect("accepted");
        client.write_all(b"abc").await.expect("request");
        let mut reply = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .expect("answered")
            .expect("read");
        assert_eq!(&reply, b"cba");

        // From a port the data plane did not record: closed before anything is copied
        assert!(round_trip(front).await.is_err());
        served.stop_forwarding();
    }

    #[test]
    fn mapped_ipv4_peers_are_checked_as_ipv4() {
        let mesh: Vec<IpPrefix> = vec![
            "100.88.0.0/16".parse().expect("v4"),
            "fd00:88::/48".parse().expect("v6"),
        ];
        let at = |s: &str| from_mesh(s.parse().expect("ip"), &mesh);
        assert!(at("100.88.0.2"));
        assert!(at("::ffff:100.88.0.2"));
        assert!(at("fd00:88::2"));
        assert!(!at("192.168.1.50"));
        assert!(!at("::ffff:192.168.1.50"));
        assert!(!at("127.0.0.1"));
    }
}
