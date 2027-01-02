//! The relay's public TCP entry, which nett-relay runs (ADR 0032, design/mesh.md section 5.3): it
//! terminates TLS, unless a reverse proxy in front of it does, and WebSocket, and hands each
//! connection to the relay in the nett daemon. Every
//! connection gets a UDP socket of its own on the loopback address and sends to the relay's
//! hand-off port: each binary message becomes one datagram there, each datagram back one message,
//! and an empty datagram tells the relay the connection closed. The relay authenticates the member
//! from the first message; a connection that has heard nothing back within the time limit is
//! closed. The hand-off port is the one the daemon gives now, so a connection stays open across a
//! restart of the daemon, and the relay authenticates it again from its next probe.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::server::{AUTH_TIMEOUT, MAX_TLS_CONNECTIONS, MAX_UNAUTHENTICATED, MEMBER_ALIVE};
use nett_core::transport::MAX_MESSAGE;
use nett_transport::forward::{CLOSE_TIMEOUT, KEEPALIVE};
use nett_transport::queue;
use nett_transport::quic::{QUIC_ALPN, full_size, takes_full_size};

/// Time limit for the TLS, QUIC and WebSocket handshakes.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// What one connection request may leave waiting until it is taken: its first flight, a few
/// datagrams.
const QUIC_INCOMING_BUFFER: u64 = 16 * 1024;

/// The TLS entry: the listening socket, and the server configuration when nett-relay serves TLS
/// itself; without one, a reverse proxy has terminated TLS and connections arrive as plain
/// WebSocket.
pub struct TlsIngress {
    pub listener: TcpListener,
    pub acceptor: Option<TlsAcceptor>,
}

/// The QUIC entry: a listening QUIC endpoint carrying tunnel packets in RFC 9221 unreliable
/// datagrams (ADR 0042).
pub struct QuicIngress {
    pub endpoint: quinn::Endpoint,
}

/// Listens for the TLS entry on `addr`.
pub fn tls_listener(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Listens for the QUIC entry on `addr` using `config` (ADR 0042).
pub fn quic_endpoint(
    addr: SocketAddr,
    config: quinn::ServerConfig,
) -> std::io::Result<quinn::Endpoint> {
    nett_transport::quic::endpoint(std::net::UdpSocket::bind(addr)?, Some(config))
}

/// The connections open, and those among them the relay has not answered yet.
#[derive(Default)]
struct Counts {
    open: AtomicUsize,
    waiting: AtomicUsize,
}

/// Counts one connection while it lives, and as waiting until the relay first answers it.
struct Counted {
    counts: Arc<Counts>,
    waiting: bool,
}

impl Counted {
    fn new(counts: Arc<Counts>) -> Self {
        counts.open.fetch_add(1, Ordering::AcqRel);
        counts.waiting.fetch_add(1, Ordering::AcqRel);
        Self {
            counts,
            waiting: true,
        }
    }

    fn answered(&mut self) {
        if std::mem::take(&mut self.waiting) {
            self.counts.waiting.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.answered();
        self.counts.open.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn accept_tcp(tls: Option<&TlsIngress>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match tls {
        Some(ingress) => ingress.listener.accept().await,
        None => std::future::pending().await,
    }
}

async fn accept_quic(quic: Option<&QuicIngress>) -> Option<quinn::Incoming> {
    match quic {
        Some(ingress) => ingress.endpoint.accept().await,
        None => std::future::pending().await,
    }
}

/// Accepts TLS and/or QUIC connections until `shutdown` completes and hands each to the relay's
/// hand-off port on the loopback address, the one `handoff` holds at the time.
pub async fn serve(
    tls: Option<TlsIngress>,
    quic: Option<QuicIngress>,
    handoff: Arc<AtomicU16>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let counts = Arc::new(Counts::default());
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                if let Some(q) = &quic {
                    q.endpoint.close(0u32.into(), b"shutdown");
                }
                return Ok(());
            }
            accepted = accept_tcp(tls.as_ref()), if tls.is_some() => {
                let Ok((stream, peer)) = accepted else { continue };
                if counts.open.load(Ordering::Acquire) >= MAX_TLS_CONNECTIONS
                    || counts.waiting.load(Ordering::Acquire) >= MAX_UNAUTHENTICATED
                {
                    tracing::debug!(%peer, "too many TLS connections; closing");
                    continue;
                }
                // Each message is one tunnel packet and goes out at once, as over UDP: Nagle's
                // algorithm would hold it until the previous one is acknowledged, and probes and
                // keepalives share the connection, so most requests through the relay would wait a
                // round trip more
                drop(stream.set_nodelay(true));
                let counted = Counted::new(counts.clone());
                let acceptor = tls.as_ref().and_then(|t| t.acceptor.clone());
                tokio::spawn(connection(stream, acceptor, handoff.clone(), counted));
            }
            incoming = accept_quic(quic.as_ref()), if quic.is_some() => {
                let Some(incoming) = incoming else {
                    return Ok(());
                };
                // A request is one datagram, and its source may be forged. Only a sender that
                // returns the token sent to its address takes a place, as only one that answers
                // does over TCP; until then nothing is kept for it
                if !incoming.remote_address_validated() {
                    drop(incoming.retry());
                    continue;
                }
                if counts.open.load(Ordering::Acquire) >= MAX_TLS_CONNECTIONS
                    || counts.waiting.load(Ordering::Acquire) >= MAX_UNAUTHENTICATED
                {
                    tracing::debug!(peer = %incoming.remote_address(), "too many QUIC connections; refusing");
                    incoming.refuse();
                    continue;
                }
                let counted = Counted::new(counts.clone());
                tokio::spawn(quic_connection(incoming, handoff.clone(), counted));
            }
        }
    }
}

/// One QUIC connection: completes the TLS 1.3/QUIC handshake and finds that the path to the member
/// takes full-size packets, both within [`HANDSHAKE_TIMEOUT`], and then bridges RFC 9221 datagrams
/// to the relay's loopback hand-off socket. What the member sends before waits in the connection.
async fn quic_connection(incoming: quinn::Incoming, handoff: Arc<AtomicU16>, counted: Counted) {
    let ready = async {
        let conn = incoming.await.ok()?;
        full_size(&conn).await;
        Some(conn)
    };
    let Ok(Some(conn)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, ready).await else {
        return;
    };
    quic_messages(conn, handoff, counted).await;
}

/// Bridges one QUIC connection's unreliable datagrams both ways through a dedicated loopback UDP
/// socket to the relay's hand-off port. Because `send_datagram` is non-blocking, both directions
/// run in a single task without an extra reader task or queue allocation.
async fn quic_messages(conn: quinn::Connection, handoff: Arc<AtomicU16>, mut counted: Counted) {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
        conn.close(0u32.into(), b"handoff bind failed");
        return;
    };
    nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
    let relay =
        move || SocketAddr::new(Ipv4Addr::LOCALHOST.into(), handoff.load(Ordering::Acquire));
    let mut authenticated = false;
    let auth_deadline = tokio::time::Instant::now() + AUTH_TIMEOUT;
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    keepalive.tick().await;
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut turn = nett_transport::Turn::default();
    loop {
        tokio::select! {
            got = conn.read_datagram() => {
                turn.took(1).await;
                match got {
                    Ok(data) if !data.is_empty() && data.len() <= MAX_MESSAGE => {
                        let to = relay();
                        if socket.try_send_to(&data, to).is_err() {
                            drop(socket.send_to(&data, to).await);
                        }
                    }
                    Ok(_) => {
                        let to = relay();
                        if socket.try_send_to(&MEMBER_ALIVE, to).is_err() {
                            drop(socket.send_to(&MEMBER_ALIVE, to).await);
                        }
                    }
                    Err(_) => break,
                }
            }
            ready = socket.readable() => {
                if ready.is_err() {
                    continue;
                }
                let expected = relay();
                let mut closed = false;
                for _ in 0..queue::SEND_QUEUE {
                    match socket.try_recv_from(&mut buf) {
                        Ok((len, from)) if from == expected => {
                            if !authenticated {
                                authenticated = true;
                                counted.answered();
                            }
                            match conn.send_datagram(Bytes::copy_from_slice(&buf[..len])) {
                                Ok(()) => {}
                                // Longer than any packet of the mesh is
                                Err(quinn::SendDatagramError::TooLarge)
                                    if takes_full_size(&conn) =>
                                {
                                    tracing::debug!(
                                        len,
                                        max = ?conn.max_datagram_size(),
                                        "dropped QUIC datagram exceeding path MTU"
                                    );
                                }
                                // The connection is gone, or its path got too narrow for
                                // full-size packets and the member has to use another
                                Err(_) => {
                                    closed = true;
                                    break;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => continue,
                    }
                }
                if closed {
                    break;
                }
                // The connection sends what was queued before the next packets push it out
                tokio::task::yield_now().await;
            }
            () = tokio::time::sleep_until(auth_deadline), if !authenticated => {
                break;
            }
            _ = keepalive.tick(), if authenticated => {
                // QUIC handles its own transport-level PING/ACK keepalives and idle timeout
                // (MEMBER_IDLE), so tell the daemon relay that this standby connection is alive
                let to = relay();
                if socket.try_send_to(&MEMBER_ALIVE, to).is_err() {
                    drop(socket.send_to(&MEMBER_ALIVE, to).await);
                }
            }
        }
    }
    conn.close(0u32.into(), b"closed");
    drop(socket.send_to(&[], relay()).await);
}

/// One connection: the TLS handshake when nett-relay serves TLS itself, and the WebSocket handshake,
/// both within [`HANDSHAKE_TIMEOUT`].
async fn connection(
    stream: TcpStream,
    acceptor: Option<TlsAcceptor>,
    handoff: Arc<AtomicU16>,
    counted: Counted,
) {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    match acceptor {
        Some(acceptor) => {
            let handshake = async {
                let tls = acceptor.accept(stream).await.ok()?;
                tokio_tungstenite::accept_async_with_config(tls, Some(config))
                    .await
                    .ok()
            };
            if let Ok(Some(ws)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                messages(ws, handoff, counted).await;
            }
        }
        None => {
            let handshake = tokio_tungstenite::accept_async_with_config(stream, Some(config));
            if let Ok(Ok(ws)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                messages(ws, handoff, counted).await;
            }
        }
    }
}

/// A member sends a keepalive every 25 seconds; one that has sent nothing for three of them is taken
/// as gone, and its connection gives up its place.
const MEMBER_IDLE: Duration = KEEPALIVE.saturating_mul(3);
/// Maximum ready packets coalesced into one WebSocket/TLS flush (~15.7 KiB at 1312 B/packet,
/// fitting inside a single 16 KiB TLS record). Never waits for more packets to arrive.
const FLUSH_BATCH: usize = 12;

/// The messages of one connection, both ways through a loopback socket of its own. The relay's
/// messages to it wait in a queue that keeps the newest [`queue::SEND_QUEUE`] while the connection
/// falls behind (design/mesh.md section 5.3).
async fn messages<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    handoff: Arc<AtomicU16>,
    mut counted: Counted,
) {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
        return;
    };
    nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
    let socket = Arc::new(socket);
    let relay =
        move || SocketAddr::new(Ipv4Addr::LOCALHOST.into(), handoff.load(Ordering::Acquire));
    let (tx, mut rx) = queue::queue();
    let reader = tokio::spawn({
        let socket = socket.clone();
        let relay = relay.clone();
        async move {
            let mut buf = vec![0u8; MAX_MESSAGE];
            let mut pending = Vec::with_capacity(queue::SEND_QUEUE);
            loop {
                if socket.readable().await.is_err() {
                    continue;
                }
                let expected = relay();
                for _ in 0..queue::SEND_QUEUE {
                    // Only the relay's own port is heard; an ICMP error surfaces as a failed receive
                    match socket.try_recv_from(&mut buf) {
                        Ok((len, from)) if from == expected => {
                            pending.push(buf[..len].to_vec());
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => continue,
                    }
                }
                if !pending.is_empty() {
                    tx.push_batch(&mut pending);
                }
                // The connection takes what was queued before the next packets push it out
                tokio::task::yield_now().await;
            }
        }
    });
    let (mut sink, mut source) = ws.split();
    // Each way goes on by itself, as at the member's end (nett-transport)
    let incoming = async {
        while let Ok(Some(Ok(message))) = tokio::time::timeout(MEMBER_IDLE, source.next()).await {
            match message {
                // An empty message would read as a close to the relay
                Message::Binary(data) if !data.is_empty() && data.len() <= MAX_MESSAGE => {
                    let to = relay();
                    if socket.try_send_to(&data, to).is_err() {
                        drop(socket.send_to(&data, to).await);
                    }
                }
                // The WebSocket library answers keepalives; the relay hears of them, or it would take
                // a member that has nothing to send for one that is gone
                Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {
                    let to = relay();
                    if socket.try_send_to(&MEMBER_ALIVE, to).is_err() {
                        drop(socket.send_to(&MEMBER_ALIVE, to).await);
                    }
                }
                _ => break,
            }
        }
    };
    let outgoing = async {
        // The relay answers only a connection that authenticated
        let Ok(mut next) = tokio::time::timeout(AUTH_TIMEOUT, rx.recv()).await else {
            return;
        };
        counted.answered();
        let mut batch = Vec::with_capacity(FLUSH_BATCH);
        while let Some(first) = next {
            batch.clear();
            batch.push(first);
            // Coalesce any packets already waiting into one TLS/TCP flush without delaying single
            // packets
            rx.try_drain(&mut batch, FLUSH_BATCH);
            for data in batch.drain(..) {
                if sink.feed(Message::binary(data)).await.is_err() {
                    return;
                }
            }
            if sink.flush().await.is_err() {
                return;
            }
            next = rx.recv().await;
        }
    };
    tokio::select! {
        () = incoming => {}
        () = outgoing => {}
    }
    reader.abort();
    drop(tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await);
    drop(socket.send_to(&[], relay()).await);
}

/// The server configuration for the relay's own certificate (design/mesh.md section 5.3): TLS 1.3
/// only, with ring as the crypto backend.
pub fn cert_acceptor(cert: &crate::cert::RelayCert) -> Result<TlsAcceptor, TlsSetupError> {
    cert_config(cert, Vec::new()).map(|c| TlsAcceptor::from(Arc::new(c)))
}

/// The QUIC server configuration for the relay's own certificate (ADR 0042): TLS 1.3 only, ALPN
/// `h3`, zero QUIC streams (datagrams only), and bounded per-connection buffers.
pub fn quic_server_config(
    cert: &crate::cert::RelayCert,
) -> Result<quinn::ServerConfig, TlsSetupError> {
    let tls = cert_config(cert, vec![QUIC_ALPN.to_vec()])?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| TlsSetupError(e.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(nett_transport::quic::transport()));
    config.max_incoming(MAX_UNAUTHENTICATED);
    config.incoming_buffer_size(QUIC_INCOMING_BUFFER);
    config.incoming_buffer_size_total(MAX_UNAUTHENTICATED as u64 * QUIC_INCOMING_BUFFER);
    Ok(config)
}

fn cert_config(
    cert: &crate::cert::RelayCert,
    alpn: Vec<Vec<u8>>,
) -> Result<rustls::ServerConfig, TlsSetupError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsSetupError(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.cert.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der().to_vec())),
        )
        .map_err(|e| TlsSetupError(e.to_string()))?;
    config.alpn_protocols = alpn;
    Ok(config)
}

#[derive(Debug, thiserror::Error)]
#[error("building the TLS configuration: {0}")]
pub struct TlsSetupError(String);

#[cfg(test)]
mod tests {
    use super::*;
    use nett_core::transport::TlsCheck;

    fn entry() -> (crate::cert::RelayCert, tempfile::TempDir) {
        let dir_tmp = tempfile::Builder::new()
            .prefix("nett-relay-entry-")
            .tempdir()
            .expect("temp dir");
        let cert =
            crate::cert::RelayCert::load_or_create(&dir_tmp.path().join("cert")).expect("cert");
        (cert, dir_tmp)
    }

    /// Each message on a TLS relay connection is one tunnel packet, so both ends send it at once
    /// instead of holding it until the one before is acknowledged (Nagle's algorithm): with probes
    /// and keepalives sharing the connection, that held most requests through the relay a round
    /// trip longer. Messages cross to the relay's hand-off port as datagrams and back, and a closed
    /// connection is announced with an empty datagram.
    #[test]
    fn both_ends_of_a_tls_relay_connection_send_each_packet_at_once() {
        let (cert, _dir) = entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let listener = tls_listener("127.0.0.1:0".parse().expect("addr")).expect("listener");
            let addr = listener.local_addr().expect("addr");
            let ingress = TlsIngress {
                listener,
                acceptor: Some(cert_acceptor(&cert).expect("acceptor")),
            };
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(serve(Some(ingress), None, handoff, async {
                drop(stopped.await);
            }));
            let check = TlsCheck::Fingerprint(cert.fingerprint());
            let connector = nett_transport::client::connector(&check).expect("connector");
            let mut ws = nett_transport::client::connect(addr, &check, None, &connector)
                .await
                .expect("connected");
            assert!(
                ws.get_ref().get_ref().0.nodelay().expect("member end"),
                "the member holds small packets back"
            );

            let mut buf = [0u8; 64];
            ws.send(Message::binary(vec![0x90, 1, 2]))
                .await
                .expect("send");
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("in time")
                    .expect("relay receives");
            assert_eq!(buf[..len], [0x90, 1, 2]);
            relay.send_to(&[0x91, 3], from).await.expect("reply");
            let back = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("in time")
                .expect("a message")
                .expect("ok");
            assert_eq!(back.into_data().as_ref(), [0x91, 3]);

            drop(ws.close(None).await);
            let (len, closed_from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("in time")
                    .expect("relay receives");
            assert_eq!(
                (len, closed_from),
                (0, from),
                "closed with an empty datagram"
            );
            stop.send(()).expect("entry running");
            server.await.expect("task").expect("serve");
        });
    }

    /// A member that reaches a relay behind a reverse proxy names the relay's domain in SNI, so the
    /// proxy can route it by name, and offers only HTTP/1.1, so the proxy takes the connection
    /// over instead of carrying it in an HTTP/2 stream; a certificate no CA of the system vouches
    /// for is refused.
    #[test]
    fn by_domain_the_member_names_the_relay_and_trusts_only_the_systems_cas() {
        use nett_transport::client::{ConnectError, connect, connector};
        let (cert, _dir) = entry();
        let config = Arc::new(cert_config(&cert, Vec::new()).expect("config"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let addr = listener.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await
                .expect("client hello");
                let hello = start.client_hello();
                let seen = (
                    hello.server_name().map(str::to_owned),
                    hello
                        .alpn()
                        .map(|protocols| protocols.map(<[u8]>::to_vec).collect::<Vec<_>>()),
                );
                drop(start.into_stream(config).await);
                seen
            });
            let check = TlsCheck::Domain("relay.example.com".parse().expect("domain"));
            let connector = connector(&check).expect("connector");
            let connected = connect(addr, &check, None, &connector).await;
            assert!(
                matches!(connected, Err(ConnectError::Tls { .. })),
                "a self-signed certificate passed: {connected:?}"
            );
            let (sni, alpn) = server.await.expect("server");
            assert_eq!(sni.as_deref(), Some("relay.example.com"));
            assert_eq!(alpn, Some(vec![b"http/1.1".to_vec()]));
        });
    }

    /// Behind a reverse proxy the connection arrives as plain WebSocket, here as a proxy forwards
    /// it, with the relay's domain as its `Host`: its messages cross to the relay's hand-off port
    /// and back the same way, and its close is announced.
    #[test]
    fn behind_a_proxy_plain_websocket_crosses_to_the_relay() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let listener = tls_listener("127.0.0.1:0".parse().expect("addr")).expect("listener");
            let addr = listener.local_addr().expect("addr");
            let ingress = TlsIngress {
                listener,
                acceptor: None,
            };
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(serve(Some(ingress), None, handoff, async {
                drop(stopped.await);
            }));
            let tcp = TcpStream::connect(addr).await.expect("tcp");
            let (mut ws, _) = tokio_tungstenite::client_async("ws://relay.example.com/", tcp)
                .await
                .expect("upgraded");

            let mut buf = [0u8; 64];
            ws.send(Message::binary(vec![0x90, 4, 5]))
                .await
                .expect("send");
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("in time")
                    .expect("relay receives");
            assert_eq!(buf[..len], [0x90, 4, 5]);
            relay.send_to(&[0x91, 6], from).await.expect("reply");
            let back = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("in time")
                .expect("a message")
                .expect("ok");
            assert_eq!(back.into_data().as_ref(), [0x91, 6]);

            drop(ws.close(None).await);
            let (len, closed_from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("in time")
                    .expect("relay receives");
            assert_eq!(
                (len, closed_from),
                (0, from),
                "closed with an empty datagram"
            );
            stop.send(()).expect("entry running");
            server.await.expect("task").expect("serve");
        });
    }

    /// A member that takes nothing more for now is still read, as at the other end of the
    /// connection (nett-transport).
    #[tokio::test]
    async fn a_member_is_read_while_what_goes_to_it_waits() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
        let (near, far) = tokio::io::duplex(1024);
        let near = WebSocketStream::from_raw_socket(near, Role::Server, None).await;
        let mut far = WebSocketStream::from_raw_socket(far, Role::Client, None).await;
        tokio::spawn(messages(near, handoff, Counted::new(Arc::default())));
        let mut buf = [0u8; 64];
        for n in 0..20u8 {
            let (len, from) = tokio::time::timeout(Duration::from_secs(2), async {
                far.send(Message::binary(vec![4, n])).await.expect("sent");
                relay.recv_from(&mut buf).await.expect("received")
            })
            .await
            .unwrap_or_else(|_| panic!("message {n} was not read"));
            assert_eq!(buf[..len], [4, n]);
            // More than the connection holds, and the member reads none of it
            relay.send_to(&[4; 1400], from).await.expect("sent");
        }
    }

    /// A member whose line died says nothing more, and neither end is told: its connection ends
    /// after three keepalives are missed and gives up its place, while one that only sends those
    /// keeps it.
    #[tokio::test]
    async fn a_member_gone_silent_gives_up_its_place() {
        use nett_core::transport::{RELAY_PROBE, RELAY_REPLY};
        use tokio_tungstenite::tungstenite::protocol::Role;
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
        let (near, far) = tokio::io::duplex(64 * 1024);
        let near = WebSocketStream::from_raw_socket(near, Role::Server, None).await;
        let mut far = WebSocketStream::from_raw_socket(far, Role::Client, None).await;
        let counts = Arc::new(Counts::default());
        tokio::spawn(messages(near, handoff, Counted::new(counts.clone())));
        // The relay answers the first message, so the connection is authenticated
        far.send(Message::binary(vec![RELAY_PROBE]))
            .await
            .expect("sent");
        let mut buf = [0u8; 64];
        let (_, from) = relay.recv_from(&mut buf).await.expect("received");
        relay.send_to(&[RELAY_REPLY], from).await.expect("sent");
        assert!(matches!(far.next().await, Some(Ok(Message::Binary(_)))));

        tokio::time::pause();
        for _ in 0..20 {
            tokio::time::sleep(KEEPALIVE).await;
            far.send(Message::Ping(Vec::new().into()))
                .await
                .expect("open");
            assert!(matches!(far.next().await, Some(Ok(Message::Pong(_)))));
        }
        assert_eq!(counts.open.load(Ordering::Acquire), 1);
        let start = tokio::time::Instant::now();
        let end = tokio::time::timeout(KEEPALIVE * 10, far.next()).await;
        assert!(matches!(end, Ok(Some(Ok(Message::Close(_))))), "{end:?}");
        // The clock's timers fire on whole milliseconds
        let late = start.elapsed().checked_sub(MEMBER_IDLE);
        assert!(
            late.is_some_and(|l| l < Duration::from_millis(10)),
            "{late:?}"
        );
    }

    /// The probes of a link nobody uses are 5 minutes apart (design/mesh.md section 7), and its
    /// members' standby connections carry nothing but keepalives meanwhile: the relay keeps taking
    /// such a connection as its member's address.
    #[tokio::test]
    async fn a_quiet_members_connection_stays_its_address() {
        use crate::server::tests::{Between, probe_from_b};
        use tokio_tungstenite::tungstenite::protocol::Role;
        let relay = Between::start().await;
        let handoff = Arc::new(AtomicU16::new(relay.handoff.port()));
        let (near, far) = tokio::io::duplex(64 * 1024);
        let near = WebSocketStream::from_raw_socket(near, Role::Server, None).await;
        let mut far = WebSocketStream::from_raw_socket(far, Role::Client, None).await;
        tokio::spawn(messages(near, handoff, Counted::new(Arc::default())));
        far.send(Message::binary(probe_from_b()))
            .await
            .expect("sent");
        assert!(matches!(far.next().await, Some(Ok(Message::Binary(_)))));

        tokio::time::pause();
        for _ in 0..12 {
            tokio::time::sleep(KEEPALIVE).await;
            far.send(Message::Ping(Vec::new().into()))
                .await
                .expect("open");
            assert!(matches!(far.next().await, Some(Ok(Message::Pong(_)))));
        }
        tokio::time::resume();
        let sent = relay.a_starts_a_handshake().await;
        let got = tokio::time::timeout(Duration::from_secs(1), far.next()).await;
        assert!(
            matches!(&got, Ok(Some(Ok(Message::Binary(m)))) if m[..] == sent[..]),
            "{got:?}"
        );
    }

    /// The public entry's clients are nett's own members, which retry: a connection over the bound
    /// of those waiting to authenticate is closed as it is accepted, so its member learns at once,
    /// and once one of them ends, a new one is taken (architecture.md section 13.2).
    #[test]
    fn a_connection_over_the_bound_is_closed_as_it_is_accepted() {
        use tokio::io::AsyncReadExt as _;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let listener = tls_listener("127.0.0.1:0".parse().expect("addr")).expect("listener");
            let addr = listener.local_addr().expect("addr");
            let ingress = TlsIngress {
                listener,
                acceptor: None,
            };
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(serve(Some(ingress), None, handoff, async {
                drop(stopped.await);
            }));
            // Connections that say nothing wait for their handshake; the entry counts each as it
            // accepts it, in the order they arrived
            let mut waiting = Vec::with_capacity(MAX_UNAUTHENTICATED);
            for _ in 0..MAX_UNAUTHENTICATED {
                waiting.push(TcpStream::connect(addr).await.expect("connect"));
            }
            let mut buf = [0u8; 1];
            let mut over = TcpStream::connect(addr).await.expect("connect");
            let read = tokio::time::timeout(Duration::from_secs(2), over.read(&mut buf)).await;
            assert!(
                matches!(read, Ok(Ok(0) | Err(_))),
                "closed as it is accepted, well before the handshake's time limit: {read:?}"
            );

            drop(waiting.pop());
            let mut taken = false;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut next = TcpStream::connect(addr).await.expect("connect");
                let read =
                    tokio::time::timeout(Duration::from_millis(300), next.read(&mut buf)).await;
                if read.is_err() {
                    taken = true;
                    break;
                }
            }
            assert!(taken, "a connection is taken once one of the waiting ends");
            stop.send(()).expect("entry running");
            server.await.expect("task").expect("serve");
        });
    }

    /// The mesh behind a member's TLS transport: it sends a relay probe to the transport's loopback
    /// port each time the transport asks for one, numbered from 0.
    struct ProbingMesh {
        config: nett_core::transport::TransportConfig,
        probes: std::net::UdpSocket,
        asked: AtomicUsize,
    }

    impl nett_mesh::helper::HelperSource for ProbingMesh {
        fn relay(&self) -> Option<Option<nett_mesh::helper::RelayAssignment>> {
            Some(None)
        }

        fn tls_entry(
            &self,
            _: nett_core::transport::CertFingerprint,
        ) -> Option<Option<nett_mesh::helper::EntryListen>> {
            Some(None)
        }

        fn transport(&self) -> Option<Option<nett_core::transport::TransportConfig>> {
            Some(Some(self.config.clone()))
        }

        fn tls_connected(&self, listen: SocketAddr) {
            let n = self.asked.fetch_add(1, Ordering::AcqRel);
            let probe = [
                nett_core::transport::RELAY_PROBE,
                u8::try_from(n).unwrap_or(u8::MAX),
            ];
            drop(self.probes.send_to(&probe, listen));
        }
    }

    type ServerStream = WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

    /// Sends `packet` to the transport's loopback port as WireGuard does, every 50 ms, until the
    /// relay's side accepts a connection; returns when it did, and the connection once its
    /// handshakes complete.
    async fn next_connection(
        listener: &TcpListener,
        acceptor: &TlsAcceptor,
        wireguard: &UdpSocket,
        listen: SocketAddr,
        packet: &[u8],
    ) -> (std::time::Instant, ServerStream) {
        let stream = loop {
            wireguard.send_to(packet, listen).await.expect("send");
            if let Ok(accepted) =
                tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
            {
                break accepted.expect("accepted").0;
            }
        };
        let at = std::time::Instant::now();
        let tls = acceptor.accept(stream).await.expect("TLS handshake");
        let ws = tokio_tungstenite::accept_async(tls)
            .await
            .expect("WebSocket handshake");
        (at, ws)
    }

    async fn next_message(ws: &mut ServerStream) -> Vec<u8> {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("in time")
                .expect("a message")
                .expect("ok");
            if let Message::Binary(data) = message {
                return data.to_vec();
            }
        }
    }

    /// A member's connection that the far end closes, as a reverse proxy in front of the relay does
    /// when its configuration reloads, is replaced with the next packet, and each new connection
    /// carries first the probe the mesh sends when the transport asks for it, then the packets held
    /// for it (design/mesh.md section 5.3): the relay forwards for the member again within the
    /// handshakes' round trips, rather than once the mesh's own probes find the path broken.
    #[test]
    fn a_closed_relay_connection_is_replaced_at_once_and_authenticated_on_request() {
        use nett_core::transport::{RELAY_PROBE, TlsTarget, TransportConfig};
        let (cert, _dir) = entry();
        let acceptor = cert_acceptor(&cert).expect("acceptor");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("wireguard");
            let listen = std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|s| s.local_addr())
                .expect("free port");
            let mesh = Arc::new(ProbingMesh {
                config: TransportConfig {
                    wireguard_port: wireguard.local_addr().expect("addr").port(),
                    targets: vec![TlsTarget {
                        listen,
                        connect: listener.local_addr().expect("addr"),
                        check: TlsCheck::Fingerprint(cert.fingerprint()),
                    }],
                    interface: None,
                    obfs: vec![],
                    quic: vec![],
                },
                probes: std::net::UdpSocket::bind("127.0.0.1:0").expect("probes"),
                asked: AtomicUsize::new(0),
            });
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let forwarding = tokio::spawn(nett_transport::forward::run(
                mesh.clone(),
                Arc::default(),
                async move {
                    drop(stopped.await);
                },
            ));

            let (_, mut ws) =
                next_connection(&listener, &acceptor, &wireguard, listen, &[4, 1]).await;
            assert_eq!(next_message(&mut ws).await, [RELAY_PROBE, 0]);
            assert_eq!(next_message(&mut ws).await, [4, 1]);

            // The connection outlasts the shortest wait between attempts, then the far end closes it
            tokio::time::sleep(Duration::from_millis(1100)).await;
            drop(ws.close(None).await);
            drop(ws);
            let closed = std::time::Instant::now();
            let (accepted, mut ws) =
                next_connection(&listener, &acceptor, &wireguard, listen, &[4, 2]).await;
            let waited = accepted.saturating_duration_since(closed);
            assert!(
                waited < Duration::from_millis(700),
                "the member connected again only after {waited:?}"
            );
            assert_eq!(next_message(&mut ws).await, [RELAY_PROBE, 1]);
            assert_eq!(next_message(&mut ws).await, [4, 2]);
            assert_eq!(mesh.asked.load(Ordering::Acquire), 2);

            drop(stop);
            forwarding.await.expect("stopped cleanly");
        });
    }

    /// End-to-end QUIC relay entry (ADR 0042): `nett-transport`'s QUIC client connects to
    /// `nett-relay`'s QUIC entry with ALPN `h3` and pinned fingerprint, authenticates with a
    /// relay probe, exchanges full 1312 B WireGuard-sized datagrams without MTU truncation,
    /// announces close with an empty datagram on hand-off, and rejects a wrong fingerprint.
    #[test]
    fn quic_relay_carries_full_mtu_datagrams_and_announces_close() {
        use nett_core::transport::{QuicTarget, RELAY_PROBE, RELAY_REPLY, TransportConfig};
        let (cert, _dir) = entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let server_cfg = quic_server_config(&cert).expect("quic server config");
            let endpoint = quic_endpoint("127.0.0.1:0".parse().expect("addr"), server_cfg)
                .expect("quic endpoint");
            let server_addr = endpoint.local_addr().expect("server addr");
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(serve(
                None,
                Some(QuicIngress { endpoint }),
                handoff,
                async {
                    drop(stopped.await);
                },
            ));

            let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("wireguard");
            let prober = UdpSocket::bind("127.0.0.1:0").await.expect("prober");
            let listen = std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|s| s.local_addr())
                .expect("free port");
            let mesh = Arc::new(ProbingMesh {
                config: TransportConfig {
                    wireguard_port: wireguard.local_addr().expect("addr").port(),
                    targets: vec![],
                    interface: None,
                    obfs: vec![],
                    quic: vec![QuicTarget {
                        listen,
                        connect: server_addr,
                        fingerprint: cert.fingerprint(),
                    }],
                },
                probes: std::net::UdpSocket::bind("127.0.0.1:0").expect("probes"),
                asked: AtomicUsize::new(0),
            });
            let (stop_fwd, stopped_fwd) = tokio::sync::oneshot::channel::<()>();
            let forwarding = tokio::spawn(nett_transport::forward::run(
                mesh,
                Arc::default(),
                async move {
                    drop(stopped_fwd.await);
                },
            ));

            // Wait until the loopback port is opened and send an authenticating probe
            let mut buf = [0u8; 2048];
            let (len, from) = loop {
                prober
                    .send_to(&[RELAY_PROBE, 1, 2, 3], listen)
                    .await
                    .expect("probe");
                if let Ok(Ok(got)) =
                    tokio::time::timeout(Duration::from_millis(100), relay.recv_from(&mut buf))
                        .await
                {
                    break got;
                }
            };
            assert_eq!(&buf[..len], &[RELAY_PROBE, 1, 2, 3]);

            // Relay reply routes back to prober
            relay.send_to(&[RELAY_REPLY, 9], from).await.expect("reply");
            let (len, _) = tokio::time::timeout(Duration::from_secs(2), prober.recv_from(&mut buf))
                .await
                .expect("reply in time")
                .expect("recv");
            assert_eq!(&buf[..len], &[RELAY_REPLY, 9]);

            // Full 1312 B WireGuard data packet passes both ways without TooLarge truncation
            let mut big = vec![4u8; 1312];
            big[1] = 0x55;
            wireguard.send_to(&big, listen).await.expect("send big");
            let (len, pkt_from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                    .await
                    .expect("big in time")
                    .expect("recv");
            assert_eq!((len, pkt_from, buf[1]), (1312, from, 0x55));

            relay.send_to(&buf[..len], from).await.expect("echo big");
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), wireguard.recv_from(&mut buf))
                    .await
                    .expect("echo in time")
                    .expect("recv");
            assert_eq!((len, buf[1]), (1312, 0x55));

            // Wrong certificate fingerprint is rejected by pinned verifier
            let bad_cfg = nett_transport::quic::client_config(
                nett_core::transport::CertFingerprint([0xff; 32]),
            )
            .expect("bad cfg");
            let bad_ep =
                nett_transport::quic::client_endpoint(server_addr, None, bad_cfg).expect("bad ep");
            let bad_connect = bad_ep
                .connect(server_addr, &server_addr.ip().to_string())
                .expect("connect");
            let bad_res = tokio::time::timeout(Duration::from_secs(3), bad_connect)
                .await
                .expect("finished");
            assert!(bad_res.is_err(), "wrong fingerprint must be rejected");

            // Stopping the forwarder closes the client endpoint; server announces close on shutdown
            drop(stop_fwd);
            forwarding.await.expect("forwarding stopped");
            stop.send(()).expect("entry running");
            server.await.expect("task").expect("serve");
        });
    }

    /// A connection request costs its sender one datagram from an address that need not be its own,
    /// so it takes none of the places for connections not yet authenticated: TLS and QUIC share
    /// them, and a member that needs either still gets in.
    #[test]
    fn requests_from_forged_addresses_take_no_places() {
        let (cert, _dir) = entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let endpoint = quic_endpoint(
                "127.0.0.1:0".parse().expect("addr"),
                quic_server_config(&cert).expect("config"),
            )
            .expect("endpoint");
            let quic_addr = endpoint.local_addr().expect("addr");
            let tls = TlsIngress {
                listener: tls_listener("127.0.0.1:0".parse().expect("addr")).expect("listener"),
                acceptor: Some(cert_acceptor(&cert).expect("acceptor")),
            };
            let tls_addr = tls.listener.local_addr().expect("addr");
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let server = tokio::spawn(serve(
                Some(tls),
                Some(QuicIngress { endpoint }),
                handoff,
                std::future::pending(),
            ));

            // The first datagram of a real connection, caught by a socket that answers nothing, and
            // sent on from more addresses than there are places; nobody there reads the answers
            let config = nett_transport::quic::client_config(cert.fingerprint()).expect("config");
            let mut request = [0u8; 2048];
            let mut forged = Vec::new();
            for _ in 0..MAX_UNAUTHENTICATED + 8 {
                let silent = UdpSocket::bind("127.0.0.1:0").await.expect("silent");
                let client = nett_transport::quic::client_endpoint(quic_addr, None, config.clone())
                    .expect("client");
                let _connecting = client
                    .connect(silent.local_addr().expect("addr"), "127.0.0.1")
                    .expect("connect");
                let (len, _) = silent.recv_from(&mut request).await.expect("request");
                let from = UdpSocket::bind("127.0.0.1:0").await.expect("forged");
                from.send_to(&request[..len], quic_addr)
                    .await
                    .expect("send");
                forged.push(from);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;

            let client =
                nett_transport::quic::client_endpoint(quic_addr, None, config).expect("client");
            let quic = client.connect(quic_addr, "127.0.0.1").expect("connect");
            let quic = tokio::time::timeout(Duration::from_secs(5), quic).await;
            assert!(
                matches!(quic, Ok(Ok(_))),
                "a member gets in over QUIC: {quic:?}"
            );
            let check = TlsCheck::Fingerprint(cert.fingerprint());
            let connector = nett_transport::client::connector(&check).expect("connector");
            let tls = tokio::time::timeout(
                Duration::from_secs(5),
                nett_transport::client::connect(tls_addr, &check, None, &connector),
            )
            .await;
            assert!(matches!(tls, Ok(Ok(_))), "a member gets in over TLS");
            server.abort();
        });
    }

    /// nett-relay acknowledges a probe itself: the member hears the line work while the relay behind
    /// it answers nothing, as while its daemon restarts, and hears nothing once the entry is gone.
    #[test]
    fn a_member_hears_the_line_while_the_relay_answers_nothing() {
        use nett_transport::quic::heard;
        let (cert, _dir) = entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
            let endpoint = quic_endpoint(
                "127.0.0.1:0".parse().expect("addr"),
                quic_server_config(&cert).expect("config"),
            )
            .expect("endpoint");
            let addr = endpoint.local_addr().expect("addr");
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let server = tokio::spawn(serve(
                None,
                Some(QuicIngress { endpoint }),
                handoff,
                std::future::pending(),
            ));
            // Packets to the entry go through this socket, which can stop passing them on
            let line = UdpSocket::bind("127.0.0.1:0").await.expect("line");
            let line_addr = line.local_addr().expect("addr");
            let (cut, mut is_cut) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let (mut buf, mut member) = ([0u8; 2048], None);
                loop {
                    tokio::select! {
                        got = line.recv_from(&mut buf) => {
                            let Ok((len, from)) = got else { continue };
                            let to = if from == addr { member } else { member = Some(from); Some(addr) };
                            if let Some(to) = to {
                                drop(line.send_to(&buf[..len], to).await);
                            }
                        }
                        _ = &mut is_cut => break,
                    }
                }
            });
            let config = nett_transport::quic::client_config(cert.fingerprint()).expect("config");
            let client = nett_transport::quic::client_endpoint(line_addr, None, config)
                .expect("client");
            let conn = client
                .connect(line_addr, "127.0.0.1")
                .expect("connect")
                .await
                .expect("connected");
            full_size(&conn).await;
            let pause = || tokio::time::sleep(Duration::from_millis(300));
            pause().await;

            let before = heard(&conn);
            conn.send_datagram(Bytes::from_static(&[nett_core::transport::RELAY_PROBE, 1]))
                .expect("sent");
            let mut buf = [0u8; 64];
            relay.recv_from(&mut buf).await.expect("the relay gets it");
            pause().await;
            assert!(heard(&conn) > before, "the line works");

            cut.send(()).expect("line");
            pause().await;
            let before = heard(&conn);
            conn.send_datagram(Bytes::from_static(&[nett_core::transport::RELAY_PROBE, 2]))
                .expect("sent");
            pause().await;
            assert_eq!(heard(&conn), before, "nothing comes back");
            server.abort();
        });
    }

    /// A burst longer than the queues at both ends crosses whole, each way, on a connection that
    /// takes it: each end lets the connection send what it queued before it queues more.
    #[test]
    fn a_burst_longer_than_the_queues_crosses_a_tls_connection() {
        use nett_core::transport::{RELAY_PROBE, TlsTarget, TransportConfig};
        const BURST: usize = 3 * queue::SEND_QUEUE;
        let (cert, _dir) = entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let [relay, wireguard] = [(); 2].map(|()| {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("socket");
                socket.set_nonblocking(true).expect("nonblocking");
                let socket = UdpSocket::from_std(socket).expect("socket");
                nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
                socket
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let connect = listener.local_addr().expect("addr");
            let handoff = Arc::new(AtomicU16::new(relay.local_addr().expect("addr").port()));
            let server = tokio::spawn(serve(
                Some(TlsIngress {
                    listener,
                    acceptor: Some(cert_acceptor(&cert).expect("acceptor")),
                }),
                None,
                handoff,
                std::future::pending(),
            ));
            let listen = std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|s| s.local_addr())
                .expect("free port");
            let mesh = Arc::new(ProbingMesh {
                config: TransportConfig {
                    wireguard_port: wireguard.local_addr().expect("addr").port(),
                    targets: vec![TlsTarget {
                        listen,
                        connect,
                        check: TlsCheck::Fingerprint(cert.fingerprint()),
                    }],
                    interface: None,
                    obfs: vec![],
                    quic: vec![],
                },
                probes: std::net::UdpSocket::bind("127.0.0.1:0").expect("probes"),
                asked: AtomicUsize::new(0),
            });
            let forwarding = tokio::spawn(nett_transport::forward::run(
                mesh,
                Arc::default(),
                std::future::pending(),
            ));
            let mut buf = [0u8; 2048];
            let member = loop {
                wireguard
                    .send_to(&[RELAY_PROBE, 1], listen)
                    .await
                    .expect("probe");
                let got = relay.recv_from(&mut buf);
                if let Ok(got) = tokio::time::timeout(Duration::from_millis(200), got).await {
                    break got.expect("the relay gets the probe").1;
                }
            };
            while relay.try_recv_from(&mut buf).is_ok() {}
            for (from, to, into) in [(&wireguard, listen, &relay), (&relay, member, &wireguard)] {
                for n in 0..BURST {
                    let mut packet = [4u8; 1312];
                    packet[1] = n as u8;
                    from.try_send_to(&packet, to).expect("sent");
                }
                let mut arrived = Vec::new();
                while let Ok(got) =
                    tokio::time::timeout(Duration::from_millis(500), into.recv_from(&mut buf)).await
                {
                    got.expect("received");
                    if buf[0] == 4 {
                        arrived.push(usize::from(buf[1]));
                    }
                }
                assert_eq!(arrived, (0..BURST).collect::<Vec<_>>());
            }
            forwarding.abort();
            server.abort();
        });
    }
}
