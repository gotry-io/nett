//! Forwarding between loopback ports and QUIC relay connections (ADR 0042, design/mesh.md section
//! 5.3.1).
//!
//! Each QUIC relay target has a UDP port on this machine's loopback address (`QUIC_LOOPBACK_BASE`
//! onward): WireGuard and the mesh send packets destined for this relay there, and each packet is
//! carried as one RFC 9221 unreliable QUIC `DATAGRAM` frame over UDP (default port 443) with ALPN
//! `h3`, TLS 1.3, no SNI, and the relay's pinned Ed25519 certificate fingerprint. Like the TLS
//! transport, the connection stays open as a standby link with a 25-second keepalive and is
//! authenticated by the first relay probe (`0x90`) the mesh sends over it.

use std::io::IoSliceMut;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use nett_core::transport::{CertFingerprint, MAX_MESSAGE, QuicTarget, RELAY_PROBE, RELAY_REPLY};
use nett_mesh::helper::HelperSource;
use quinn::Runtime as _;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::queue::SEND_QUEUE;
use crate::standby::{ANSWER_TIMEOUT, Failures, Held, KEEPALIVE, RECONNECT_DELAY};

/// ALPN token advertised on QUIC relay connections (ADR 0042).
pub const QUIC_ALPN: &[u8] = b"h3";
/// What a QUIC connection must take in one datagram to carry a full-size packet: a WireGuard data
/// message around a packet of the mesh interface's MTU. A key request is shorter (design/mesh.md
/// section 4.3).
pub const QUIC_MIN_DATAGRAM: usize = nett_mesh::dataplane::MESH_MTU as usize + 32;
/// How often a new connection is asked whether its path was found to take full-size packets.
const SIZE_POLL: Duration = Duration::from_millis(10);
/// What waits each way on a connection, as at the ends of a TLS one: [`SEND_QUEUE`] full-size
/// packets with what quinn keeps for each, and a newer one pushes out the oldest.
const QUIC_BUFFER: usize = SEND_QUEUE * (QUIC_MIN_DATAGRAM + 64);
/// Idle timeout of a QUIC relay connection: three keepalive intervals.
pub const QUIC_IDLE_TIMEOUT: Duration = KEEPALIVE.saturating_mul(3);
/// Overall time limit for completing a QUIC handshake to a relay.
pub const QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds the QUIC client configuration for a relay pinned to `fingerprint`: TLS 1.3 only, no SNI,
/// ALPN `h3`, and what [`transport`] sets.
pub fn client_config(fingerprint: CertFingerprint) -> std::io::Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls =
        crate::pin::client_config(provider, fingerprint).map_err(std::io::Error::other)?;
    tls.enable_sni = false;
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(std::io::Error::other)?;
    let mut transport = transport();
    transport.keep_alive_interval(Some(KEEPALIVE));

    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// What both ends of a QUIC relay connection set (ADR 0042): datagrams alone and no streams, and at
/// most `QUIC_BUFFER` bytes of them waiting each way. A connection starts from the packet size every
/// QUIC path takes, 1200 bytes, and measures how much more this one does; [`full_size`] waits for
/// that.
pub fn transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    transport.datagram_receive_buffer_size(Some(QUIC_BUFFER));
    transport.datagram_send_buffer_size(QUIC_BUFFER);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(QUIC_IDLE_TIMEOUT).expect("75 seconds fit an idle timeout"),
    ));
    transport
}

/// Whether the path of `conn` is known to take a full-size packet in one datagram. It starts as
/// not known, and ends when the path got narrower and such packets are lost.
pub fn takes_full_size(conn: &quinn::Connection) -> bool {
    conn.max_datagram_size()
        .is_some_and(|max| max >= QUIC_MIN_DATAGRAM)
}

/// Waits until the path of `conn` is known to take full-size packets. QUIC never fragments, so on
/// a narrower path the mesh's small probes would pass and measure it as good while every full-size
/// packet is lost.
pub async fn full_size(conn: &quinn::Connection) {
    while !takes_full_size(conn) {
        tokio::time::sleep(SIZE_POLL).await;
    }
}

/// Receive slots of a QUIC endpoint that a burst may use where the system coalesces datagrams. quinn
/// sets aside 32 on Linux, each for 64 datagrams and 94 KB, and keeps every page of them that was
/// ever written to (hard rule 14). In the lab two carry as much as all of them.
const RECEIVE_SLOTS: usize = 2;

/// The UDP socket of a QUIC endpoint, receiving into the first [`RECEIVE_SLOTS`].
#[derive(Debug)]
struct Socket(Arc<dyn quinn::AsyncUdpSocket>);

impl quinn::AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.0).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let slots = match self.0.max_receive_segments() {
            1 => bufs.len(),
            _ => RECEIVE_SLOTS.min(bufs.len()),
        };
        self.0.poll_recv(cx, &mut bufs[..slots], meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

/// A QUIC endpoint on `socket`, which accepts connections with `server` when that is given.
pub fn endpoint(
    socket: std::net::UdpSocket,
    server: Option<quinn::ServerConfig>,
) -> std::io::Result<quinn::Endpoint> {
    nett_mesh::sockbuf::enlarge_receive_buffer(&socket);
    let runtime = Arc::new(quinn::TokioRuntime);
    let socket = Arc::new(Socket(runtime.wrap_udp_socket(socket)?));
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server,
        socket,
        runtime,
    )
}

/// Opens a client QUIC endpoint bound to the appropriate address family and, on macOS, the
/// underlay `interface` when the mesh names one.
pub fn client_endpoint(
    connect: SocketAddr,
    interface: Option<u32>,
    config: quinn::ClientConfig,
) -> std::io::Result<quinn::Endpoint> {
    let any: SocketAddr = if connect.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(any)?;
    if let Some(index) = interface {
        crate::obfuscated::bind_to_interface(&socket, index, connect.is_ipv6())?;
    }
    let mut endpoint = endpoint(socket, None)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

struct ActiveQuic {
    conn: quinn::Connection,
    authenticated: bool,
    asked: Asked,
}

impl ActiveQuic {
    fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            authenticated: false,
            asked: Asked::default(),
        }
    }

    /// A probe went out.
    fn probed(&mut self) {
        self.asked
            .probed(heard(&self.conn), tokio::time::Instant::now());
    }
}

/// The packets that came on a connection. nett-relay acknowledges every probe itself, so this grows
/// while the line works, also while the relay behind nett-relay restarts or answers nothing.
pub fn heard(conn: &quinn::Connection) -> u64 {
    conn.stats().udp_rx.datagrams
}

/// Until when something must have come back after a probe, and the packets that had come before it.
#[derive(Debug, Default, Clone, Copy)]
struct Asked(Option<(tokio::time::Instant, u64)>);

impl Asked {
    /// The time runs from the first probe after which nothing came.
    fn probed(&mut self, heard: u64, now: tokio::time::Instant) {
        if self.0.is_none_or(|(_, before)| heard > before) {
            self.0 = Some((now + ANSWER_TIMEOUT, heard));
        }
    }

    fn until(self) -> Option<tokio::time::Instant> {
        self.0.map(|(until, _)| until)
    }

    /// Nothing came back in time.
    fn silent(self, heard: u64, now: tokio::time::Instant) -> bool {
        self.0
            .is_some_and(|(until, before)| now >= until && heard == before)
    }
}

/// In-flight QUIC connection attempt that aborts its task if dropped on shutdown or config change.
struct PendingConnect {
    task: JoinHandle<()>,
    rx: oneshot::Receiver<Result<quinn::Connection, String>>,
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Forwards packets between the loopback `udp` socket and a standby QUIC connection to `target`.
pub(crate) async fn forward(
    target: &QuicTarget,
    wireguard: SocketAddr,
    interface: Option<u32>,
    udp: UdpSocket,
    mesh: &(dyn HelperSource + Sync),
) -> std::io::Result<()> {
    let config = client_config(target.fingerprint)?;
    let endpoint = client_endpoint(target.connect, interface, config)?;
    let server_name = target.connect.ip().to_string();
    let mut active: Option<ActiveQuic> = None;
    let mut pending: Option<PendingConnect> = None;
    let mut next_attempt = Instant::now();
    let mut failures = Failures::default();
    let mut held = Held::default();
    let mut probe_source: Option<SocketAddr> = None;
    let mut buf = vec![0u8; MAX_MESSAGE];
    let mut turn = crate::Turn::default();

    loop {
        let until = active.as_ref().and_then(|link| link.asked.until());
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
                    let probe = buf[0] == RELAY_PROBE;
                    if probe {
                        probe_source = Some(from);
                    }
                    let mut dropped_link = false;
                    match active.as_mut() {
                        Some(link) if link.authenticated => {
                            match send_datagram(&link.conn, Bytes::copy_from_slice(&buf[..len])) {
                                SendOutcome::Sent => {
                                    if probe {
                                        link.probed();
                                    }
                                }
                                SendOutcome::TooLarge => {
                                    tracing::debug!(
                                        relay = %target.connect,
                                        len,
                                        max = ?link.conn.max_datagram_size(),
                                        "dropped QUIC datagram exceeding path MTU"
                                    );
                                }
                                SendOutcome::Narrow => {
                                    close_narrow(&link.conn, target.connect);
                                    dropped_link = true;
                                }
                                SendOutcome::Closed(reason) => {
                                    tracing::info!(
                                        relay = %target.connect,
                                        reason,
                                        "QUIC relay connection closed"
                                    );
                                    dropped_link = true;
                                }
                            }
                        }
                        Some(link) if probe => {
                            match send_datagram(&link.conn, Bytes::copy_from_slice(&buf[..len])) {
                                SendOutcome::Sent => {
                                    link.authenticated = true;
                                    link.probed();
                                    if !flush_held(&link.conn, &mut held, target.connect) {
                                        dropped_link = true;
                                    }
                                }
                                SendOutcome::TooLarge => {
                                    tracing::debug!(
                                        relay = %target.connect,
                                        len,
                                        "dropped QUIC authentication probe exceeding path MTU"
                                    );
                                }
                                SendOutcome::Narrow => {
                                    close_narrow(&link.conn, target.connect);
                                    dropped_link = true;
                                }
                                SendOutcome::Closed(reason) => {
                                    tracing::info!(
                                        relay = %target.connect,
                                        reason,
                                        "QUIC relay connection closed"
                                    );
                                    dropped_link = true;
                                }
                            }
                        }
                        _ => {
                            let now = Instant::now();
                            held.push(buf[..len].to_vec(), now);
                            maybe_connect(
                                &endpoint,
                                target.connect,
                                &server_name,
                                &active,
                                &mut pending,
                                &mut next_attempt,
                                now,
                            );
                        }
                    }
                    if dropped_link {
                        active = None;
                        let now = Instant::now();
                        held.push(buf[..len].to_vec(), now);
                        maybe_connect(
                            &endpoint,
                            target.connect,
                            &server_name,
                            &active,
                            &mut pending,
                            &mut next_attempt,
                            now,
                        );
                    }
                }
                // The connection sends what was queued before the next packets push it out
                tokio::task::yield_now().await;
            }
            got = read_datagram(active.as_ref()), if active.is_some() => {
                match got {
                    Ok(data) => {
                        if let Some(link) = active.as_mut() {
                            link.asked = Asked::default();
                        }
                        let to = if data.first() == Some(&RELAY_REPLY) {
                            probe_source
                        } else {
                            Some(wireguard)
                        };
                        if let Some(to) = to {
                            drop(udp.try_send_to(&data, to));
                        }
                        turn.took(1).await;
                    }
                    Err(error) => {
                        tracing::info!(
                            relay = %target.connect,
                            %error,
                            "QUIC relay connection closed"
                        );
                        active = None;
                    }
                }
            }
            connected = recv_connect(&mut pending), if pending.is_some() => {
                pending = None;
                match connected {
                    Ok(conn) => {
                        let max = conn.max_datagram_size().unwrap_or(0);
                        match failures.connected() {
                            0 => tracing::info!(
                                relay = %target.connect,
                                max_datagram = max,
                                "QUIC relay connected"
                            ),
                            failed => tracing::info!(
                                relay = %target.connect,
                                max_datagram = max,
                                failed_attempts = failed,
                                "QUIC relay connected"
                            ),
                        }
                        let mut link = ActiveQuic::new(conn);
                        if let Some(first) = held.take_probe(Instant::now()) {
                            match send_datagram(&link.conn, Bytes::from(first)) {
                                SendOutcome::Sent => {
                                    link.authenticated = true;
                                    link.probed();
                                    if flush_held(&link.conn, &mut held, target.connect) {
                                        active = Some(link);
                                    }
                                }
                                SendOutcome::TooLarge => {
                                    active = Some(link);
                                }
                                SendOutcome::Narrow => close_narrow(&link.conn, target.connect),
                                SendOutcome::Closed(_) => {}
                            }
                        } else {
                            mesh.tls_connected(target.listen);
                            active = Some(link);
                        }
                    }
                    Err(error) => log_failure(&mut failures, &error),
                }
            }
            () = crate::at(until), if until.is_some() => {
                let Some(mut link) = active.take() else { continue };
                if link.asked.silent(heard(&link.conn), tokio::time::Instant::now()) {
                    link.conn.close(0u32.into(), b"silent");
                    tracing::info!(
                        relay = %target.connect,
                        reason = "nothing comes back on it",
                        "QUIC relay connection closed"
                    );
                } else {
                    link.asked = Asked::default();
                    active = Some(link);
                }
            }
        }
    }
}

/// The path got narrower than a full-size packet: the connection ends, and the next one is used
/// only once its path was measured, so the mesh goes on over TLS.
fn close_narrow(conn: &quinn::Connection, relay: SocketAddr) {
    conn.close(0u32.into(), b"path too narrow");
    tracing::info!(
        %relay,
        reason = "its path no longer takes full-size packets",
        "QUIC relay connection closed"
    );
}

fn log_failure(failures: &mut Failures, reason: &str) {
    match failures.failed(reason, Instant::now()) {
        Some(attempts) => {
            tracing::warn!(error = %reason, attempts, "QUIC relay connection failed");
        }
        None => tracing::debug!(error = %reason, "QUIC relay connection failed"),
    }
}

fn maybe_connect(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    server_name: &str,
    active: &Option<ActiveQuic>,
    pending: &mut Option<PendingConnect>,
    next_attempt: &mut Instant,
    now: Instant,
) {
    if active.is_some() || pending.is_some() || now < *next_attempt {
        return;
    }
    *next_attempt = now + RECONNECT_DELAY;
    let connecting = match endpoint.connect(addr, server_name) {
        Ok(connecting) => connecting,
        Err(error) => {
            let (tx, rx) = oneshot::channel();
            drop(tx.send(Err(error.to_string())));
            *pending = Some(PendingConnect {
                task: tokio::spawn(async {}),
                rx,
            });
            return;
        }
    };
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        drop(tx.send(connected(connecting, addr).await));
    });
    *pending = Some(PendingConnect { task, rx });
}

/// The connection once its handshake is done and its path was found to take full-size packets, both
/// within [`QUIC_CONNECT_TIMEOUT`].
async fn connected(
    connecting: quinn::Connecting,
    addr: SocketAddr,
) -> Result<quinn::Connection, String> {
    let deadline = tokio::time::Instant::now() + QUIC_CONNECT_TIMEOUT;
    let conn = match tokio::time::timeout_at(deadline, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err(format!("connecting to the QUIC relay at {addr} timed out")),
    };
    tokio::select! {
        error = conn.closed() => return Err(error.to_string()),
        measured = tokio::time::timeout_at(deadline, full_size(&conn)) => {
            if measured.is_err() {
                conn.close(0u32.into(), b"path too narrow");
                return Err(format!(
                    "the path to the QUIC relay at {addr} takes no packet of {QUIC_MIN_DATAGRAM} bytes"
                ));
            }
        }
    }
    Ok(conn)
}

async fn read_datagram(active: Option<&ActiveQuic>) -> Result<Bytes, quinn::ConnectionError> {
    match active {
        Some(link) => link.conn.read_datagram().await,
        None => std::future::pending().await,
    }
}

async fn recv_connect(pending: &mut Option<PendingConnect>) -> Result<quinn::Connection, String> {
    match pending.as_mut() {
        Some(p) => match (&mut p.rx).await {
            Ok(result) => result,
            Err(_) => Err("QUIC connect task ended".to_owned()),
        },
        None => std::future::pending().await,
    }
}

enum SendOutcome {
    Sent,
    /// Longer than any packet of the mesh is.
    TooLarge,
    /// The path no longer takes full-size packets.
    Narrow,
    Closed(&'static str),
}

fn send_datagram(conn: &quinn::Connection, data: Bytes) -> SendOutcome {
    match conn.send_datagram(data) {
        Ok(()) => SendOutcome::Sent,
        Err(quinn::SendDatagramError::TooLarge) if takes_full_size(conn) => SendOutcome::TooLarge,
        Err(quinn::SendDatagramError::TooLarge) => SendOutcome::Narrow,
        Err(quinn::SendDatagramError::ConnectionLost(_)) => SendOutcome::Closed("connection lost"),
        Err(quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled) => {
            SendOutcome::Closed("datagrams unsupported")
        }
    }
}

/// Sends every still-valid held packet on `conn`; returns `false` if the connection was lost.
fn flush_held(conn: &quinn::Connection, held: &mut Held, relay: SocketAddr) -> bool {
    for data in held.drain_valid(Instant::now()) {
        match send_datagram(conn, Bytes::from(data)) {
            SendOutcome::Sent => {}
            SendOutcome::TooLarge => {
                tracing::debug!(%relay, "dropped held QUIC datagram exceeding path MTU");
            }
            SendOutcome::Narrow => {
                close_narrow(conn, relay);
                return false;
            }
            SendOutcome::Closed(reason) => {
                tracing::info!(%relay, reason, "QUIC relay connection closed");
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client configuration builds, and an endpoint for an IPv4 and for an IPv6 relay.
    #[tokio::test]
    async fn client_config_and_endpoint_build_for_v4_and_v6() {
        let cfg = client_config(CertFingerprint([0x11; 32])).expect("client config");
        let ep4 = client_endpoint("127.0.0.1:443".parse().expect("v4"), None, cfg.clone())
            .expect("v4 endpoint");
        assert!(ep4.local_addr().expect("v4 local").is_ipv4());
        let ep6 =
            client_endpoint("[::1]:443".parse().expect("v6"), None, cfg).expect("v6 endpoint");
        assert!(ep6.local_addr().expect("v6 local").is_ipv6());
    }

    /// A connection is silent once nothing came for 15 seconds after a probe; a probe sent while
    /// waiting does not put that off, and anything that came does.
    #[test]
    fn a_connection_is_silent_when_nothing_follows_a_probe() {
        let start = tokio::time::Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut asked = Asked::default();
        assert!(!asked.silent(7, after(60)), "nothing was asked");
        asked.probed(7, start);
        asked.probed(7, after(10));
        assert_eq!(asked.until(), Some(after(15)));
        assert!(!asked.silent(7, after(14)));
        assert!(asked.silent(7, after(15)));
        assert!(!asked.silent(8, after(15)), "something came");
        asked.probed(8, after(12));
        assert!(!asked.silent(8, after(15)), "asked again since");
        assert!(asked.silent(8, after(27)));
    }
}
