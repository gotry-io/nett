//! The node gateway (design/protocol.md, design/hub.md sections 5, 6): Noise IK over WebSocket,
//! with the Hub as the responder. A node handshakes with its own identity key and the Hub
//! recognizes it by the identity public key registered in the site; an unknown identity that
//! arrives with an admission proof is handled as enrollment. After that it sends down the desired
//! state, and records acknowledgments, the inventory, local status and the learned public address.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State as AxumState};
use axum::http::HeaderMap;
use axum::response::{IntoResponse as _, Response};
use futures_util::{Sink, SinkExt as _, StreamExt as _};
use nett_core::id::NodeId;
use nett_proto::api::CONNECT_PATH;
use nett_proto::frame::{self, Reassembler};
use nett_proto::noise::{MAX_MESSAGE, Responder, Transport};
use nett_proto::v1::envelope::Body;
use nett_proto::v1::{
    AckResult, Backup, DesiredState, Envelope, Error as ProtoError, ErrorCode, Goodbye, Hello,
    Partition, PartitionKind, PathSwitch, Pong, ProgramPart, Welcome,
};
use nett_site::state::{AddressSource, Learned, LearnedIp};
use prost::Message as _;

use crate::hub::{EnrollError, Hub};
use crate::now;

/// Handshake time limit.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long saying goodbye to a node may take when the Hub ends the session.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);
/// A node sends a Ping every 25 seconds (protocol.md section 8); the connection is closed after
/// this long with no message at all.
const KEEPALIVE_SECS: u32 = 25;
const IDLE: Duration = Duration::from_secs(KEEPALIVE_SECS as u64 * 3);
/// Messages that may wait for a node's connection when one more is added: what the Hub sends by
/// itself waits for an empty queue, so only answers add to it.
const MAX_WAITING: usize = 256;
/// The connection is closed after it has taken nothing of what waits for it for this long. A slow line
/// behind a proxy can take a minute or two to make room in full buffers; a node that reads nothing for
/// as long as that ends the session itself (protocol.md section 8).
const STALLED: Duration = Duration::from_secs(300);
/// Upper limit on a local status report.
const MAX_STATUS: usize = 512 * 1024;
/// Number of addresses taken in `Inventory`.
const MAX_ADDRESSES: usize = 8;
/// Longest reason kept from an acknowledgement.
const MAX_REASON: usize = 1024;
/// Messages a node may send per second on average, and in a burst (protocol.md section 11).
const MESSAGES_PER_SECOND: f64 = 50.0;
const MESSAGE_BURST: f64 = 200.0;
/// The size of a `ProgramPart` (protocol.md section 5): with its fields it fits in one message.
const PART_BYTES: u64 = 48 * 1024;

/// A token bucket over the messages of one session.
struct Budget {
    tokens: f64,
    at: tokio::time::Instant,
}

impl Budget {
    fn new() -> Self {
        Self {
            tokens: MESSAGE_BURST,
            at: tokio::time::Instant::now(),
        }
    }

    /// Takes one message's worth; `false` when the node is over its budget.
    fn take(&mut self, now: tokio::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + elapsed * MESSAGES_PER_SECOND).min(MESSAGE_BURST);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// The peer address of a connection, which the listener adds to the connection's request.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub SocketAddr);

/// The node gateway (design/protocol.md): a WebSocket carrying Noise IK and Protobuf messages.
/// Nodes authenticate with their identity key inside the Noise handshake, not with a token.
#[utoipa::path(
    get, path = CONNECT_PATH, tag = "nodes",
    responses(
        (status = 101, description = "Switching to the WebSocket protocol"),
        (status = 503, description = "Too many node connections"),
    ),
    extensions(("x-nett-scope" = json!("node identity (Noise IK)")), ("x-nett-risk" = json!("low"))),
)]
pub async fn connect(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<Peer>>>,
    AxumState(hub): AxumState<Arc<Hub>>,
) -> Response {
    let observed = observed(peer.map(|Extension(ConnectInfo(Peer(a)))| a), &headers);
    // Bounded before the upgrade (protocol.md section 11): the permit lives as long as the session
    let Ok(permit) = hub.connections.clone().try_acquire_owned() else {
        tracing::warn!("node connection refused: too many connections");
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "too many node connections",
        )
            .into_response();
    };
    ws.max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| async move {
            if let Err(e) = session(hub, socket, observed).await {
                tracing::debug!(error = %e, "node session ended");
            }
            drop(permit);
        })
}

/// The source address the Hub sees (design/hub.md section 5): when the TCP peer is loopback or a
/// private address it is a proxy in front of the Hub, and the last entry of `X-Forwarded-For` is
/// taken (the one added by the nearest proxy); otherwise it is the peer itself.
pub fn observed(peer: Option<SocketAddr>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer?.ip();
    if peer.is_loopback() || is_private(peer) {
        let forwarded = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok());
        if forwarded.is_some() {
            return forwarded;
        }
    }
    Some(peer)
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || is_shared(v4),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

/// `100.64.0.0/10` (carrier-grade NAT, which also contains the mesh addresses).
fn is_shared(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    a == 100 && (64..128).contains(&b)
}

/// IPv4 blocks whose addresses are not globally reachable: the IANA IPv4 special-purpose address
/// registry (2025-10-09), multicast and the limited broadcast address; in 192.0.0.0/24 only the
/// two anycast addresses below are.
const IPV4_NOT_GLOBAL: [([u8; 4], u32); 15] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];
const IPV4_GLOBAL_WITHIN: [[u8; 4]; 2] = [[192, 0, 0, 9], [192, 0, 0, 10]];

/// IPv6 blocks whose addresses are not globally reachable: the IANA IPv6 special-purpose address
/// registry (2025-10-09) and multicast; within 2001::/23 the blocks below are.
const IPV6_NOT_GLOBAL: [(u128, u32); 13] = [
    (0, 128),
    (1, 128),
    (0xffff_0000_0000, 96),
    (0x0064_ff9b_0001 << 80, 48),
    // 100::/64 and 100:0:0:1::/64
    (0x0100 << 112, 63),
    (0x2001 << 112, 23),
    (0x2001_0db8 << 96, 32),
    (0x2002 << 112, 16),
    (0x3fff << 112, 20),
    (0x5f00 << 112, 16),
    (0xfc00 << 112, 7),
    (0xfe80 << 112, 10),
    (0xff00 << 112, 8),
];
const IPV6_GLOBAL_WITHIN: [(u128, u32); 7] = [
    ((0x2001_0001 << 96) | 1, 128),
    ((0x2001_0001 << 96) | 2, 128),
    ((0x2001_0001 << 96) | 3, 128),
    (0x2001_0003 << 96, 32),
    (0x2001_0004_0112 << 80, 48),
    (0x2001_0020 << 96, 28),
    (0x2001_0030 << 96, 28),
];

/// Whether `addr` lies in `net`/`len`, on addresses of `BITS` bits.
fn within<const BITS: u32>(addr: u128, (net, len): (u128, u32)) -> bool {
    len == 0 || addr >> (BITS - len) == net >> (BITS - len)
}

/// A globally reachable address, the only kind that can be a machine's public address: the IANA
/// special-purpose registries decide, as no address on a machine says by itself whether it is one
/// (a proxy app's tunnel takes 198.18.0.0/15, a container network may take any range).
fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let a = u128::from(u32::from(v4));
            let net = |n: [u8; 4], len| (u128::from(u32::from_be_bytes(n)), len);
            IPV4_GLOBAL_WITHIN.contains(&v4.octets())
                || !IPV4_NOT_GLOBAL
                    .iter()
                    .any(|(n, len)| within::<32>(a, net(*n, *len)))
        }
        IpAddr::V6(v6) => {
            let a = u128::from(v6);
            IPV6_GLOBAL_WITHIN.iter().any(|b| within::<128>(a, *b))
                || !IPV6_NOT_GLOBAL.iter().any(|b| within::<128>(a, *b))
        }
    }
}

/// The public addresses of a machine, per address family (design/hub.md section 5): the address
/// the Hub sees when it is global, as it is measured from outside where the machine's report is
/// only its own socket's address; otherwise the machine's report when that is global, as when the
/// Hub sees the machine from the same network; otherwise the address the Hub sees. Loopback
/// addresses are not used.
pub fn learn(reported: &[String], observed: Option<IpAddr>) -> Learned {
    let reported: Vec<IpAddr> = reported.iter().filter_map(|a| a.parse().ok()).collect();
    let pick = |v4: bool| {
        let family = |ip: &IpAddr| ip.is_ipv4() == v4;
        let seen = observed.filter(|ip| family(ip) && !ip.is_loopback() && !ip.is_unspecified());
        seen.filter(|ip| is_global(*ip))
            .map(|ip| (ip, AddressSource::Hub))
            .or_else(|| {
                reported
                    .iter()
                    .find(|ip| family(ip) && is_global(**ip))
                    .map(|ip| (*ip, AddressSource::Machine))
            })
            .or_else(|| seen.map(|ip| (ip, AddressSource::Hub)))
    };
    Learned {
        ipv4: pick(true).and_then(|(ip, from)| match ip {
            IpAddr::V4(ip) => Some(LearnedIp { ip, from }),
            IpAddr::V6(_) => None,
        }),
        ipv6: pick(false).and_then(|(ip, from)| match ip {
            IpAddr::V6(ip) => Some(LearnedIp { ip, from }),
            IpAddr::V4(_) => None,
        }),
        ..Learned::default()
    }
}

fn envelope(id: u64, body: Body) -> Envelope {
    Envelope {
        id,
        reply_to: 0,
        sent_at: Some(timestamp()),
        body: Some(body),
    }
}

fn timestamp() -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: now(),
        nanos: 0,
    }
}

/// What goes to a node: messages are numbered and encrypted as they are added, and wait here until
/// the connection takes them, so the session goes on reading meanwhile (protocol.md section 8).
struct Outbox {
    transport: Transport,
    next_id: u64,
    next_stream: u64,
    waiting: VecDeque<Message>,
    /// While something is not written yet: when the connection last took a message, or when the first
    /// began to wait.
    writing: Option<tokio::time::Instant>,
}

impl Outbox {
    fn new(transport: Transport) -> Self {
        Self {
            transport,
            next_id: 1,
            next_stream: 0,
            waiting: VecDeque::new(),
            writing: None,
        }
    }

    fn push(&mut self, body: Body) -> Result<(), String> {
        if self.waiting.len() >= MAX_WAITING {
            return Err("the node takes too little of what it asks for".into());
        }
        self.next_id += 1;
        self.next_stream += 1;
        let env = envelope(self.next_id, body);
        for message in
            frame::encode(&env, &mut self.next_id, self.next_stream).map_err(|e| e.to_string())?
        {
            let ct = self
                .transport
                .encrypt(&message)
                .map_err(|e| e.to_string())?;
            self.waiting.push_back(Message::Binary(ct.into()));
        }
        self.writing.get_or_insert_with(tokio::time::Instant::now);
        Ok(())
    }

    /// Writes everything that waits. Dropping the future loses nothing: the next call goes on where
    /// this one was.
    async fn write<S>(&mut self, sink: &mut S) -> Result<(), String>
    where
        S: Sink<Message, Error = axum::Error> + Unpin,
    {
        loop {
            poll_fn(|cx| sink.poll_ready_unpin(cx))
                .await
                .map_err(|e| e.to_string())?;
            let Some(message) = self.waiting.pop_front() else {
                break;
            };
            sink.start_send_unpin(message).map_err(|e| e.to_string())?;
            self.writing = Some(tokio::time::Instant::now());
        }
        poll_fn(|cx| sink.poll_flush_unpin(cx))
            .await
            .map_err(|e| e.to_string())?;
        self.writing = None;
        Ok(())
    }

    /// Tells the node why the session ends, if its connection still takes it.
    async fn farewell<S>(&mut self, sink: &mut S, body: Body)
    where
        S: Sink<Message, Error = axum::Error> + Unpin,
    {
        if self.push(body).is_ok() {
            let _ = tokio::time::timeout(GOODBYE_TIMEOUT, self.write(sink)).await;
        }
    }
}

/// What a node asked for that goes out once nothing else waits for its connection: one of each at
/// most, a newer request in place of the one before.
#[derive(Default)]
struct Asked {
    program: Option<Sending>,
    backup: Option<crate::hub::Backup>,
}

/// The program of a release being sent to a node: one per session (protocol.md section 11), read
/// from disk part by part as the connection takes them.
struct Sending {
    /// The `ProgramFetch` it answers.
    request: u64,
    version: String,
    target: String,
    file: Arc<std::fs::File>,
    offset: u64,
    size: u64,
}

/// Reads the next part of the program being sent; never finishes while nothing is.
async fn next_part(sending: Option<(Arc<std::fs::File>, u64, u64)>) -> Result<Vec<u8>, String> {
    let Some((file, offset, len)) = sending else {
        return std::future::pending().await;
    };
    tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::FileExt as _;
        let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
        file.read_exact_at(&mut buf, offset).map(|()| buf)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

fn not_found(related_id: u64) -> Body {
    Body::Error(ProtoError {
        code: ErrorCode::NotFound as i32,
        message: "the Hub does not hold this program".to_owned(),
        related_id,
    })
}

async fn session(
    hub: Arc<Hub>,
    mut socket: WebSocket,
    observed: Option<IpAddr>,
) -> Result<(), String> {
    let handshake = hub
        .handshakes
        .clone()
        .try_acquire_owned()
        .map_err(|_| "too many handshakes in progress")?;
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, socket.recv())
        .await
        .map_err(|_| "no handshake")?
        .ok_or("closed before the handshake")?
        .map_err(|e| e.to_string())?;
    let Message::Binary(m1) = first else {
        return Err("the handshake is not a binary message".into());
    };
    let mut responder = Responder::new(&hub.key);
    let (payload, remote) = responder.read_message(&m1).map_err(|e| e.to_string())?;
    let hello = match Envelope::decode(payload.as_slice()).map(|e| e.body) {
        Ok(Some(Body::Hello(h))) => h,
        _ => return Err("the first message is not a Hello".into()),
    };
    let node = match identify(&hub, &remote, &hello).await {
        Ok(node) => node,
        Err((code, message)) => {
            let refusal = envelope(
                1,
                Body::Error(ProtoError {
                    code: code as i32,
                    message: message.clone(),
                    related_id: 0,
                }),
            );
            let (m2, _) = responder
                .write_message(&refusal.encode_to_vec())
                .map_err(|e| e.to_string())?;
            socket.send(Message::Binary(m2.into())).await.ok();
            return Err(message);
        }
    };
    let welcome = envelope(
        1,
        Body::Welcome(Welcome {
            protocol_version: nett_proto::PROTOCOL_VERSION.to_owned(),
            hub_version: env!("CARGO_PKG_VERSION").to_owned(),
            session_id: String::new(),
            server_time: Some(timestamp()),
            keepalive_secs: KEEPALIVE_SECS,
        }),
    );
    let (m2, transport) = responder
        .write_message(&welcome.encode_to_vec())
        .map_err(|e| e.to_string())?;
    socket
        .send(Message::Binary(m2.into()))
        .await
        .map_err(|e| e.to_string())?;
    drop(handshake);
    tracing::info!(node_id = %node, version = %hello.node_version, "node connected");
    hub.event(&node, "connected", &format!("nett {}", hello.node_version))
        .await;
    hub.db
        .seen(node.as_str(), now(), &hello.node_version)
        .await
        .map_err(|e| e.to_string())?;
    let (replaced, switches) = hub.connected(&node).await;
    let result = serve(
        &hub,
        &node,
        &mut socket,
        transport,
        &replaced,
        switches,
        observed,
    )
    .await;
    hub.disconnected(&node, &replaced).await;
    hub.db
        .seen(node.as_str(), now(), &hello.node_version)
        .await
        .ok();
    tracing::info!(node_id = %node, "node disconnected");
    let why = match &result {
        Ok(()) => "closed".to_owned(),
        Err(e) => e.chars().take(MAX_REASON).collect(),
    };
    hub.event(&node, "disconnected", &why).await;
    result
}

/// Recognizes a node by identity public key: it is rejected if the site does not have this public
/// key, the node ID does not match, or it is revoked. An unknown identity that arrives with an
/// admission proof is handled as enrollment (design/hub.md section 6).
async fn identify(
    hub: &Hub,
    remote: &[u8; 32],
    hello: &Hello,
) -> Result<NodeId, (ErrorCode, String)> {
    let site = hub.site().await.ok_or((
        ErrorCode::NodeUnknown,
        "this Hub has no site yet".to_owned(),
    ))?;
    let Some(node) = site.by_identity.get(remote).cloned() else {
        if hello.admission_proof.is_empty() {
            return Err((
                ErrorCode::NodeUnknown,
                "this machine is not in the site".to_owned(),
            ));
        }
        return hub
            .enroll(&hello.node_id, remote, &hello.admission_proof, now())
            .await
            .map_err(|e| match e {
                EnrollError::Refused(m) => (ErrorCode::EnrollmentRefused, m),
                EnrollError::Db(e) => {
                    tracing::error!(error = %e, "recording an enrollment");
                    (
                        ErrorCode::EnrollmentRefused,
                        "the Hub could not record the enrollment; try again".to_owned(),
                    )
                }
            });
    };
    if site.revoked.contains(&node) {
        return Err((
            ErrorCode::NodeRevoked,
            "this machine was removed from the site".to_owned(),
        ));
    }
    if hello.node_id != node.as_str() {
        return Err((
            ErrorCode::NodeUnknown,
            "the node ID does not belong to this identity key".to_owned(),
        ));
    }
    Ok(node)
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    hub: &Hub,
    node: &NodeId,
    socket: &mut WebSocket,
    transport: Transport,
    replaced: &tokio::sync::Notify,
    mut switches: tokio::sync::mpsc::Receiver<(NodeId, Vec<u8>)>,
    observed: Option<IpAddr>,
) -> Result<(), String> {
    let mut out = Outbox::new(transport);
    let (mut sink, mut source) = socket.split();
    let mut changes = hub.subscribe();
    let mut releases = hub.subscribe_release();
    releases.mark_unchanged();
    send_desired(hub, node, &mut out).await?;
    // While live views are open the machine samples (design/hub.md section 5): asked at once when
    // the first opens or the session starts, then every few seconds
    let mut views = hub.views.watch();
    let mut renew = tokio::time::interval(crate::live::RENEW_EVERY);
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reassembler = Reassembler::default();
    let mut budget = Budget::new();
    let mut asked = Asked::default();
    let idle = tokio::time::sleep(IDLE);
    tokio::pin!(idle);
    loop {
        // What the Hub sends by itself waits until the connection has taken what came before
        let quiet = out.writing.is_none();
        if quiet && let Some(backup) = asked.backup.take() {
            out.push(Body::Backup(Backup {
                sha256: backup.sha256.to_vec(),
                data: backup.sealed.as_ref().clone(),
            }))?;
            continue;
        }
        let stalled = out.writing.map(|since| since + STALLED);
        let next = asked.program.as_ref().map(|s| {
            (
                s.file.clone(),
                s.offset,
                (s.size - s.offset).min(PART_BYTES),
            )
        });
        tokio::select! {
            message = source.next() => {
                let Some(message) = message else { return Ok(()) };
                match message.map_err(|e| e.to_string())? {
                    Message::Binary(ct) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE);
                        if !budget.take(tokio::time::Instant::now()) {
                            let refusal = Body::Error(ProtoError {
                                code: ErrorCode::RateLimited as i32,
                                message: "too many messages".to_owned(),
                                related_id: 0,
                            });
                            out.farewell(&mut sink, refusal).await;
                            return Err("the node sent too many messages".into());
                        }
                        let pt = out.transport.decrypt(&ct).map_err(|e| e.to_string())?;
                        if let Some(env) = reassembler.push(&pt).map_err(|e| e.to_string())?
                            && !handle(hub, node, &mut out, env, observed, &mut asked).await?
                        {
                            return Ok(());
                        }
                    }
                    Message::Close(_) => return Ok(()),
                    _ => {}
                }
            }
            written = out.write(&mut sink), if !quiet => written?,
            changed = changes.changed(), if quiet => {
                if changed.is_err() {
                    return Ok(());
                }
                send_desired(hub, node, &mut out).await?;
            }
            changed = releases.changed(), if quiet => {
                if changed.is_err() {
                    return Ok(());
                }
                send_release(hub, node, &mut out).await?;
            }
            Some((from, message)) = switches.recv(), if quiet => {
                out.push(Body::PathSwitch(PathSwitch {
                    node_id: from.to_string(),
                    message,
                }))?;
            }
            changed = views.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                renew.reset_immediately();
            }
            _ = renew.tick(), if quiet && *views.borrow() > 0 => {
                out.push(Body::SampleRequest(crate::live::LiveViews::request()))?;
            }
            // One part at a time, so whatever else there is to send goes between two of them
            part = next_part(next), if quiet && asked.program.is_some() => {
                let Some(s) = asked.program.as_mut() else { continue };
                match part {
                    Ok(data) => {
                        let offset = s.offset;
                        s.offset += data.len() as u64;
                        let body = Body::ProgramPart(ProgramPart {
                            version: s.version.clone(),
                            target: s.target.clone(),
                            offset,
                            size: s.size,
                            data,
                            minisig2: String::new(),
                        });
                        if s.offset >= s.size {
                            tracing::debug!(node_id = %node, version = %s.version, target = %s.target, "program sent");
                            asked.program = None;
                        }
                        out.push(body)?;
                    }
                    Err(e) => {
                        tracing::warn!(node_id = %node, error = %e, "reading the program being sent");
                        let request = s.request;
                        asked.program = None;
                        out.push(not_found(request))?;
                    }
                }
            }
            () = replaced.notified() => return Ok(()),
            () = &mut idle => return Err("no message within the keepalive window".into()),
            () = tokio::time::sleep_until(stalled.unwrap_or_else(tokio::time::Instant::now)),
                if stalled.is_some() =>
            {
                return Err("the connection takes nothing of what is sent".into());
            }
            () = hub.stopping() => {
                let reason = "the Hub is stopping";
                let goodbye = Body::Goodbye(Goodbye { reason: reason.to_owned() });
                out.farewell(&mut sink, goodbye).await;
                return Err(reason.into());
            }
        }
    }
}

/// Handles one message from a node; returns `false` on `Goodbye` and `Leave`.
async fn handle(
    hub: &Hub,
    node: &NodeId,
    out: &mut Outbox,
    env: Envelope,
    observed: Option<IpAddr>,
    asked: &mut Asked,
) -> Result<bool, String> {
    match env.body {
        Some(Body::Ping(_)) => {
            out.push(Body::Pong(Pong {
                server_time: Some(timestamp()),
            }))?;
        }
        Some(Body::StateAck(ack)) => {
            let result = |p: &nett_proto::v1::PartitionAck| match AckResult::try_from(p.result) {
                Ok(AckResult::Applied) => "applied",
                Ok(AckResult::Rejected) => "rejected",
                Ok(AckResult::Pending) => "pending",
                _ => "unknown",
            };
            // The reasons are the node's text: stored bounded (hard rule 13)
            let reason = |p: &nett_proto::v1::PartitionAck| -> String {
                p.reason.chars().take(MAX_REASON).collect()
            };
            for p in &ack.partitions {
                let detail = |what: String| {
                    let reason = reason(p);
                    if reason.is_empty() {
                        what
                    } else {
                        format!("{what}: {reason}")
                    }
                };
                if p.kind == PartitionKind::Mesh as i32 {
                    hub.db
                        .set_ack(
                            node.as_str(),
                            i64::try_from(ack.generation).unwrap_or(i64::MAX),
                            result(p),
                            &reason(p),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    hub.event(
                        node,
                        "config",
                        &detail(format!("generation {} {}", ack.generation, result(p))),
                    )
                    .await;
                } else if p.kind == PartitionKind::Release as i32 {
                    hub.db
                        .set_upgrade(node.as_str(), result(p), &reason(p))
                        .await
                        .map_err(|e| e.to_string())?;
                    // An answer that says nothing new is not an event
                    if result(p) != "applied" {
                        hub.event(node, "upgrade", &detail(result(p).to_owned()))
                            .await;
                    }
                }
            }
        }
        Some(Body::Inventory(inv)) => {
            hub.db
                .set_platform(node.as_str(), &inv.platform)
                .await
                .map_err(|e| e.to_string())?;
            // Only the first few addresses are taken: they are data supplied by the node (hard rule
            // 13)
            let reported: Vec<String> = inv.addresses.into_iter().take(MAX_ADDRESSES).collect();
            let addresses = learn(&reported, observed);
            let change = |l: &mut Learned| {
                l.ipv4 = addresses.ipv4;
                l.ipv6 = addresses.ipv6;
            };
            if let Err(e) = hub.learn(node, change, now()).await {
                tracing::warn!(node_id = %node, error = %e, "recording the public address");
            }
        }
        Some(Body::Leave(_)) => {
            hub.leave(node, now()).await.map_err(|e| e.to_string())?;
            return Ok(false);
        }
        // Passed to the open live views only (design/top.md section 6)
        Some(Body::LinkSample(sample)) => {
            if hub.views.watched()
                && let Some(name) = hub.machine_name(node).await
            {
                hub.views.sample(&name, node, sample);
            }
        }
        Some(Body::LinkReport(report)) => {
            // Only valid JSON is stored, with a size limit: it is data supplied by the node (hard
            // rule 13)
            if report.status.len() <= MAX_STATUS
                && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&report.status)
            {
                let at = now();
                hub.db
                    .set_status(node.as_str(), &value.to_string(), at)
                    .await
                    .map_err(|e| e.to_string())?;
                if hub.views.watched()
                    && let Some(name) = hub.machine_name(node).await
                {
                    hub.views.status(&name, node, at, &value);
                }
                // From the status the Hub learns the relay's certificate (design/mesh.md section 5.3),
                // the LAN addresses and the WireGuard port (section 6)
                let relay = value.get("relay").filter(|r| !r.is_null());
                let fingerprint = relay
                    .and_then(|r| r.get("fingerprint"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(|f| f.parse().ok());
                let mut lan: Vec<nett_mesh::lan::LanAddress> = value
                    .pointer("/node/lan")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|a| a.as_str()?.parse().ok())
                    .take(nett_mesh::lan::MAX_LAN_ADDRESSES)
                    .collect();
                lan.sort();
                lan.dedup();
                let listen_port = value
                    .pointer("/node/listen_port")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p != 0);
                // A mesh that has just started knows neither its relay's certificate, until nett-relay
                // asks it for its ports, nor its port, until its interface is up: what was learned
                // stays, or a restart could take those paths from the other members
                let change = |l: &mut Learned| {
                    if fingerprint.is_some() || relay.is_none() {
                        l.relay_fingerprint = fingerprint;
                    }
                    l.lan = lan;
                    l.listen_port = listen_port.or(l.listen_port);
                };
                if let Err(e) = hub.learn(node, change, now()).await {
                    tracing::warn!(node_id = %node, error = %e, "recording what the status tells");
                }
            }
        }
        // Opaque to the Hub: authenticated end to end by the two meshes (design/mesh.md section
        // 8.4); checked here only for size and that the pair is connected
        Some(Body::PathSwitch(p)) => {
            if let Ok(to) = p.node_id.parse::<NodeId>()
                && p.message.len() <= nett_mesh::coord::MAX_MESSAGE
                && !hub.path_switch(node, &to, p.message).await
            {
                tracing::debug!(node_id = %node, to = %to, "switch message not passed on");
            }
        }
        // The node keeps the Hub's latest encrypted backup (design/hub.md section 8.2): it gets the
        // backup when it does not hold it yet, and saying it holds it is recorded
        Some(Body::BackupFetch(fetch)) => match hub.backup().await {
            Ok(Some(backup)) if fetch.have == backup.sha256 => {
                hub.db
                    .set_backup_held(node.as_str(), &backup.sha256, now())
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(Some(backup)) => asked.backup = Some(backup),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "making a Hub backup"),
        },
        // The program of a release, from the Hub's copy (ADR 0025); a new fetch replaces the one
        // being sent
        Some(Body::ProgramFetch(fetch)) => {
            let held = hub
                .mirror
                .as_ref()
                .and_then(|m| m.get(&fetch.version, &fetch.target));
            let opened = match held {
                Some(held) => match tokio::fs::File::open(&held.path).await {
                    Ok(file) => Some((file.into_std().await, held)),
                    Err(e) => {
                        tracing::warn!(path = %held.path.display(), error = %e, "opening a program to send");
                        None
                    }
                },
                None => None,
            };
            match opened {
                Some((file, held)) => {
                    tracing::info!(node_id = %node, version = %fetch.version, target = %fetch.target, "sending the program of the release");
                    out.push(Body::ProgramPart(ProgramPart {
                        version: fetch.version.clone(),
                        target: fetch.target.clone(),
                        offset: 0,
                        size: held.size,
                        data: Vec::new(),
                        minisig2: held.minisig2.to_string(),
                    }))?;
                    asked.program = Some(Sending {
                        request: env.id,
                        version: fetch.version,
                        target: fetch.target,
                        file: Arc::new(file),
                        offset: 0,
                        size: held.size,
                    });
                }
                None => {
                    asked.program = None;
                    out.push(not_found(env.id))?;
                }
            }
        }
        Some(Body::Goodbye(_)) => return Ok(false),
        _ => {}
    }
    Ok(true)
}

/// Sends down this machine's current desired state: the mesh partition (JSON of the desired state
/// file) and the hub_endpoints partition.
async fn send_desired(hub: &Hub, node: &NodeId, out: &mut Outbox) -> Result<(), String> {
    let Some(site) = hub.site().await else {
        return Ok(());
    };
    let Some(mesh) = site.desired(node)? else {
        return Ok(());
    };
    let endpoints = serde_json::to_vec(&[&hub.url]).map_err(|e| e.to_string())?;
    let mut partitions = vec![
        Partition {
            kind: PartitionKind::Mesh as i32,
            content: mesh,
        },
        Partition {
            kind: PartitionKind::HubEndpoints as i32,
            content: endpoints,
        },
    ];
    if let Some(release) = hub.release_for(node).await {
        partitions.push(Partition {
            kind: PartitionKind::Release as i32,
            content: release.bytes.clone(),
        });
    }
    out.push(Body::DesiredState(DesiredState {
        generation: site.generation,
        base_generation: 0,
        partitions,
    }))
}

/// A new release manifest alone, as an increment on the current generation (protocol.md
/// section 6.1).
async fn send_release(hub: &Hub, node: &NodeId, out: &mut Outbox) -> Result<(), String> {
    let (Some(site), Some(release)) = (hub.site().await, hub.release_for(node).await) else {
        return Ok(());
    };
    out.push(Body::DesiredState(DesiredState {
        generation: site.generation,
        base_generation: site.generation,
        partitions: vec![Partition {
            kind: PartitionKind::Release as i32,
            content: release.bytes.clone(),
        }],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[test]
    fn hub_envelopes_include_whole_unix_seconds() {
        let before = now();
        let message = envelope(1, Body::Pong(Pong::default()));
        let stamp = message.sent_at.expect("Hub clock");
        assert_eq!(stamp.nanos, 0);
        assert!((before..=now()).contains(&stamp.seconds));
    }

    #[test]
    fn a_node_gets_a_burst_and_then_its_average_rate() {
        let mut budget = Budget::new();
        let start = budget.at;
        let burst = (0..1000).take_while(|_| budget.take(start)).count();
        assert_eq!(burst, MESSAGE_BURST as usize);
        // a second later, 50 more
        let later = start + std::time::Duration::from_secs(1);
        let refill = (0..1000).take_while(|_| budget.take(later)).count();
        assert_eq!(refill, MESSAGES_PER_SECOND as usize);
    }

    /// The two ends of a session's encryption: the Hub's and the node's.
    fn session() -> (Transport, Transport) {
        use nett_proto::noise::{Initiator, generate_key};
        let hub = generate_key().expect("key");
        let public = x25519_dalek::PublicKey::from(&hub).to_bytes();
        let mut node = Initiator::new(&generate_key().expect("key"), public).expect("initiator");
        let mut responder = Responder::new(&hub);
        responder
            .read_message(&node.write_message(&[]).expect("first message"))
            .expect("read");
        let (reply, hub) = responder.write_message(&[]).expect("second message");
        (hub, node.read_message(&reply).expect("read").1)
    }

    /// A connection that has room for `room` messages and flushes only what it took.
    #[derive(Default)]
    struct Line {
        room: usize,
        taken: Vec<Message>,
    }

    impl Sink<Message> for Line {
        type Error = axum::Error;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            if self.room > 0 {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), axum::Error> {
            self.room -= 1;
            self.taken.push(message);
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Writes as far as the line has room and drops the future there, as the session's loop does
    /// when a message arrives; says whether everything was written.
    fn write_some(out: &mut Outbox, line: &mut Line, room: usize) -> bool {
        line.room = room;
        match out.write(line).now_or_never() {
            Some(written) => {
                written.expect("written");
                true
            }
            None => false,
        }
    }

    #[tokio::test]
    async fn what_waits_for_a_node_arrives_whole_and_in_order() {
        let (hub, mut node) = session();
        let mut out = Outbox::new(hub);
        let mut line = Line::default();
        // The second one is larger than one message
        let bodies: Vec<Body> = [10, 3 * frame::MAX_ENVELOPE, 20]
            .into_iter()
            .map(|len| {
                Body::PathSwitch(PathSwitch {
                    node_id: "node_x".into(),
                    message: vec![7; len],
                })
            })
            .collect();
        for body in &bodies {
            out.push(body.clone()).expect("room");
        }
        let mut interrupted = 0;
        while !write_some(&mut out, &mut line, 1) {
            interrupted += 1;
        }
        assert!(interrupted > bodies.len(), "{interrupted}");
        assert!(out.writing.is_none());

        let mut reassembler = Reassembler::default();
        let mut got = Vec::new();
        for message in line.taken {
            let Message::Binary(ct) = message else {
                panic!("not binary")
            };
            let pt = node.decrypt(&ct).expect("in the order it was encrypted");
            got.extend(reassembler.push(&pt).expect("frame").and_then(|e| e.body));
        }
        assert!(got == bodies);
    }

    /// A node that asks and takes nothing cannot make the Hub hold answers without limit.
    #[tokio::test]
    async fn answers_wait_for_a_node_in_a_bounded_number() {
        let mut out = Outbox::new(session().0);
        for _ in 0..MAX_WAITING {
            out.push(Body::Pong(Pong::default())).expect("room");
        }
        assert!(out.push(Body::Pong(Pong::default())).is_err());
        assert_eq!(out.waiting.len(), MAX_WAITING);
    }

    /// What counts as stalled is a connection that takes nothing, not one that is slow: the time
    /// starts over with every message it takes, and not with one more that waits.
    #[tokio::test(start_paused = true)]
    async fn a_connection_stalls_only_while_it_takes_nothing() {
        let mut out = Outbox::new(session().0);
        let mut line = Line::default();
        let start = tokio::time::Instant::now();
        let minute = Duration::from_secs(60);
        assert_eq!(out.writing, None);
        out.push(Body::Pong(Pong::default())).expect("room");
        tokio::time::advance(minute).await;
        out.push(Body::Pong(Pong::default())).expect("room");
        assert!(!write_some(&mut out, &mut line, 0));
        assert_eq!(out.writing, Some(start));
        assert!(!write_some(&mut out, &mut line, 1));
        assert_eq!(out.writing, Some(start + minute));
        tokio::time::advance(minute).await;
        assert!(!write_some(&mut out, &mut line, 0));
        assert_eq!(out.writing, Some(start + minute));
        assert!(write_some(&mut out, &mut line, 2));
        assert_eq!(out.writing, None);
    }

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().expect("header"));
        }
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn the_observed_address_trusts_only_the_proxy_in_front() {
        let peer = |s: &str| Some(s.parse::<SocketAddr>().expect("addr"));
        // A local proxy: take the last entry it added
        assert_eq!(
            observed(
                peer("127.0.0.1:50000"),
                &headers(&["192.0.2.9, 198.51.100.7"])
            ),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(
            observed(
                peer("172.18.0.2:50000"),
                &headers(&["192.0.2.9", "198.51.100.7"])
            ),
            Some(ip("198.51.100.7"))
        );
        // A header written by a peer on the public internet does not count
        assert_eq!(
            observed(peer("203.0.113.5:50000"), &headers(&["192.0.2.9"])),
            Some(ip("203.0.113.5"))
        );
        // No proxy (lab topology, LAN): the peer itself
        assert_eq!(
            observed(peer("10.0.0.2:50000"), &headers(&[])),
            Some(ip("10.0.0.2"))
        );
        assert_eq!(observed(None, &headers(&["192.0.2.9"])), None);
    }

    /// The address the Hub sees is measured from outside and comes first; a machine's own report is
    /// its socket's address, which a proxy app's tunnel on the machine can hold (design/hub.md
    /// section 5).
    #[test]
    fn the_address_the_hub_sees_comes_before_the_machines_report() {
        let one = |l: Learned| l.ipv4.map(|i| (i.ip.to_string(), i.from));
        // Most VPSes: the network interface has the public address the Hub sees
        assert_eq!(
            one(learn(&["1.2.3.4".into()], Some(ip("1.2.3.4")))),
            Some(("1.2.3.4".into(), AddressSource::Hub))
        );
        // A cloud host with 1:1 NAT: the interface has a private address
        assert_eq!(
            one(learn(&["172.16.0.5".into()], Some(ip("1.2.3.7")))),
            Some(("1.2.3.7".into(), AddressSource::Hub))
        );
        // A proxy app's tunnel holds the machine's route to the Hub (198.18.0.0/15, benchmarking),
        // or another global address stands between: what the Hub sees counts
        for tunnel in ["198.18.0.1", "1.2.3.9"] {
            assert_eq!(
                one(learn(&[tunnel.into()], Some(ip("1.2.3.7")))),
                Some(("1.2.3.7".into(), AddressSource::Hub)),
                "{tunnel}"
            );
        }
        // The Hub sees the machine from the same network: the machine's global address
        assert_eq!(
            one(learn(&["1.2.3.4".into()], Some(ip("10.0.0.2")))),
            Some(("1.2.3.4".into(), AddressSource::Machine))
        );
        // Neither is global (a lab, a LAN): the address the Hub sees
        assert_eq!(
            one(learn(&["198.18.0.1".into()], Some(ip("10.0.0.2")))),
            Some(("10.0.0.2".into(), AddressSource::Hub))
        );
        // Loopback (a member on the Hub host connecting through the local machine): unknown
        assert_eq!(
            learn(&["127.0.0.1".into()], Some(ip("127.0.0.1"))),
            Learned::default()
        );
        // The two address families are taken separately
        let both = learn(&["2400::5".into()], Some(ip("1.2.3.7")));
        assert_eq!(both.ipv4.map(|i| i.from), Some(AddressSource::Hub));
        assert_eq!(
            both.ipv6.map(|i| (i.ip.to_string(), i.from)),
            Some(("2400::5".into(), AddressSource::Machine))
        );
        assert_eq!(
            learn(&["fd00::5".into(), "not an address".into()], None),
            Learned::default()
        );
    }

    /// Global addresses follow the IANA special-purpose address registries, row by row, with
    /// multicast, whose registry is separate.
    #[test]
    fn global_addresses_follow_the_special_purpose_registries() {
        let not_global = [
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.88.0.3",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.5",
            "192.0.0.1",
            "192.0.0.170",
            "192.0.2.5",
            "192.88.99.2",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.7",
            "203.0.113.5",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:1.2.3.4",
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::5",
            "2002::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd59::1",
            "fe80::1",
            "ff02::1",
        ];
        for a in not_global {
            assert!(!is_global(ip(a)), "{a}");
        }
        let global = [
            "1.2.3.4",
            "192.0.0.9",
            "192.0.0.10",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.254",
            "64:ff9b::102:304",
            "2001:1::1",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:30::1",
            "2400::5",
            "2620:4f:8000::1",
        ];
        for a in global {
            assert!(is_global(ip(a)), "{a}");
        }
    }
}
