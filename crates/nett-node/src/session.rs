//! The nett-node main loop (design/hub.md section 5, design/protocol.md sections 6, 8): connects to
//! the Hub, and when it receives the desired state writes it as the mesh's desired state file, has
//! the mesh in the same process read it again, and reports the result to the Hub as `StateAck`;
//! periodically reads the mesh's status and reports it when it changes; after a disconnect it
//! reconnects with exponential backoff. The mesh keeps working while
//! the Hub is away (hard rule 8); this loop only delivers and reports.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt as _, StreamExt as _};
use nett_core::file::read_bounded;
use nett_mesh::config::{DesiredMeshDoc, MAX_DESIRED_BYTES};
use nett_mesh::status::{PeerState, ReloadOutcome, StatusDoc, StatusSource};
use nett_proto::api::CONNECT_PATH;
use nett_proto::frame::{self, Reassembler};
use nett_proto::noise::{Initiator, MAX_MESSAGE, Transport};
use nett_proto::v1::envelope::Body;
use nett_proto::v1::{
    AckResult, BackupFetch, DesiredState, Envelope, ErrorCode, Hello, Inventory, Leave, LinkReport,
    LinkSample, PartitionAck, PartitionKind, PathSwitch, PeerSample, Ping, ProgramFetch,
    SampleRequest, StateAck,
};
use nett_trust::release::Version;
use prost::Message as _;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use x25519_dalek::StaticSecret;

use crate::config::HubConfig;
use crate::tls::hub_connector;
use crate::upgrade::{Plan, Upgrader};
use crate::url::HubUrl;

/// Interval for reading the mesh's local status once (design/hub.md section 5).
pub const STATUS_EVERY: Duration = Duration::from_secs(15);
/// The longest the Hub goes without this machine's whole status: a report goes when the status
/// changes, and the counts and measurements `nett site status` shows are at most this old
/// (design/hub.md section 5).
pub const REPORT_AT_LEAST_EVERY: Duration = Duration::from_secs(600);
/// What a `SampleRequest` may ask, whatever the Hub sends (design/hub.md section 5).
const SAMPLE_EVERY_MIN: Duration = Duration::from_secs(1);
const SAMPLE_EVERY_MAX: Duration = Duration::from_secs(10);
const SAMPLE_FOR_MAX: Duration = Duration::from_secs(60);
/// Keepalive (protocol.md section 8): one Ping every 25 seconds; 3 consecutive missed replies count
/// as a disconnect.
const PING_EVERY: Duration = Duration::from_secs(25);
/// How often the node asks for the Hub's latest backup (design/hub.md section 8.2).
const BACKUP_EVERY: Duration = Duration::from_secs(6 * 3600);
/// The Hub backup this machine keeps, next to the desired state.
pub const BACKUP_FILE: &str = "hub-backup.enc";
const MISSED_PINGS: u32 = 3;
/// How long one message may wait for the connection to take it. What a node sends is small and fits
/// the socket's buffer, so one that waits this long has found a line as dead as missed replies do.
const SEND_TIMEOUT: Duration = PING_EVERY.saturating_mul(MISSED_PINGS);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper limit on waiting for the first desired state at enrollment.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(20);
/// Reconnect backoff: starts at 1 second, capped at 60 seconds, with random jitter.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("{0}")]
    Connect(String),
    #[error("the Hub refused this machine ({code:?}): {message}")]
    Refused { code: ErrorCode, message: String },
    #[error("the connection to the Hub broke: {0}")]
    Broken(String),
}

/// The nett-node on one machine.
pub struct Node {
    pub config: HubConfig,
    pub identity: StaticSecret,
    /// The desired state file the mesh reads.
    pub desired: PathBuf,
    /// The mesh in the same process (ADR 0013).
    pub mesh: Arc<dyn StatusSource + Sync>,
    /// Installs new releases (design/release.md section 7); `None` where this machine does not
    /// upgrade itself.
    pub upgrader: Option<Arc<Upgrader>>,
    /// How the upgrade fetches the program from whichever session is connected (ADR 0025).
    pub link: Arc<crate::fetch::HubLink>,
    /// Starts and stops the relay with the desired state (design/hub.md section 5); `None` where
    /// nett did not install the services. Holds what was last set up.
    pub services: Option<std::sync::Mutex<Option<crate::services::Wants>>>,
}

/// Why [`run`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Shutdown,
    /// A new version is installed: exit so that the service manager starts it.
    Upgraded,
}

/// The upgrade running, which outlives connections (design/release.md section 7).
pub struct Running {
    /// The generation of the release partition it answers.
    generation: u64,
    version: Version,
    task: tokio::task::JoinHandle<Result<(), String>>,
    /// Reported to the Hub as it changes.
    progress: tokio::sync::watch::Receiver<crate::upgrade::Progress>,
}

type Upgrading = Option<Running>;

/// What happened to the running upgrade.
enum UpgradeEvent {
    Done(u64, Result<Result<(), String>, tokio::task::JoinError>),
    Progress(u64, crate::upgrade::Progress),
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// Runs until `shutdown` completes or a new version is installed.
pub async fn run(node: Node, shutdown: impl Future<Output = ()>) -> Exit {
    tokio::pin!(shutdown);
    if let Some(upgrader) = node.upgrader.clone() {
        // A new version that keeps running counts as working even while the Hub is away
        tokio::spawn(async move {
            tokio::time::sleep(crate::upgrade_state::SETTLED).await;
            upgrader.settled();
        });
    }
    let mut upgrading: Upgrading = None;
    let mut backoff = Backoff::new();
    let coordination = crate::coord::Coordination::start(Arc::clone(&node.mesh));
    loop {
        let started = tokio::time::Instant::now();
        let result = tokio::select! {
            r = node.session(&mut upgrading, &coordination) => r,
            () = &mut shutdown => return Exit::Shutdown,
        };
        match &result {
            Ok(Exit::Upgraded) => return Exit::Upgraded,
            Ok(Exit::Shutdown) => {}
            Err(SessionError::Refused { code, message }) => {
                tracing::error!(?code, %message, "the Hub refused this machine");
            }
            Err(e) => tracing::warn!(error = %e, "Hub connection"),
        }
        let wait = backoff.after(&result, started.elapsed());
        // An upgrade keeps going while the connection is down
        let finished = async {
            match upgrading.as_mut() {
                Some(running) => (&mut running.task).await.ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep(jitter(wait)) => {}
            done = finished => {
                upgrading = None;
                if done == Some(Ok(())) {
                    return Exit::Upgraded;
                }
            }
            () = &mut shutdown => return Exit::Shutdown,
        }
    }
}

/// The wait before connecting to the Hub again (protocol.md section 8).
struct Backoff {
    next: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self { next: BACKOFF_MIN }
    }

    /// The wait after a session that ended this way and `lasted` this long: it doubles while
    /// connecting fails, a refused machine waits the longest, and it starts over when the Hub said
    /// goodbye or a session outlasted the longest wait. A session that keeps breaking sooner, such
    /// as two machines with one identity replacing each other at the Hub, keeps doubling.
    fn after(&mut self, ended: &Result<Exit, SessionError>, lasted: Duration) -> Duration {
        let wait = match ended {
            Ok(_) => BACKOFF_MIN,
            Err(SessionError::Broken(_)) if lasted > BACKOFF_MAX => BACKOFF_MIN,
            Err(SessionError::Refused { .. }) => BACKOFF_MAX,
            Err(SessionError::Connect(_) | SessionError::Broken(_)) => self.next,
        };
        self.next = (wait * 2).min(BACKOFF_MAX);
        wait
    }
}

fn jitter(d: Duration) -> Duration {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut b = [0u8; 1];
    SystemRandom::new().fill(&mut b).ok();
    d + d * u32::from(b[0]) / 512
}

fn envelope(id: u64, body: Body) -> Envelope {
    Envelope {
        id,
        reply_to: 0,
        sent_at: None,
        body: Some(body),
    }
}

/// An outgoing message: numbering, fragment stream and Noise encryption.
struct Outbox {
    transport: Transport,
    next_id: u64,
    next_stream: u64,
}

impl Outbox {
    async fn send<S>(&mut self, ws: &mut S, body: Body) -> Result<(), SessionError>
    where
        S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    {
        self.next_id += 1;
        self.next_stream += 1;
        let env = envelope(self.next_id, body);
        let broken = |e: &dyn std::fmt::Display| SessionError::Broken(e.to_string());
        for message in
            frame::encode(&env, &mut self.next_id, self.next_stream).map_err(|e| broken(&e))?
        {
            let ct = self.transport.encrypt(&message).map_err(|e| broken(&e))?;
            tokio::time::timeout(SEND_TIMEOUT, ws.send(Message::Binary(ct.into())))
                .await
                .map_err(|_| broken(&"the connection takes nothing of what is sent"))?
                .map_err(|e| broken(&e))?;
        }
        Ok(())
    }
}

/// Connects to the Hub: TCP, TLS (verified by certificate or pinned fingerprint, hard rule 11),
/// WebSocket, then a Noise IK handshake with the identity key. At enrollment `admission_proof` is
/// the JSON of the admission proof (design/hub.md section 6), and is empty otherwise. Returns this
/// machine's own address: from it the Hub learns the public address of a `public` machine (section
/// 5).
async fn connect(
    config: &HubConfig,
    identity: &StaticSecret,
    admission_proof: Vec<u8>,
) -> Result<(Ws, Transport, Option<std::net::SocketAddr>), SessionError> {
    let fail = |e: &dyn std::fmt::Display| SessionError::Connect(format!("{}: {e}", config.url));
    let url = HubUrl::parse(&config.url).map_err(SessionError::Connect)?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(url.authority()))
        .await
        .map_err(|_| fail(&"connecting timed out"))?
        .map_err(|e| fail(&e))?;
    tcp.set_nodelay(true).ok();
    let local = tcp.local_addr().ok();
    let server = url.server_name().map_err(SessionError::Connect)?;
    let tls = tokio::time::timeout(
        CONNECT_TIMEOUT,
        hub_connector(config.tls_fingerprint.map(|f| f.0))
            .map_err(|e| fail(&e))?
            .connect(server, tcp),
    )
    .await
    .map_err(|_| fail(&"TLS handshake timed out"))?
    .map_err(|e| fail(&e))?;
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let target = format!("wss://{}{CONNECT_PATH}", url.authority());
    let (mut ws, _) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::client_async_with_config(target, tls, Some(ws_config)),
    )
    .await
    .map_err(|_| fail(&"WebSocket handshake timed out"))?
    .map_err(|e| fail(&e))?;

    let mut initiator = Initiator::new(identity, config.hub_key.0).map_err(|e| fail(&e))?;
    let boot = boot_id();
    let hello = envelope(
        1,
        Body::Hello(Hello {
            protocol_versions: vec![nett_proto::PROTOCOL_VERSION.to_owned()],
            node_version: env!("CARGO_PKG_VERSION").to_owned(),
            node_id: config.node_id.clone(),
            boot_id: boot.to_vec(),
            applied_generation: 0,
            admission_proof,
        }),
    );
    let m1 = initiator
        .write_message(&hello.encode_to_vec())
        .map_err(|e| fail(&e))?;
    ws.send(Message::Binary(m1.into()))
        .await
        .map_err(|e| fail(&e))?;
    let m2 = loop {
        match tokio::time::timeout(CONNECT_TIMEOUT, ws.next())
            .await
            .map_err(|_| fail(&"no handshake reply"))?
        {
            Some(Ok(Message::Binary(m))) => break m,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(_)) | None => {
                return Err(fail(&"the Hub closed the connection during the handshake"));
            }
            Some(Err(e)) => return Err(fail(&e)),
        }
    };
    let (payload, transport) = initiator.read_message(&m2).map_err(|e| {
        fail(&format!(
            "handshake: {e}; is the Hub key in hub.json right?"
        ))
    })?;
    match Envelope::decode(payload.as_slice()).map(|e| e.body) {
        Ok(Some(Body::Welcome(_))) => Ok((ws, transport, local)),
        Ok(Some(Body::Error(e))) => Err(SessionError::Refused {
            code: ErrorCode::try_from(e.code).unwrap_or(ErrorCode::Unspecified),
            message: e.message,
        }),
        _ => Err(fail(&"the Hub's handshake reply is not a Welcome")),
    }
}

/// The first message after connecting: version, platform and this machine's own address.
fn inventory(local: Option<std::net::SocketAddr>) -> Body {
    Body::Inventory(Inventory {
        nett_version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        addresses: local.map(|a| a.ip().to_string()).into_iter().collect(),
    })
}

/// When this machine's status goes to the Hub (design/hub.md section 5): when it changes, judged
/// without the values that move on their own, and at least every [`REPORT_AT_LEAST_EVERY`]. The
/// counts and measurements change at every reading, so comparing them would send the whole status
/// each time.
#[derive(Default)]
struct Reports {
    /// What the last report said, without its measurements, and when it went.
    last: Option<(StatusDoc, tokio::time::Instant)>,
}

impl Reports {
    /// Whether `doc` is to be reported now; when it is, it counts as reported.
    fn due(&mut self, doc: &StatusDoc, now: tokio::time::Instant) -> bool {
        let significant = doc.without_measurements();
        let due = self.last.as_ref().is_none_or(|(last, at)| {
            *last != significant || now.duration_since(*at) >= REPORT_AT_LEAST_EVERY
        });
        if due {
            self.last = Some((significant, now));
        }
        due
    }
}

fn link_report(doc: &StatusDoc) -> Body {
    Body::LinkReport(LinkReport {
        status: serde_json::to_vec(doc).unwrap_or_default(),
    })
}

/// A `SampleRequest` in force: samples every `every` until `until`.
struct Sampling {
    every: Duration,
    until: tokio::time::Instant,
    tick: tokio::time::Interval,
}

impl Sampling {
    /// The sampling after `request`, held to [`SAMPLE_EVERY_MIN`]-[`SAMPLE_EVERY_MAX`] and at most
    /// [`SAMPLE_FOR_MAX`] whatever the Hub asks; a request for no time ends it. A request at the
    /// same pace only moves the end, so renewals do not add samples.
    fn requested(
        current: Option<Self>,
        request: &SampleRequest,
        now: tokio::time::Instant,
    ) -> Option<Self> {
        let every = Duration::from_millis(request.every_ms.into())
            .clamp(SAMPLE_EVERY_MIN, SAMPLE_EVERY_MAX);
        let lasts = Duration::from_millis(request.for_ms.into()).min(SAMPLE_FOR_MAX);
        if lasts.is_zero() {
            return None;
        }
        let until = now + lasts;
        match current {
            Some(mut s) if s.every == every => {
                s.until = until;
                Some(s)
            }
            _ => {
                let mut tick = tokio::time::interval(every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                Some(Self { every, until, tick })
            }
        }
    }
}

/// The next sample time while sampling; never otherwise.
async fn next_sample(sampling: &mut Option<Sampling>) {
    match sampling {
        Some(s) => {
            s.tick.tick().await;
        }
        None => std::future::pending().await,
    }
}

/// Each linked peer's counts and measurements, with the time since the session began on the
/// monotonic clock (design/top.md section 6).
fn sample(doc: &StatusDoc, at: Duration) -> LinkSample {
    LinkSample {
        at_ms: u64::try_from(at.as_millis()).unwrap_or(u64::MAX),
        peers: doc
            .peers
            .iter()
            .filter(|p| p.state != PeerState::NoPath)
            .map(|p| PeerSample {
                node_id: p.id.to_string(),
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
                rtt_ms: p.rtt_ms,
                loss: p.loss,
                jitter_ms: p.jitter_ms,
            })
            .collect(),
    }
}

/// Waits for the next message from the Hub, until `deadline`.
async fn next_envelope(
    ws: &mut Ws,
    out: &mut Outbox,
    reassembler: &mut Reassembler,
    deadline: tokio::time::Instant,
) -> Result<Option<Envelope>, SessionError> {
    loop {
        let message = match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return Ok(None),
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => return Err(SessionError::Broken(e.to_string())),
            Ok(None) => return Err(SessionError::Broken("the Hub closed the connection".into())),
        };
        match message {
            Message::Binary(ct) => {
                let pt = out
                    .transport
                    .decrypt(&ct)
                    .map_err(|e| SessionError::Broken(e.to_string()))?;
                if let Some(env) = reassembler
                    .push(&pt)
                    .map_err(|e| SessionError::Broken(e.to_string()))?
                {
                    return Ok(Some(env));
                }
            }
            Message::Close(_) => {
                return Err(SessionError::Broken("the Hub closed the connection".into()));
            }
            _ => {}
        }
    }
}

/// The connection used for enrollment (design/hub.md section 6): `Hello` carries the admission
/// proof, and it returns the mesh partition of the first desired state sent by the Hub. Checking it
/// is the job of `join::enroll`.
pub async fn enroll(
    config: &HubConfig,
    identity: &StaticSecret,
    admission_proof: Vec<u8>,
) -> Result<Vec<u8>, SessionError> {
    let (mut ws, transport, local) = connect(config, identity, admission_proof).await?;
    let mut out = Outbox {
        transport,
        next_id: 1,
        next_stream: 0,
    };
    out.send(&mut ws, inventory(local)).await?;
    let mut reassembler = Reassembler::default();
    let deadline = tokio::time::Instant::now() + ENROLL_TIMEOUT;
    while let Some(env) = next_envelope(&mut ws, &mut out, &mut reassembler, deadline).await? {
        match env.body {
            Some(Body::DesiredState(desired)) => {
                let mesh = desired
                    .partitions
                    .into_iter()
                    .find(|p| p.kind == PartitionKind::Mesh as i32)
                    .map(|p| p.content);
                ws.close(None).await.ok();
                return mesh.ok_or_else(|| {
                    SessionError::Broken("the Hub sent no desired state for this machine".into())
                });
            }
            Some(Body::Error(e)) => {
                return Err(SessionError::Refused {
                    code: ErrorCode::try_from(e.code).unwrap_or(ErrorCode::Unspecified),
                    message: e.message,
                });
            }
            _ => {}
        }
    }
    Err(SessionError::Broken(
        "the Hub sent no desired state in time".into(),
    ))
}

/// Tells the Hub this machine is leaving (`nett leave`, auth.md section 8.3), and waits for the Hub
/// to finish and close the connection.
pub async fn leave(config: &HubConfig, identity: &StaticSecret) -> Result<(), SessionError> {
    let (mut ws, transport, _) = connect(config, identity, Vec::new()).await?;
    let mut out = Outbox {
        transport,
        next_id: 1,
        next_stream: 0,
    };
    out.send(&mut ws, Body::Leave(Leave {})).await?;
    let mut reassembler = Reassembler::default();
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    // The Hub closes the connection after recording the departure; desired state it sends before
    // that can be ignored
    loop {
        match next_envelope(&mut ws, &mut out, &mut reassembler, deadline).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(SessionError::Broken(
                    "the Hub did not confirm in time".into(),
                ));
            }
            Err(SessionError::Broken(_)) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

impl Node {
    /// One connection, until it ends. `upgrading` outlives the connection; `coordination` passes switch
    /// messages between the mesh and the Hub (design/mesh.md section 8.4).
    pub async fn session(
        &self,
        upgrading: &mut Upgrading,
        coordination: &crate::coord::Coordination,
    ) -> Result<Exit, SessionError> {
        let (mut ws, transport, local) = connect(&self.config, &self.identity, Vec::new()).await?;
        tracing::info!(url = %self.config.url, "connected to the Hub");
        // The mesh may relay switch messages through the Hub while this session lasts
        let _hub_up = HubUp::new(&coordination.hub);
        let mut from_mesh = coordination.from_mesh.lock().await;
        // Messages from before this session are stale: their rounds have passed
        while from_mesh.try_recv().is_ok() {}
        let mut fetches = self.link.pending.lock().await;
        let mut fetch: Option<crate::fetch::FetchRequest> = None;
        if let Some(upgrader) = &self.upgrader {
            upgrader.settled();
        }
        let mut out = Outbox {
            transport,
            next_id: 1,
            next_stream: 0,
        };
        out.send(&mut ws, inventory(local)).await?;
        let mut backups = tokio::time::interval(BACKUP_EVERY);
        backups.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut reassembler = Reassembler::default();
        let mut ping = tokio::time::interval(PING_EVERY);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut status = tokio::time::interval(STATUS_EVERY);
        status.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut missed = 0u32;
        let mut reports = Reports::default();
        let mut sampling: Option<Sampling> = None;
        let started = tokio::time::Instant::now();
        // A generation whose file is written but for which the mesh has not yet given a
        // result: ask it to read again when reading status
        let mut pending: Option<u64> = None;
        loop {
            let event = async {
                match upgrading.as_mut() {
                    Some(running) => tokio::select! {
                        biased;
                        done = &mut running.task => UpgradeEvent::Done(running.generation, done),
                        Ok(()) = running.progress.changed() => UpgradeEvent::Progress(
                            running.generation,
                            running.progress.borrow_and_update().clone(),
                        ),
                    },
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                event = event => {
                    let (generation, done) = match event {
                        UpgradeEvent::Done(generation, done) => (generation, done),
                        UpgradeEvent::Progress(generation, progress) => {
                            let reason = match progress {
                                crate::upgrade::Progress::Waiting(reason) => reason,
                                crate::upgrade::Progress::Installing => "installing".to_owned(),
                                crate::upgrade::Progress::Fetching => continue,
                            };
                            let ack = StateAck {
                                generation,
                                partitions: vec![PartitionAck {
                                    kind: PartitionKind::Release as i32,
                                    result: AckResult::Pending as i32,
                                    reason,
                                }],
                            };
                            out.send(&mut ws, Body::StateAck(ack)).await?;
                            continue;
                        }
                    };
                    *upgrading = None;
                    match done {
                        Ok(Ok(())) => return Ok(Exit::Upgraded),
                        Ok(Err(reason)) => {
                            let ack = StateAck {
                                generation,
                                partitions: vec![PartitionAck {
                                    kind: PartitionKind::Release as i32,
                                    result: AckResult::Rejected as i32,
                                    reason,
                                }],
                            };
                            out.send(&mut ws, Body::StateAck(ack)).await?;
                        }
                        Err(e) => tracing::error!(error = %e, "the upgrade task failed"),
                    }
                }
                message = ws.next() => {
                    let message = match message {
                        Some(Ok(m)) => m,
                        Some(Err(e)) => return Err(SessionError::Broken(e.to_string())),
                        None => return Err(SessionError::Broken("the Hub closed the connection".into())),
                    };
                    let Message::Binary(ct) = message else {
                        if matches!(message, Message::Close(_)) {
                            return Err(SessionError::Broken("the Hub closed the connection".into()));
                        }
                        continue;
                    };
                    missed = 0;
                    let pt = out.transport.decrypt(&ct).map_err(|e| SessionError::Broken(e.to_string()))?;
                    let Some(env) = reassembler.push(&pt).map_err(|e| SessionError::Broken(e.to_string()))? else {
                        continue;
                    };
                    match env.body {
                        Some(Body::DesiredState(desired)) => {
                            let ack = self.apply(desired, upgrading).await;
                            pending = is_pending(&ack).then_some(ack.generation);
                            out.send(&mut ws, Body::StateAck(ack)).await?;
                            // Report status immediately after applying
                            status.reset_immediately();
                        }
                        Some(Body::ProgramPart(part)) => {
                            if let Some(request) = fetch.as_ref()
                                && request.version == part.version
                                && request.target == part.target
                            {
                                let done = part.offset + part.data.len() as u64 >= part.size;
                                if !part.minisig2.is_empty() {
                                    // A closed channel shows when the data is handed over
                                    let _ = request.parts.send(crate::fetch::Part::Signature(part.minisig2)).await;
                                }
                                let handed = request.parts.send(crate::fetch::Part::Data {
                                    offset: part.offset,
                                    size: part.size,
                                    data: part.data,
                                }).await;
                                if done || handed.is_err() {
                                    fetch = None;
                                }
                            }
                        }
                        // The answer to ProgramFetch when the Hub does not hold the program; it does
                        // not end the session
                        Some(Body::Error(e)) if e.code == ErrorCode::NotFound as i32 => {
                            if let Some(request) = fetch.take() {
                                let _ = request.parts.send(crate::fetch::Part::NotFound).await;
                            }
                        }
                        Some(Body::Error(e)) => {
                            return Err(SessionError::Refused {
                                code: ErrorCode::try_from(e.code).unwrap_or(ErrorCode::Unspecified),
                                message: e.message,
                            });
                        }
                        Some(Body::Goodbye(g)) => {
                            tracing::info!(reason = %g.reason, "the Hub closed the session");
                            return Ok(Exit::Shutdown);
                        }
                        Some(Body::SampleRequest(request)) => {
                            sampling = Sampling::requested(sampling.take(), &request, tokio::time::Instant::now());
                        }
                        Some(Body::Backup(backup)) => {
                            if let Some(have) = self.keep_backup(&backup) {
                                // Tells the Hub this machine holds it now
                                out.send(&mut ws, Body::BackupFetch(BackupFetch { have })).await?;
                            }
                        }
                        // From another member's mesh: checked and handed over as data; only the mesh
                        // process can authenticate it (hard rule 13)
                        Some(Body::PathSwitch(p)) => {
                            if let Ok(peer) = p.node_id.parse()
                                && p.message.len() <= nett_mesh::coord::MAX_MESSAGE
                            {
                                let _ = coordination.to_mesh.try_send(nett_mesh::coord::PathSwitchLine {
                                    peer,
                                    message: p.message,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                _ = backups.tick() => {
                    out.send(&mut ws, Body::BackupFetch(BackupFetch { have: self.backup_held() })).await?;
                }
                // The upgrade asks for the program from the Hub (ADR 0025); one that gave up
                // waiting is not asked for
                Some(request) = fetches.recv() => {
                    if !request.parts.is_closed() {
                        out.send(&mut ws, Body::ProgramFetch(ProgramFetch {
                            version: request.version.clone(),
                            target: request.target.clone(),
                        })).await?;
                        fetch = Some(request);
                    }
                }
                Some(p) = from_mesh.recv() => {
                    out.send(&mut ws, Body::PathSwitch(PathSwitch {
                        node_id: p.peer.to_string(),
                        message: p.message,
                    })).await?;
                }
                _ = ping.tick() => {
                    if missed >= MISSED_PINGS {
                        return Err(SessionError::Broken("no answer from the Hub".into()));
                    }
                    missed += 1;
                    out.send(&mut ws, Body::Ping(Ping {})).await?;
                }
                _ = status.tick() => {
                    if let Some(generation) = pending {
                        let (result, reason) = self.reload().await;
                        if result != AckResult::Pending {
                            pending = None;
                            let ack = StateAck {
                                generation,
                                partitions: vec![PartitionAck {
                                    kind: PartitionKind::Mesh as i32,
                                    result: result as i32,
                                    reason,
                                }],
                            };
                            out.send(&mut ws, Body::StateAck(ack)).await?;
                        }
                    }
                    if let Some(doc) = self.read_status().await
                        && reports.due(&doc, tokio::time::Instant::now())
                    {
                        out.send(&mut ws, link_report(&doc)).await?;
                    }
                }
                // While a live view is open (design/hub.md section 5): a sample each time, and a
                // report as soon as the status changes
                () = next_sample(&mut sampling) => {
                    let now = tokio::time::Instant::now();
                    if sampling.as_ref().is_none_or(|s| now >= s.until) {
                        sampling = None;
                        continue;
                    }
                    if let Some(doc) = self.read_status().await {
                        out.send(&mut ws, Body::LinkSample(sample(&doc, now - started))).await?;
                        if reports.due(&doc, now) {
                            out.send(&mut ws, link_report(&doc)).await?;
                        }
                    }
                }
            }
        }
    }

    /// The SHA-256 of the Hub backup this machine holds; empty when it has none.
    fn backup_held(&self) -> Vec<u8> {
        let path = self.backup_path();
        match read_bounded(&path, nett_trust::MAX_BACKUP_BYTES as u64) {
            Ok(Some(bytes)) => ring::digest::digest(&ring::digest::SHA256, &bytes)
                .as_ref()
                .to_vec(),
            _ => Vec::new(),
        }
    }

    /// Keeps the Hub's backup next to the desired state (`0600`, design/hub.md section 8.2). It is
    /// opaque here: only the site's backup key opens it. Returns its hash once written.
    fn keep_backup(&self, backup: &nett_proto::v1::Backup) -> Option<Vec<u8>> {
        let digest = ring::digest::digest(&ring::digest::SHA256, &backup.data);
        if backup.data.len() as u64 > nett_trust::MAX_BACKUP_BYTES as u64
            || digest.as_ref() != backup.sha256
        {
            tracing::warn!("the Hub sent a backup that does not match its hash or is too large");
            return None;
        }
        match nett_core::file::write_private(&self.backup_path(), &backup.data) {
            Ok(()) => {
                tracing::info!(bytes = backup.data.len(), "Hub backup kept");
                Some(backup.sha256.clone())
            }
            Err(e) => {
                tracing::warn!(error = %e, "keeping the Hub backup");
                None
            }
        }
    }

    fn backup_path(&self) -> std::path::PathBuf {
        self.desired.with_file_name(BACKUP_FILE)
    }

    async fn read_status(&self) -> Option<StatusDoc> {
        let mesh = Arc::clone(&self.mesh);
        tokio::task::spawn_blocking(move || mesh.snapshot())
            .await
            .ok()?
    }

    /// Applies a desired state and acknowledges it per partition (protocol.md section 6.2).
    async fn apply(&self, desired: DesiredState, upgrading: &mut Upgrading) -> StateAck {
        let mut partitions = Vec::new();
        for p in desired.partitions {
            let (result, reason) = match PartitionKind::try_from(p.kind) {
                Ok(PartitionKind::Mesh) => self.apply_mesh(&p.content).await,
                // Nothing to do when there is only one Hub address (design/hub.md section 5)
                Ok(PartitionKind::HubEndpoints) => (AckResult::Applied, String::new()),
                Ok(PartitionKind::Release) => {
                    self.apply_release(&p.content, desired.generation, upgrading)
                }
                _ => (
                    AckResult::Rejected,
                    "this node does not know this partition".to_owned(),
                ),
            };
            partitions.push(PartitionAck {
                kind: p.kind,
                result: result as i32,
                reason,
            });
        }
        StateAck {
            generation: desired.generation,
            partitions,
        }
    }

    /// The release manifest (design/release.md section 7): nothing to do, a known failure, or an
    /// upgrade started in the background and acknowledged as pending.
    fn apply_release(
        &self,
        manifest: &[u8],
        generation: u64,
        upgrading: &mut Upgrading,
    ) -> (AckResult, String) {
        let Some(upgrader) = &self.upgrader else {
            return release_without_upgrader(manifest);
        };
        match upgrader.plan(manifest) {
            Err(e) => (AckResult::Rejected, e),
            Ok(Plan::Current) => (AckResult::Applied, String::new()),
            Ok(Plan::NoProgram) => (
                AckResult::Rejected,
                format!("the release has no program for {}", upgrader.target),
            ),
            Ok(Plan::Failed(reason)) => (AckResult::Rejected, reason),
            Ok(Plan::Upgrade { version, program }) => {
                // A newer release replaces an upgrade still fetching its program; one that is installing
                // finishes, and the new program then upgrades to the newer release
                if let Some(running) = upgrading.as_ref()
                    && running.version != version
                    && *running.progress.borrow() != crate::upgrade::Progress::Installing
                {
                    running.task.abort();
                    *upgrading = None;
                }
                if upgrading.is_none() {
                    let task = upgrader.clone();
                    let link = self.link.clone();
                    let (progress, waiting) =
                        tokio::sync::watch::channel(crate::upgrade::Progress::default());
                    *upgrading = Some(Running {
                        generation,
                        version,
                        task: tokio::spawn(async move {
                            task.upgrade(version, &program, Some(&link), &progress)
                                .await
                        }),
                        progress: waiting,
                    });
                }
                (AckResult::Pending, format!("upgrading to {version}"))
            }
        }
    }

    /// Writes the mesh's desired state file (a temporary file first, then rename), asks it
    /// over the local interface to read again, and maps the result to `StateAck`: `applied` (with
    /// issues) → applied, `rejected` → rejected, `busy` or no answer from the mesh →
    /// pending (design/hub.md section 5).
    async fn apply_mesh(&self, content: &[u8]) -> (AckResult, String) {
        if content.len() as u64 > MAX_DESIRED_BYTES {
            return (AckResult::Rejected, "the desired state is too large".into());
        }
        let doc: DesiredMeshDoc = match serde_json::from_slice(content) {
            Ok(d) => d,
            Err(e) => {
                return (
                    AckResult::Rejected,
                    format!("the desired state is not valid: {e}"),
                );
            }
        };
        if doc.node_id.as_str() != self.config.node_id {
            return (
                AckResult::Rejected,
                format!("the desired state is for {}", doc.node_id),
            );
        }
        let current: Option<DesiredMeshDoc> = read_bounded(&self.desired, MAX_DESIRED_BYTES)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok());
        // When the file already holds this version it is not rewritten, but the mesh is
        // still asked to read again: it may have rejected this version, and when the Hub sends it
        // again after a reconnect, the acknowledgment must be the result the mesh gives
        if current.as_ref() != Some(&doc) {
            let json = match serde_json::to_vec_pretty(&doc) {
                Ok(j) => j,
                Err(e) => return (AckResult::Rejected, e.to_string()),
            };
            if let Err(e) = nett_core::file::write_private(&self.desired, &json) {
                return (AckResult::Pending, e);
            }
        }
        let ack = self.reload().await;
        self.follow_services(&doc).await;
        ack
    }

    /// Enables or disables the relay when the desired state's need for it changed.
    async fn follow_services(&self, doc: &DesiredMeshDoc) {
        let Some(last) = &self.services else {
            return;
        };
        let wants = crate::services::Wants::of(doc);
        if last.lock().ok().is_some_and(|l| *l == Some(wants)) {
            return;
        }
        let problems = tokio::task::spawn_blocking(move || crate::services::reconcile(wants))
            .await
            .unwrap_or_else(|e| vec![e.to_string()]);
        // When something failed, the next desired state tries again
        if problems.is_empty()
            && let Ok(mut l) = last.lock()
        {
            *l = Some(wants);
        }
    }

    /// Asks the mesh to read the desired state file again.
    async fn reload(&self) -> (AckResult, String) {
        let mesh = Arc::clone(&self.mesh);
        match tokio::task::spawn_blocking(move || mesh.reload()).await {
            Ok(outcome) => ack_for(outcome),
            Err(e) => (AckResult::Pending, e.to_string()),
        }
    }
}

/// Tells the mesh the Hub session is up for as long as this lives.
struct HubUp<'a>(&'a tokio::sync::watch::Sender<bool>);

impl<'a> HubUp<'a> {
    fn new(hub: &'a tokio::sync::watch::Sender<bool>) -> Self {
        hub.send_replace(true);
        Self(hub)
    }
}

impl Drop for HubUp<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

/// The acknowledgment corresponding to the result of the re-read (design/hub.md section 5):
/// `applied` (with issues) → applied, `rejected` → rejected; no result in time (too many waiting or
/// still applying) → pending: the file is already written, and the mesh reads it on the next
/// request.
pub fn ack_for(outcome: Option<ReloadOutcome>) -> (AckResult, String) {
    match outcome {
        Some(ReloadOutcome::Applied { problems }) => {
            tracing::info!(problems = problems.len(), "desired state applied");
            let reason = problems
                .iter()
                .take(3)
                .map(|p| p.reason.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            (AckResult::Applied, reason)
        }
        Some(ReloadOutcome::Rejected { reason }) => {
            tracing::warn!(%reason, "desired state rejected by the mesh");
            (AckResult::Rejected, reason)
        }
        None => (
            AckResult::Pending,
            "written; the mesh is still applying the previous desired state".to_owned(),
        ),
    }
}

fn is_pending(ack: &StateAck) -> bool {
    ack.partitions
        .iter()
        .any(|p| p.kind == PartitionKind::Mesh as i32 && p.result == AckResult::Pending as i32)
}

fn boot_id() -> [u8; 16] {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok();
    b
}

/// A machine whose program nett-node does not install (a container image, a program installed by
/// hand): the release it already runs counts as applied, and a newer one is reported for whoever
/// maintains it to upgrade.
fn release_without_upgrader(manifest: &[u8]) -> (AckResult, String) {
    let released = match nett_trust::release::Manifest::parse(manifest).and_then(|m| m.version()) {
        Ok(version) => version,
        Err(e) => return (AckResult::Rejected, e.to_string()),
    };
    let running: Option<nett_trust::release::Version> = env!("CARGO_PKG_VERSION").parse().ok();
    if running.is_some_and(|running| released <= running) {
        (AckResult::Applied, String::new())
    } else {
        (
            AckResult::Rejected,
            format!("{released} is available; this machine does not upgrade itself"),
        )
    }
}

#[cfg(test)]
mod tests {

    use nett_mesh::status::{CandidateStateDoc, Problem, ProblemKind};
    use nett_trust::encoding::Timestamp;

    use super::*;

    #[test]
    fn node_envelopes_omit_the_wall_clock() {
        assert_eq!(envelope(1, Body::Ping(Ping {})).sent_at, None);
    }

    /// A line that takes nothing ends the session after a bounded time, although the session's loop
    /// counts no missed replies while it sends.
    #[tokio::test(start_paused = true)]
    async fn sending_to_a_line_that_takes_nothing_is_given_up() {
        use nett_proto::noise::{Responder, generate_key};
        let hub = generate_key().expect("key");
        let public = x25519_dalek::PublicKey::from(&hub).to_bytes();
        let mut node = Initiator::new(&generate_key().expect("key"), public).expect("initiator");
        let mut responder = Responder::new(&hub);
        responder
            .read_message(&node.write_message(&[]).expect("first message"))
            .expect("read");
        let (reply, _) = responder.write_message(&[]).expect("second message");
        let mut out = Outbox {
            transport: node.read_message(&reply).expect("read").1,
            next_id: 1,
            next_stream: 0,
        };
        // Smaller than one message, and nobody reads the other end
        let (near, _far) = tokio::io::duplex(16);
        let mut line = tokio_tungstenite::WebSocketStream::from_raw_socket(
            near,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let start = tokio::time::Instant::now();
        let sent = out.send(&mut line, Body::Ping(Ping {})).await;
        assert!(matches!(sent, Err(SessionError::Broken(_))), "{sent:?}");
        assert_eq!(start.elapsed(), SEND_TIMEOUT);
    }

    fn manifest(version: &str) -> Vec<u8> {
        serde_json::json!({
            "version": version,
            "programs": { "x86_64-unknown-linux-musl": {
                "url": format!("https://nett.example.com/dl/nett-{version}-x86_64-unknown-linux-musl"),
                "sha256": "ab".repeat(32),
                "minisig": include_str!("../../nett-trust/tests/data/SHA256SUMS.minisig"),
            }}
        })
        .to_string()
        .into_bytes()
    }

    /// A status with one peer on a direct path, its candidates, a relay and a problem.
    fn status(rx: u64, rtt: f64, path: &str, state: &str, events: usize) -> StatusDoc {
        let event = |i: usize| {
            serde_json::json!({"at": format!("2026-11-25T00:00:{i:02}Z"), "kind": "path_switched",
                               "detail": "path switched"})
        };
        serde_json::from_value(serde_json::json!({
            "v": 1, "version": "0.12.0",
            "node": {"id": "node_01JD7M3XQ4W8N2K5R9T6V3B7C1", "name": "a", "admitted": true,
                     "mesh": [], "edge": [], "routes": [], "reachability": "public",
                     "dataplane": "userspace", "listen_port": 41820, "nat": null,
                     "clock_trusted": true, "started_at": "2026-11-25T00:00:00Z"},
            "config": {"applied_at": "2026-11-25T00:00:00Z", "access_rules_version": 3},
            "peers": [{
                "id": "node_01JD7M3XQ4W8N2K5R9T6V3B7C2", "name": "b", "mesh": [], "edge": [],
                "routes": [], "state": state, "role": "decider",
                "path": {"kind": path, "relay": null, "endpoint": "198.51.100.2:42001",
                         "punched": false, "since": null, "reason": null},
                "rtt_ms": rtt, "loss": 0.0, "jitter_ms": rtt / 10.0,
                "last_handshake": format!("2026-11-25T00:{:02}:00Z", rx % 60),
                "key_agreed": format!("2026-11-25T00:{:02}:01Z", rx % 60),
                "last_received": format!("2026-11-25T00:00:{:02}Z", rx % 60),
                "rx_bytes": rx, "tx_bytes": rx * 2,
                "candidates": [{"kind": path, "relay": null, "endpoint": "198.51.100.2:42001",
                                "punched": false, "rtt_ms": rtt, "loss": 0.0, "state": "current"}]
            }, {
                "id": "node_01JD7M3XQ4W8N2K5R9T6V3B7C3", "name": "c", "mesh": [], "edge": [],
                "routes": [], "state": "no_path", "role": null, "path": null, "rtt_ms": null,
                "loss": null, "jitter_ms": null, "last_handshake": null, "last_received": null,
                "rx_bytes": 0, "tx_bytes": 0, "candidates": []
            }],
            "relay": {"port": 41822, "tls_port": null, "members": 2, "links": 1,
                      "fingerprint": null,
                      "fetched_at": format!("2026-11-25T00:00:{:02}Z", rx % 60)},
            "problems": [{"kind": "data_plane_failed", "node": null,
                          "at": format!("2026-11-25T00:00:{:02}Z", rx % 60), "reason": "retrying"}],
            "events": (0..events).map(event).collect::<Vec<_>>()
        }))
        .expect("fixture")
    }

    /// Counts, measurements and the times that move with them make no report, so a machine that
    /// sees no change sends its status only every 10 minutes; a path, a state or an event makes
    /// one at once (design/hub.md section 5).
    #[tokio::test(start_paused = true)]
    async fn reports_go_when_the_status_changes_not_when_counts_move() {
        let mut reports = Reports::default();
        let start = tokio::time::Instant::now();
        assert!(reports.due(&status(1, 9.4, "direct_obfs", "connected", 1), start));
        // Fifteen seconds at a time for almost 10 minutes, the counts and measurements moving
        for i in 1..40u32 {
            let at = start + STATUS_EVERY * i;
            let moved = status(
                u64::from(i) * 1000,
                9.0 + f64::from(i),
                "direct_obfs",
                "connected",
                1,
            );
            assert!(!reports.due(&moved, at), "reading {i} made a report");
        }
        let quiet = status(7, 3.0, "direct_obfs", "connected", 1);
        assert!(reports.due(&quiet, start + REPORT_AT_LEAST_EVERY));
        assert!(!reports.due(&quiet, start + REPORT_AT_LEAST_EVERY + STATUS_EVERY));

        // A candidate other than the current one that stops and starts answering, and the NAT
        // measured differently, are measurements too
        let mut flapping = status(9, 3.0, "direct_obfs", "connected", 1);
        let relay = serde_json::json!({"kind": "relay", "relay": null,
            "endpoint": "198.51.100.9:41822", "punched": false, "rtt_ms": null, "loss": 1.0,
            "state": "failing"});
        flapping.peers[0]
            .candidates
            .push(serde_json::from_value(relay).expect("candidate"));
        let at = start + REPORT_AT_LEAST_EVERY + STATUS_EVERY;
        assert!(reports.due(&flapping, at), "a new candidate is a change");
        for (i, state) in [
            CandidateStateDoc::Ok,
            CandidateStateDoc::Failing,
            CandidateStateDoc::Untested,
        ]
        .into_iter()
        .enumerate()
        {
            flapping.peers[0].candidates[1].state = state;
            flapping.node.nat = (i % 2 == 0).then(|| {
                serde_json::from_value(
                    serde_json::json!({"type": "cone", "ipv4": "203.0.113.5:4500", "ipv6": null}),
                )
                .expect("nat")
            });
            assert!(
                !reports.due(&flapping, at),
                "candidate {state:?} made a report"
            );
        }
        flapping.peers[0].candidates[1].state = CandidateStateDoc::Blocked;
        assert!(reports.due(&flapping, at), "a recorded block is a change");

        let later = start + REPORT_AT_LEAST_EVERY + STATUS_EVERY * 2;
        assert!(reports.due(&status(7, 3.0, "relay", "connected", 1), later));
        assert!(reports.due(&status(7, 3.0, "relay", "unreachable", 1), later));
        assert!(reports.due(&status(7, 3.0, "relay", "unreachable", 2), later));
        assert!(!reports.due(&status(8, 4.0, "relay", "unreachable", 2), later));
    }

    /// A request is held to 1-10 seconds and at most 60 seconds; a renewal at the same pace moves
    /// only the end, and a request for no time ends the sampling (design/hub.md section 5).
    #[tokio::test(start_paused = true)]
    async fn sampling_follows_requests_within_bounds() {
        let now = tokio::time::Instant::now();
        let asked = |every_ms, for_ms| SampleRequest { every_ms, for_ms };
        let s = Sampling::requested(None, &asked(2000, 10_000), now).expect("sampling");
        assert_eq!(
            (s.every, s.until),
            (Duration::from_secs(2), now + Duration::from_secs(10))
        );
        let later = now + Duration::from_secs(5);
        let s = Sampling::requested(Some(s), &asked(2000, 10_000), later).expect("renewed");
        assert_eq!(s.until, later + Duration::from_secs(10));

        let fast = Sampling::requested(None, &asked(10, u32::MAX), now).expect("held");
        assert_eq!(
            (fast.every, fast.until),
            (SAMPLE_EVERY_MIN, now + SAMPLE_FOR_MAX)
        );
        let slow = Sampling::requested(None, &asked(u32::MAX, 1), now).expect("held");
        assert_eq!(slow.every, SAMPLE_EVERY_MAX);
        assert!(Sampling::requested(Some(slow), &asked(2000, 0), now).is_none());
    }

    /// A sample carries each linked peer's counts and measurements, and leaves out a peer the
    /// site gives no path.
    #[test]
    fn a_sample_carries_the_linked_peers() {
        let s = sample(
            &status(500, 9.4, "direct", "connected", 0),
            Duration::from_millis(2500),
        );
        assert_eq!(s.at_ms, 2500);
        assert_eq!(s.peers.len(), 1);
        let p = &s.peers[0];
        assert_eq!(p.node_id, "node_01JD7M3XQ4W8N2K5R9T6V3B7C2");
        assert_eq!((p.rx_bytes, p.tx_bytes, p.rtt_ms), (500, 1000, Some(9.4)));
    }

    #[test]
    fn reconnecting_starts_over_after_a_lasting_session() {
        let secs = |d: Duration| d.as_secs();
        let instant = Duration::from_millis(100);
        let mut backoff = Backoff::new();
        let failed = || Err(SessionError::Connect("connection refused".into()));
        let waits: Vec<u64> = (0..8)
            .map(|_| secs(backoff.after(&failed(), instant)))
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        // A session that was up for a while and broke: the next attempt is soon, then it doubles
        let broke = || Err(SessionError::Broken("no answer from the Hub".into()));
        assert_eq!(secs(backoff.after(&broke(), Duration::from_secs(3600))), 1);
        assert_eq!(secs(backoff.after(&failed(), instant)), 2);
        // Sessions that break right away keep doubling
        assert_eq!(secs(backoff.after(&broke(), Duration::from_secs(3))), 4);
        assert_eq!(secs(backoff.after(&broke(), Duration::from_secs(5))), 8);
        let refused = Err(SessionError::Refused {
            code: ErrorCode::NodeRevoked,
            message: "removed".into(),
        });
        assert_eq!(secs(backoff.after(&refused, instant)), 60);
        // The Hub said goodbye
        assert_eq!(secs(backoff.after(&Ok(Exit::Shutdown), instant)), 1);
    }

    #[test]
    fn a_machine_without_an_upgrader_reports_only_a_newer_release() {
        let current = release_without_upgrader(&manifest(env!("CARGO_PKG_VERSION")));
        assert_eq!(current, (AckResult::Applied, String::new()));
        let newer = release_without_upgrader(&manifest("999.0.0"));
        assert_eq!(
            newer,
            (
                AckResult::Rejected,
                "999.0.0 is available; this machine does not upgrade itself".to_owned()
            )
        );
    }

    #[test]
    fn reload_results_map_to_acknowledgements() {
        let problem = Problem {
            kind: ProblemKind::MemberRejected,
            node: None,
            at: Timestamp::from_unix_seconds(0),
            reason: "node nas: the policy has expired".into(),
        };
        assert_eq!(
            ack_for(Some(ReloadOutcome::Applied { problems: vec![] })),
            (AckResult::Applied, String::new())
        );
        assert_eq!(
            ack_for(Some(ReloadOutcome::Applied {
                problems: vec![problem]
            })),
            (
                AckResult::Applied,
                "node nas: the policy has expired".into()
            )
        );
        assert_eq!(
            ack_for(Some(ReloadOutcome::Rejected {
                reason: "version 3 is older than 4".into()
            })),
            (AckResult::Rejected, "version 3 is older than 4".into())
        );
        let (result, reason) = ack_for(None);
        assert_eq!(result, AckResult::Pending);
        assert!(reason.starts_with("written;"), "{reason}");
    }

    #[test]
    fn pending_is_about_the_mesh_partition() {
        let ack = |kind: PartitionKind, result: AckResult| StateAck {
            generation: 3,
            partitions: vec![PartitionAck {
                kind: kind as i32,
                result: result as i32,
                reason: String::new(),
            }],
        };
        assert!(is_pending(&ack(PartitionKind::Mesh, AckResult::Pending)));
        assert!(!is_pending(&ack(PartitionKind::Mesh, AckResult::Applied)));
        assert!(!is_pending(&ack(
            PartitionKind::HubEndpoints,
            AckResult::Pending
        )));
    }
}

#[cfg(test)]
mod apply_tests {
    use std::path::Path;

    use nett_proto::token::Bytes32;
    use nett_site::dir::{SiteDir, new_node_id};
    use nett_site::ops::MachineOptions;
    use nett_site::state::NodeKeys;
    use nett_trust::encoding::Timestamp;
    use nett_trust::keys::X25519PublicKey;

    use super::*;

    fn member(site_dir: &Path) -> DesiredMeshDoc {
        SiteDir::init(site_dir, "https://nett.invalid").expect("init");
        let site = SiteDir::open(site_dir).expect("open");
        let mut state = site.load().expect("load");
        state
            .add(
                "nas".parse().expect("name"),
                MachineOptions {
                    keys: Some(NodeKeys {
                        mesh: X25519PublicKey::from_bytes([1; 32]),
                        identity: X25519PublicKey::from_bytes([2; 32]),
                    }),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add");
        nett_site::sign::sign(
            &mut state,
            &site.recovery().expect("key"),
            Timestamp::now(),
            &[],
        )
        .expect("sign");
        nett_site::compose::desired(&state, &"nas".parse().expect("name"))
            .expect("compose")
            .expect("signed")
    }

    /// A machine that keeps its desired state in `dir`, and the desired state of that machine.
    fn node(dir: &Path) -> (Node, DesiredMeshDoc) {
        let doc = member(&dir.join("site"));
        let node = Node {
            config: HubConfig {
                url: "https://hub.example.com".into(),
                hub_key: Bytes32([5; 32]),
                node_id: doc.node_id.to_string(),
                tls_fingerprint: None,
            },
            identity: StaticSecret::from([9; 32]),
            desired: dir.join("desired.json"),
            mesh: Arc::new(NoMesh),
            upgrader: None,
            link: Arc::new(crate::fetch::HubLink::new()),
            services: None,
        };
        (node, doc)
    }

    /// The desired state holds keys the machine shares with others: the file is readable by its
    /// owner only, created or replaced, whatever mode the one before it had.
    #[tokio::test]
    async fn the_desired_state_is_written_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("temp dir");
        let (node, doc) = node(tmp.path());
        let content = serde_json::to_vec(&doc).expect("json");
        let mode = || {
            let metadata = std::fs::metadata(&node.desired).expect("written");
            metadata.permissions().mode() & 0o777
        };
        assert_eq!(node.apply_mesh(&content).await.0, AckResult::Pending);
        assert_eq!(mode(), 0o600);
        std::fs::write(&node.desired, b"{}").expect("an older state");
        std::fs::set_permissions(&node.desired, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert_eq!(node.apply_mesh(&content).await.0, AckResult::Pending);
        assert_eq!(mode(), 0o600);
    }

    /// Also ask the mesh when the file already holds this version: it may have rejected it,
    /// and after a reconnect it must not be reported as applied.
    #[tokio::test]
    async fn an_unchanged_file_is_still_confirmed_by_the_mesh_process() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path();
        let (node, doc) = node(dir);
        let content = serde_json::to_vec(&doc).expect("json");
        assert_eq!(node.apply_mesh(&content).await.0, AckResult::Pending);
        assert!(dir.join("desired.json").exists());
        let written = std::fs::metadata(dir.join("desired.json"))
            .expect("written")
            .modified()
            .expect("mtime");
        assert_eq!(node.apply_mesh(&content).await.0, AckResult::Pending);
        let again = std::fs::metadata(dir.join("desired.json"))
            .expect("written")
            .modified()
            .expect("mtime");
        assert_eq!(written, again, "the same content is not written again");

        // Desired state for another machine
        let mut other = doc.clone();
        other.node_id = new_node_id().expect("id");
        let (result, reason) = node
            .apply_mesh(&serde_json::to_vec(&other).expect("json"))
            .await;
        assert_eq!(result, AckResult::Rejected, "{reason}");
    }

    struct NoServices;

    impl crate::upgrade::Services for NoServices {
        fn mesh_answers(&self) -> bool {
            false
        }
        fn restart_helpers(&self) {}
    }

    /// A mesh that does not answer in these tests.
    struct NoMesh;

    impl StatusSource for NoMesh {
        fn snapshot(&self) -> Option<nett_mesh::status::StatusDoc> {
            None
        }
        fn reload(&self) -> Option<ReloadOutcome> {
            None
        }
        fn coordinate(&self, _: std::os::unix::net::UnixStream) -> std::io::Result<()> {
            Err(std::io::Error::other("not in this test"))
        }
        fn whois(&self, _: std::net::IpAddr) -> Option<nett_mesh::status::Whois> {
            None
        }
        fn probe(&self, _: nett_core::id::NodeId) -> Option<Option<usize>> {
            None
        }
    }

    /// A newer release replaces an upgrade that is still fetching its program, and leaves one that is
    /// installing to finish: its install replaces files on its own thread
    #[tokio::test(start_paused = true)]
    async fn a_newer_release_replaces_an_upgrade_only_while_it_fetches() {
        use crate::upgrade::{Progress, Upgrader};
        let dir_tmp = tempfile::Builder::new()
            .prefix("nett-node-newer-")
            .tempdir()
            .expect("temp dir");
        let dir = dir_tmp.path().to_path_buf();
        let pair = nett_trust::signing::ReleaseKeyPair::generate().expect("key");
        let target = "x86_64-unknown-linux-musl";
        let offer = |version: &str| {
            pair.manifest(
                version.parse().expect("version"),
                target,
                "https://127.0.0.1:9/nett",
                b"program",
            )
        };
        let node = Node {
            config: HubConfig {
                url: "https://hub.example.com".into(),
                hub_key: Bytes32([5; 32]),
                node_id: new_node_id().expect("id").to_string(),
                tls_fingerprint: None,
            },
            identity: StaticSecret::from([9; 32]),
            desired: dir.join("desired.json"),
            mesh: Arc::new(NoMesh),
            upgrader: Some(Arc::new(Upgrader {
                keys: nett_trust::release::ReleaseKeys::parse(&pair.public_keys()).expect("keys"),
                target: target.into(),
                current: "0.1.0".parse().expect("version"),
                program: dir.join("nett"),
                dir: dir.clone(),
                install: crate::upgrade::Install::Replace {
                    command: None,
                    services: Arc::new(NoServices),
                    mesh_start: Duration::from_secs(1),
                },
            })),
            link: Arc::new(crate::fetch::HubLink::new()),
            services: None,
        };
        let version = |u: &Upgrading| u.as_ref().map(|r| r.version.to_string());

        // Installing: the newer release waits for it
        let (installing, progress) = tokio::sync::watch::channel(Progress::Installing);
        let mut upgrading = Some(Running {
            generation: 1,
            version: "0.2.0".parse().expect("version"),
            task: tokio::spawn(std::future::pending()),
            progress,
        });
        let ack = node.apply_release(&offer("0.3.0"), 2, &mut upgrading);
        assert_eq!(ack.0, AckResult::Pending);
        assert_eq!(version(&upgrading).as_deref(), Some("0.2.0"));

        // Still fetching: the newer release replaces it
        installing.send_replace(Progress::Waiting("not fetched yet".into()));
        node.apply_release(&offer("0.3.0"), 3, &mut upgrading);
        assert_eq!(version(&upgrading).as_deref(), Some("0.3.0"));
        assert_eq!(upgrading.as_ref().map(|r| r.generation), Some(3));
        // The same release again leaves the running upgrade as it is
        node.apply_release(&offer("0.3.0"), 4, &mut upgrading);
        assert_eq!(upgrading.as_ref().map(|r| r.generation), Some(3));
    }
}
