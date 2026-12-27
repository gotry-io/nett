//! Runtime of the mesh: one background thread owns the engine, advances path selection and
//! performs switchovers; each socket has a receive thread that hands received probe messages to the
//! background thread. The queue is bounded; when full, measurement messages are dropped (affecting only
//! one measurement).
//!
//! Served ports (design/mesh.md section 12.1) are listened on once the mesh interface is ready, and
//! their connections are forwarded on the async runtime handed to [`Runtime::spawn`]; so is a smart
//! gateway's forwarding port, where its data plane forwards connections (section 10.2).
//!
//! Sockets: the probe port on the mesh address (sends and receives only packets that pass through the
//! mesh interface); probes to TLS relays are sent from the mesh's own port to the transport's
//! loopback ports; direct probes and probes of UDP relays are sent and received with the WireGuard port
//! as the source port, provided by the data plane ([`DataPlane::wg_port_probes`]) and opened again
//! when the WireGuard port changes.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use nett_core::id::NodeId;
use nett_core::prefix::IpPrefix;
use nett_core::transport::{udp_destination, udp_source};
use nett_trust::payload::ServedPort;

use crate::clock::Clock;
use crate::coord::{Coordinator, Inbound};
use crate::dataplane::{DataPlane, UdpPort, WgPortProbes, WgPortSend};
use crate::engine::Engine;
use crate::event::{Event, EventSink};
use crate::path::FAST_RECOVERY_INTERVAL;
use crate::probe::TUNNEL_PROBE_PORT;
use crate::prober::{Incoming, Outgoing};
use crate::run::{Applier, Delivery};
use crate::status::{
    QUERY_TIMEOUT, RELOAD_TIMEOUT, Recorder, ReloadOutcome, ReloadReply, StatusDoc, StatusSource,
};

/// Advance interval: after an endpoint is changed by roaming it is corrected within this time
/// (design/mesh.md section 8.3), and it is finer than the 200 ms extra-probe interval when a failure is
/// suspected (section 8.2). While a candidate is being probed at high frequency (section 7) or while
/// waiting for a re-handshake to complete (section 8.4), it is set to half of
/// [`FAST_RECOVERY_INTERVAL`]: advancing immediately on receipt of a probe message disturbs the timing,
/// so advancing more densely lets due probes and confirmations proceed in time.
const TICK: Duration = Duration::from_millis(100);
/// Interval for checking whether the clock is synchronized (design/mesh.md section 8.4).
const CLOCK_CHECK: Duration = Duration::from_secs(10);
/// Upper limit of the background thread's message queue.
const QUEUE: usize = 1024;
/// Read timeout of the receive thread: used to periodically check whether it should exit.
const RECV_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_DATAGRAM: usize = 2048;
/// Attempts at binding the forwarding port on every mesh address: the port the system picks on the
/// first address can be taken on another.
const FORWARD_BINDS: usize = 8;

enum Msg {
    /// A desired state and this machine's limits, plus the party waiting for the apply result
    /// (design/status.md section 4.1).
    Desired(Box<Delivery>),
    Packet {
        kind: Incoming,
        from: SocketAddr,
        data: Vec<u8>,
        at: Instant,
    },
    /// Local status query (design/status.md section 8): the background thread builds a snapshot and returns
    /// it through this channel.
    Status(SyncSender<StatusDoc>),
    /// The relay in the daemon asks for its assignment (design/mesh.md section 5.2).
    Relay(SyncSender<Option<crate::helper::RelayAssignment>>),
    /// nett-relay asks for the TLS entry's port, reporting its certificate (design/status.md
    /// section 3.1).
    TlsEntry(
        nett_core::transport::CertFingerprint,
        SyncSender<Option<crate::helper::EntryListen>>,
    ),
    /// The TLS transport asks for its configuration.
    Transport(SyncSender<Option<nett_core::transport::TransportConfig>>),
    /// The TLS transport has a new connection through this loopback port, waiting for a probe.
    TlsConnected(SocketAddr),
    /// From nett-node over the coordination connection (design/status.md section 4.2).
    Coordination(Inbound),
    /// Who an address belongs to (design/names-and-diagnostics.md section 4).
    Whois(IpAddr, SyncSender<crate::status::Whois>),
    /// Probe a peer's paths now (design/status.md section 4.3).
    Probe(NodeId, SyncSender<Option<usize>>),
    Shutdown,
}

/// Handle of the background thread.
pub struct Runtime {
    tx: SyncSender<Msg>,
    thread: Option<JoinHandle<()>>,
    coordinator: Arc<Coordinator>,
    /// Notified once an accepted desired state needs the other data plane.
    restart: Arc<tokio::sync::Notify>,
}

impl Applier for Runtime {
    fn apply(&mut self, delivery: Delivery) {
        // If sending fails when the background thread exits (only on a bug), shutdown reports it
        let _ = self.tx.send(Msg::Desired(Box::new(delivery)));
    }
}

impl Runtime {
    /// Starts the background thread. `dns_port` is where the DNS responder answers on the mesh addresses
    /// (`crate::dns::PORT`; 0 turns it off); connections to served ports are forwarded on `serve`.
    /// First raises the process's limit on open files to what the daemon's bounds hold, which the
    /// service manager's default is below (architecture.md section 13.2).
    pub fn spawn<D: DataPlane + 'static, E: EventSink + Send + 'static, C: Clock + 'static>(
        engine: Engine<D>,
        events: E,
        clock: C,
        dns_port: u16,
        serve: tokio::runtime::Handle,
    ) -> std::io::Result<Self> {
        let open_files = crate::open_files::raise_for(crate::open_files::DAEMON);
        let (tx, rx) = sync_channel(QUEUE);
        let worker_tx = tx.clone();
        let restart = Arc::new(tokio::sync::Notify::new());
        let worker_restart = Arc::clone(&restart);
        let coordinator = Coordinator::new();
        let worker_coordinator = Arc::clone(&coordinator);
        let thread = std::thread::Builder::new()
            .name("nett-mesh".into())
            .spawn(move || {
                let mut worker = Worker {
                    engine,
                    events: Recorder::new(events),
                    tx: worker_tx,
                    sockets: None,
                    stop: Arc::new(AtomicBool::new(false)),
                    dropped: Arc::new(AtomicU64::new(0)),
                    receivers: Vec::new(),
                    started: false,
                    coordinator: worker_coordinator,
                    dns: None,
                    dns_port,
                    names_sent: None,
                    served: crate::serve::Served::new(serve),
                    serve_failing: BTreeSet::new(),
                    forward_port: None,
                    forward_failing: false,
                    sockets_retry: None,
                };
                if let Some(short) = open_files {
                    worker.events.emit(Event::OpenFilesShort {
                        limit: short.limit,
                        need: short.need,
                    });
                }
                let mut last_tick = Instant::now();
                let mut last_clock_check: Option<Instant> = None;
                loop {
                    let interval = if worker.engine.needs_fine_ticks(Instant::now()) {
                        FAST_RECOVERY_INTERVAL / 2
                    } else {
                        TICK
                    };
                    // Advance immediately after receiving a probe message: during high-frequency probing, handle each reply
                    // as it arrives instead of waiting for the next timed advance
                    let mut tick_now = false;
                    match rx.recv_timeout(interval.saturating_sub(last_tick.elapsed())) {
                        Ok(Msg::Desired(delivery)) => {
                            let Delivery {
                                desired,
                                limits,
                                reply,
                            } = *delivery;
                            // Before the desired state, whose filter they are part of, and also when
                            // it is rejected
                            worker.engine.set_limits(limits, &mut worker.events);
                            let applied = match desired {
                                Ok(desired) => {
                                    worker.events.begin_apply();
                                    worker.engine.apply(&desired, &mut worker.events)
                                }
                                Err(e) => {
                                    let reason = e.to_string();
                                    worker.events.emit(Event::ConfigRejected {
                                        reason: reason.clone(),
                                    });
                                    Err(reason)
                                }
                            };
                            // If the whole desired state file is rejected at startup, use the last whole desired state accepted
                            // in the trust store (design/mesh.md section 4.2); if rejected while running, keep using the state
                            // already in effect
                            if !worker.started && applied.is_err() {
                                worker.engine.apply_saved(&mut worker.events);
                            }
                            worker.started = true;
                            worker.ensure_sockets();
                            let outcome = match applied {
                                Ok(()) => ReloadOutcome::Applied {
                                    problems: worker.events.problems(
                                        worker.engine.node_id(),
                                        worker.engine.names(),
                                        Instant::now(),
                                    ),
                                },
                                Err(reason) => ReloadOutcome::Rejected { reason },
                            };
                            // Drop when the party waiting for the result has already timed out and left
                            if let Some(reply) = reply {
                                let _ = reply.try_send(outcome);
                            }
                            if worker.engine.restart_wanted() {
                                worker_restart.notify_one();
                            }
                        }
                        Ok(Msg::Packet {
                            kind,
                            from,
                            data,
                            at,
                        }) => {
                            let out = worker.engine.on_packet(
                                kind,
                                from,
                                &data,
                                at,
                                clock.now_ms(),
                                &mut worker.events,
                            );
                            worker.send_all(out);
                            tick_now = true;
                        }
                        Ok(Msg::Status(reply)) => {
                            let now = Instant::now();
                            let mut doc = worker.engine.status(
                                now,
                                SystemTime::now(),
                                worker.events.started_at(),
                            );
                            worker.events.fill(&mut doc, worker.engine.names(), now);
                            // Drop when the querying party has already timed out and left
                            let _ = reply.try_send(doc);
                        }
                        Ok(Msg::Relay(reply)) => {
                            let _ = reply.try_send(worker.engine.relay_assignment());
                        }
                        Ok(Msg::TlsEntry(fingerprint, reply)) => {
                            // Before the first desired state the engine knows of no relay, which is
                            // no answer to whether this machine has one
                            if worker.started {
                                let _ = reply
                                    .try_send(worker.engine.tls_entry(fingerprint, Instant::now()));
                            }
                        }
                        Ok(Msg::Transport(reply)) => {
                            let _ = reply.try_send(worker.engine.transport_config());
                        }
                        Ok(Msg::TlsConnected(listen)) => {
                            let out = worker.engine.authenticate_tls(
                                listen,
                                Instant::now(),
                                clock.now_ms(),
                            );
                            worker.send_all(out);
                        }
                        Ok(Msg::Whois(address, reply)) => {
                            let _ = reply.try_send(worker.engine.whois(address));
                        }
                        Ok(Msg::Probe(peer, reply)) => {
                            let _ = reply.try_send(worker.engine.probe_now(&peer, Instant::now()));
                            tick_now = true;
                        }
                        Ok(Msg::Coordination(Inbound::Hub(up))) => worker.engine.set_hub(up),
                        Ok(Msg::Coordination(Inbound::PathSwitch { peer, message })) => {
                            let out = worker.engine.on_hub_message(
                                &peer,
                                &message,
                                Instant::now(),
                                clock.now_ms(),
                            );
                            worker.send_all(out);
                            tick_now = true;
                        }
                        Ok(Msg::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    if last_clock_check.is_none_or(|t| t.elapsed() >= CLOCK_CHECK) {
                        last_clock_check = Some(Instant::now());
                        worker.engine.set_clock_trusted(clock.trusted());
                    }
                    if tick_now || last_tick.elapsed() >= interval {
                        last_tick = Instant::now();
                        let out = worker
                            .engine
                            .tick(last_tick, clock.now_ms(), &mut worker.events);
                        worker.send_all(out);
                        // The interface can come up on a retry, and a socket that failed to open is
                        // opened again
                        if worker.sockets_missing() {
                            worker.ensure_sockets();
                        }
                    }
                }
                worker.stop.store(true, Ordering::Relaxed);
                for r in worker.receivers.drain(..) {
                    let _ = r.join();
                }
            })?;
        Ok(Self {
            tx,
            thread: Some(thread),
            coordinator,
            restart,
        })
    }

    /// Completes once an accepted desired state needs the other data plane (design/userspace.md
    /// section 4.2): it is saved by then, and the process exits for the service manager to start it
    /// again.
    pub fn restart_wanted(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let restart = Arc::clone(&self.restart);
        async move { restart.notified().await }
    }

    /// The party behind the local interface, handed to [`crate::status::StatusServer`]. `reloads` leads to
    /// the party that reads the desired state ([`crate::source::FileSource`]); a `reload` request triggers
    /// a re-read through it.
    pub fn status_source(&self, reloads: tokio::sync::mpsc::Sender<ReloadReply>) -> RuntimeStatus {
        RuntimeStatus {
            tx: self.tx.clone(),
            reloads,
            coordinator: Arc::clone(&self.coordinator),
        }
    }

    /// Tells the background thread to exit and waits for it to finish. The mesh interface is left as is
    /// ([`crate::run`]).
    pub fn shutdown(mut self) -> Result<(), String> {
        let _ = self.tx.send(Msg::Shutdown);
        match self.thread.take().map(JoinHandle::join) {
            Some(Err(_)) => Err("the mesh worker thread panicked; this is a bug".into()),
            _ => Ok(()),
        }
    }
}

struct Sockets {
    tunnel_v4: UdpSocket,
    tunnel_v6: UdpSocket,
    transport: UdpSocket,
    wg_port: WgPortSockets,
}

/// Probes on the WireGuard port, for the port they were opened on.
struct WgPortSockets {
    port: u16,
    send: Box<dyn WgPortSend>,
    /// Stops this port's receive thread once the port has changed.
    stop: Arc<AtomicBool>,
}

/// Queries local status through the background thread's queue, and triggers a re-read through the party
/// that reads the desired state.
pub struct RuntimeStatus {
    tx: SyncSender<Msg>,
    reloads: tokio::sync::mpsc::Sender<ReloadReply>,
    coordinator: Arc<Coordinator>,
}

impl StatusSource for RuntimeStatus {
    fn snapshot(&self) -> Option<StatusDoc> {
        let (reply, answer) = sync_channel(1);
        // When the queue is full, do not wait: queries yield to probes and the desired state
        self.tx.try_send(Msg::Status(reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn reload(&self) -> Option<ReloadOutcome> {
        let (reply, answer) = sync_channel(1);
        self.reloads.try_send(reply).ok()?;
        answer.recv_timeout(RELOAD_TIMEOUT).ok()
    }

    fn whois(&self, address: IpAddr) -> Option<crate::status::Whois> {
        let (reply, answer) = sync_channel(1);
        self.tx.try_send(Msg::Whois(address, reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn probe(&self, peer: NodeId) -> Option<Option<usize>> {
        let (reply, answer) = sync_channel(1);
        self.tx.try_send(Msg::Probe(peer, reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn coordinate(&self, stream: std::os::unix::net::UnixStream) -> std::io::Result<()> {
        let tx = self.tx.clone();
        // A full queue drops the line: the Hub state is sent again on change, and switch messages are
        // resent
        self.coordinator.attach(stream, move |inbound| {
            let _ = tx.try_send(Msg::Coordination(inbound));
        })
    }
}

impl crate::helper::HelperSource for RuntimeStatus {
    fn relay(&self) -> Option<Option<crate::helper::RelayAssignment>> {
        let (reply, answer) = sync_channel(1);
        self.tx.try_send(Msg::Relay(reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn tls_entry(
        &self,
        fingerprint: nett_core::transport::CertFingerprint,
    ) -> Option<Option<crate::helper::EntryListen>> {
        let (reply, answer) = sync_channel(1);
        self.tx.try_send(Msg::TlsEntry(fingerprint, reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn transport(&self) -> Option<Option<nett_core::transport::TransportConfig>> {
        let (reply, answer) = sync_channel(1);
        self.tx.try_send(Msg::Transport(reply)).ok()?;
        answer.recv_timeout(QUERY_TIMEOUT).ok()
    }

    fn tls_connected(&self, listen: SocketAddr) {
        let _ = self.tx.try_send(Msg::TlsConnected(listen));
    }
}

struct Worker<D, E> {
    engine: Engine<D>,
    events: E,
    tx: SyncSender<Msg>,
    sockets: Option<Sockets>,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    receivers: Vec<JoinHandle<()>>,
    /// The first desired state (the read at startup) has been processed.
    started: bool,
    /// The coordination connection with nett-node: switch messages through the Hub go out here.
    coordinator: Arc<Coordinator>,
    /// The DNS responder, once the mesh addresses are up, and the port it answers on (0: none).
    dns: Option<crate::dns::DnsServer>,
    dns_port: u16,
    /// The names last handed to the data plane.
    names_sent: Option<crate::dns::NameTable>,
    /// The ports forwarded to `127.0.0.1` now, and those that failed to bind and wait for a retry.
    served: crate::serve::Served,
    serve_failing: BTreeSet<ServedPort>,
    /// The forwarding port while the forwarder listens on it (design/mesh.md section 10.2), and
    /// whether binding it failed and waits for a retry.
    forward_port: Option<u16>,
    forward_failing: bool,
    /// After opening the probe sockets or the DNS responder failed: when to try again, and the wait
    /// that led there (doubling like the engine's retries).
    sockets_retry: Option<(Instant, Duration)>,
}

impl<D: DataPlane, E: EventSink> Worker<D, E> {
    /// Creates the probe sockets and receive threads once the mesh interface is ready, and the probes
    /// on the WireGuard port again when the port changes: probes from the old port would measure a
    /// path WireGuard no longer uses, and replies to the new one would not reach this process.
    /// Whether the interface is up and a socket that belongs to it is not open yet.
    fn sockets_missing(&self) -> bool {
        self.engine.interface().is_some_and(|interface| {
            self.sockets
                .as_ref()
                .is_none_or(|s| s.wg_port.port != interface.listen_port)
                || (self.dns.is_none() && self.dns_port != 0)
                || self.unserved().next().is_some()
                || (self.forward_port.is_none() && self.engine.dataplane().redirects().is_some())
        })
    }

    /// Ports the node policy serves that are not forwarded yet.
    fn unserved(&self) -> impl Iterator<Item = ServedPort> + '_ {
        let running: BTreeSet<ServedPort> = self.served.ports().collect();
        self.engine
            .served()
            .iter()
            .copied()
            .filter(move |p| !running.contains(p))
    }

    /// Closes the ports the node policy no longer serves, at once: narrowing does not wait for a
    /// retry.
    fn stop_unserved(&mut self) {
        let gone: Vec<ServedPort> = self
            .served
            .ports()
            .chain(self.serve_failing.iter().copied())
            .filter(|p| !self.engine.served().contains(p))
            .collect();
        for port in gone {
            self.served.stop(port);
            self.serve_failing.remove(&port);
            self.events.emit(Event::ServeStopped { port: port.port });
        }
    }

    /// Closes the forwarding port once this machine no longer forwards connections to routes.
    fn stop_forwarding(&mut self) {
        if self.engine.dataplane().redirects().is_some() {
            return;
        }
        if self.forward_port.take().is_some() {
            self.served.stop_forwarding();
            if let Err(e) = self.engine.dataplane_mut().redirect_to(None) {
                tracing::warn!(error = %e, "telling the data plane the forwarding port is closed");
            }
            self.events.emit(Event::ForwardingStopped);
        } else if self.forward_failing {
            self.events.emit(Event::ForwardingStopped);
        }
        self.forward_failing = false;
    }

    fn ensure_sockets(&mut self) {
        self.stop_unserved();
        self.stop_forwarding();
        let Some(interface) = self.engine.interface() else {
            return;
        };
        let addrs: Vec<IpAddr> = interface.spec.addresses.iter().map(|a| a.addr).collect();
        let mesh: Vec<IpPrefix> = interface
            .spec
            .addresses
            .iter()
            .filter_map(|a| IpPrefix::containing(a.addr, a.prefix_len))
            .collect();
        let listen_port = interface.listen_port;
        let now = Instant::now();
        if self.sockets_retry.is_none_or(|(due, _)| now >= due) {
            let failed = self.open_sockets(&addrs, listen_port)
                | self.open_served(&addrs, &mesh)
                | self.open_forwarding(&addrs);
            self.sockets_retry = failed.then(|| {
                let delay = self
                    .sockets_retry
                    .map_or(crate::engine::RETRY_FIRST, |(_, d)| {
                        (d * 2).min(crate::engine::RETRY_MAX)
                    });
                (now + delay, delay)
            });
        }
        self.send_names();
    }

    /// Opens what is missing of the probe sockets and the DNS responder; returns whether any failed.
    fn open_sockets(&mut self, addrs: &[IpAddr], listen_port: u16) -> bool {
        let mut failed = false;
        match self.sockets.as_ref().map(|s| s.wg_port.port) {
            None => match self.open(addrs, listen_port) {
                Ok(sockets) => self.sockets = Some(sockets),
                Err(e) => {
                    failed = true;
                    self.events.emit(Event::DataPlaneFailed {
                        reason: format!("opening probe sockets: {e}"),
                    });
                }
            },
            Some(port) if port != listen_port => match self.open_wg_port(listen_port) {
                Ok(next) => {
                    if let Some(s) = &mut self.sockets {
                        let old = std::mem::replace(&mut s.wg_port, next);
                        old.stop.store(true, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    failed = true;
                    self.events.emit(Event::DataPlaneFailed {
                        reason: format!("opening probes on WireGuard port {listen_port}: {e}"),
                    });
                }
            },
            Some(_) => {}
        }
        // The DNS responder on the mesh addresses (design/names-and-diagnostics.md section 2): if the
        // port cannot be bound, names do not resolve and the mesh works as before
        if self.dns.is_none() && self.dns_port != 0 {
            match crate::dns::DnsServer::spawn(addrs, self.dns_port) {
                Ok(server) => {
                    self.dns = Some(server);
                    self.events.emit(Event::NamesReady);
                    // macOS sends the suffix to this machine's own responder (the mesh runs as
                    // root there); elsewhere the service setup does it
                    #[cfg(target_os = "macos")]
                    if let Some(IpAddr::V4(v4)) = addrs.iter().find(|a| a.is_ipv4()) {
                        crate::macos::point_resolver(*v4);
                    }
                }
                Err(e) => {
                    failed = true;
                    self.events.emit(Event::NamesUnavailable {
                        reason: format!(
                            "binding UDP port {} on the mesh addresses: {e}",
                            self.dns_port
                        ),
                    });
                }
            }
        }
        failed
    }

    /// Listens on the ports the node policy serves and are not forwarded yet, on every mesh address;
    /// returns whether any failed. A port that fails leaves the others and the mesh as they are.
    fn open_served(&mut self, addrs: &[IpAddr], mesh: &[IpPrefix]) -> bool {
        let mut failed = false;
        for port in self.unserved().collect::<Vec<_>>() {
            let dataplane = self.engine.dataplane_mut();
            let listeners = addrs
                .iter()
                .map(|a| {
                    let at = SocketAddr::new(*a, port.port);
                    dataplane
                        .listen_tunnel(at)
                        .map_err(|e| format!("binding TCP {at}: {e}"))
                })
                .collect::<Result<Vec<_>, String>>();
            let started = listeners.and_then(|l| {
                self.served
                    .start(port, l, mesh)
                    .map_err(|e| format!("forwarding TCP {}: {e}", port.port))
            });
            match started {
                Ok(()) => {
                    self.serve_failing.remove(&port);
                    self.events.emit(Event::Serving { port: port.port });
                }
                Err(reason) => {
                    failed = true;
                    self.serve_failing.insert(port);
                    self.events.emit(Event::ServeUnavailable {
                        port: port.port,
                        reason,
                    });
                }
            }
        }
        failed
    }

    /// Listens on the forwarding port when the data plane forwards connections and the port is not
    /// open yet; returns whether it failed. Until it is open, new connections to the routes are
    /// dropped (design/mesh.md section 10.2).
    fn open_forwarding(&mut self, addrs: &[IpAddr]) -> bool {
        if self.forward_port.is_some() {
            return false;
        }
        let Some(redirects) = self.engine.dataplane().redirects() else {
            return false;
        };
        let started = self.listen_forwarding(addrs).and_then(|(port, listeners)| {
            self.served
                .forward(listeners, redirects)
                .map_err(|e| format!("forwarding TCP port {port}: {e}"))?;
            if let Err(e) = self.engine.dataplane_mut().redirect_to(Some(port)) {
                self.served.stop_forwarding();
                return Err(e.to_string());
            }
            Ok(port)
        });
        match started {
            Ok(port) => {
                self.forward_port = Some(port);
                self.forward_failing = false;
                self.events.emit(Event::Forwarding { port });
                false
            }
            Err(reason) => {
                self.forward_failing = true;
                self.events.emit(Event::ForwardingUnavailable { reason });
                true
            }
        }
    }

    /// Listens on one TCP port on every mesh address: the first address takes a port the system
    /// picks, and the others the same port, tried again with another where one has it taken.
    fn listen_forwarding(
        &mut self,
        addrs: &[IpAddr],
    ) -> Result<(u16, Vec<std::net::TcpListener>), String> {
        let dataplane = self.engine.dataplane_mut();
        let mut reason = String::new();
        for _ in 0..FORWARD_BINDS {
            let mut port = 0;
            let mut listeners = Vec::new();
            for addr in addrs {
                let at = SocketAddr::new(*addr, port);
                match dataplane.listen_tunnel(at) {
                    Ok(listener) => {
                        if port == 0 {
                            port = listener
                                .local_addr()
                                .map_err(|e| format!("reading the port bound on {at}: {e}"))?
                                .port();
                        }
                        listeners.push(listener);
                    }
                    Err(e) if port != 0 && e.kind() == std::io::ErrorKind::AddrInUse => {
                        reason = format!("binding TCP {at}: {e}");
                        listeners.clear();
                        break;
                    }
                    Err(e) => return Err(format!("binding TCP {at}: {e}")),
                }
            }
            if !listeners.is_empty() {
                return Ok((port, listeners));
            }
        }
        Err(reason)
    }

    /// Hands the names of the desired state in effect to the DNS responder and the data plane.
    fn send_names(&mut self) {
        if self.dns_port != 0 {
            let names = self.engine.name_table();
            if self.names_sent.as_ref() != Some(&names) {
                match self.engine.dataplane_mut().set_names(&names) {
                    Ok(()) => self.names_sent = Some(names.clone()),
                    // Only this machine's own queries on userspace platforms depend on it; tried again
                    // after the next desired state
                    Err(e) => tracing::warn!(error = %e, "handing the names to the data plane"),
                }
            }
            if let Some(dns) = &self.dns {
                dns.set_names(names, self.engine.device_sources());
            }
        }
    }

    fn open(&mut self, addrs: &[IpAddr], listen_port: u16) -> std::io::Result<Sockets> {
        let dataplane = self.engine.dataplane_mut();
        let tunnel = |ip: Option<&IpAddr>| -> std::io::Result<UdpSocket> {
            let ip =
                ip.ok_or_else(|| std::io::Error::other("interface has no address of this family"))?;
            let addr = SocketAddr::new(*ip, TUNNEL_PROBE_PORT);
            dataplane
                .bind_tunnel(addr)
                .map_err(|e| std::io::Error::new(e.kind(), format!("binding {addr}: {e}")))
        };
        let tunnel_v4 = tunnel(addrs.iter().find(|a| a.is_ipv4()))?;
        let tunnel_v6 = tunnel(addrs.iter().find(|a| a.is_ipv6()))?;
        let transport = dataplane.bind_underlay(0)?;
        let wg_port = self.open_wg_port(listen_port)?;

        for (socket, kind) in [
            (tunnel_v4.try_clone()?, Incoming::Tunnel),
            (tunnel_v6.try_clone()?, Incoming::Tunnel),
            (transport.try_clone()?, Incoming::Transport),
        ] {
            socket.set_read_timeout(Some(RECV_TIMEOUT))?;
            let (tx, stop, dropped) = (self.tx.clone(), self.stop.clone(), self.dropped.clone());
            self.receivers.push(std::thread::spawn(move || {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok((len, from)) = socket.recv_from(&mut buf) {
                        forward(&tx, &dropped, kind, udp_source(from), buf[..len].to_vec());
                    }
                }
            }));
        }
        Ok(Sockets {
            tunnel_v4,
            tunnel_v6,
            transport,
            wg_port,
        })
    }

    fn open_wg_port(&mut self, port: u16) -> std::io::Result<WgPortSockets> {
        let WgPortProbes {
            send,
            recv: mut log,
        } = self
            .engine
            .dataplane_mut()
            .wg_port_probes(port)
            .map_err(std::io::Error::other)?;
        // The thread of a previous port has ended or ends within its receive timeout
        self.receivers.retain(|r| !r.is_finished());
        let own = Arc::new(AtomicBool::new(false));
        let (tx, stop, dropped) = (self.tx.clone(), self.stop.clone(), self.dropped.clone());
        let thread_stop = own.clone();
        self.receivers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) && !thread_stop.load(Ordering::Relaxed) {
                if let Ok(probes) = log.recv() {
                    for (port, from, data) in probes {
                        let kind = match port {
                            UdpPort::WireGuard => Incoming::WgPort,
                            UdpPort::Obfs => Incoming::ObfsPort,
                        };
                        forward(&tx, &dropped, kind, from, data);
                    }
                }
            }
        }));
        Ok(WgPortSockets {
            port,
            send,
            stop: own,
        })
    }

    fn send_all(&mut self, out: Vec<Outgoing>) {
        let Some(s) = &self.sockets else {
            return;
        };
        for o in out {
            // A send failure (for example no route) affects only this one measurement; the state machine treats it
            // as lost
            let _ = match o {
                Outgoing::Tunnel { to, data } => {
                    let socket = if to.is_ipv4() {
                        &s.tunnel_v4
                    } else {
                        &s.tunnel_v6
                    };
                    socket.send_to(&data, to).map(drop)
                }
                Outgoing::Transport { to, data } => s
                    .transport
                    .send_to(&data, udp_destination(to, true))
                    .map(drop),
                Outgoing::WgPort { to, data } => s.wg_port.send.send(to, &data),
                Outgoing::ObfsPort { to, data } => s.wg_port.send.send_obfs(to, &data),
                Outgoing::Hub { peer, data } => {
                    self.coordinator.send(&peer, &data);
                    Ok(())
                }
            };
        }
    }
}

fn forward(
    tx: &SyncSender<Msg>,
    dropped: &AtomicU64,
    kind: Incoming,
    from: SocketAddr,
    data: Vec<u8>,
) {
    let msg = Msg::Packet {
        kind,
        from,
        data,
        at: Instant::now(),
    };
    if let Err(TrySendError::Full(_)) = tx.try_send(msg) {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigError;
    use crate::helper::HelperSource as _;
    use crate::key::PrivateKey;
    #[cfg(target_os = "linux")]
    use crate::linux::SystemClock;
    #[cfg(target_os = "macos")]
    use crate::macos::SystemClock;
    use crate::testutil::{FakeDataPlane, mesh_key, node_id};

    /// The helper socket answers from the moment the daemon starts: until the desired state has been
    /// read, the mesh does not know whether this machine is a relay, and gives no answer rather than
    /// that it is none, which ends nett-relay (design/status.md section 3.1).
    #[test]
    fn whether_the_relay_serves_tls_is_unknown_until_the_desired_state_is_read() {
        let serve = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let engine = Engine::new(
            node_id(1),
            PrivateKey::from_bytes([1; 32]),
            FakeDataPlane::new(mesh_key(1)),
        );
        let mut mesh = Runtime::spawn(
            engine,
            crate::event::VecSink::default(),
            SystemClock,
            0,
            serve.handle().clone(),
        )
        .expect("spawn");
        let (reload, _requests) = tokio::sync::mpsc::channel(1);
        let source = mesh.status_source(reload);
        let fingerprint = nett_core::transport::CertFingerprint([7; 32]);
        assert_eq!(source.tls_entry(fingerprint), None);
        mesh.apply(Delivery {
            desired: Err(ConfigError::ListenPort),
            limits: Ok(crate::limits::Limits::default()),
            reply: None,
        });
        assert_eq!(source.tls_entry(fingerprint), Some(None));
    }
}
