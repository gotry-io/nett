//! Lands the admitted members on the data plane: this machine's mesh interface, and one WireGuard peer for
//! each member it has a connection with; switches peers' endpoints according to the result of path
//! selection, and corrects endpoints changed by WireGuard roaming (design/mesh.md sections 4 and 8).
//!
//! When a data plane operation fails the current state is kept and retried on the next desired state or
//! the next check ("when unsure, connections stay as they are"). Access control is the exception:
//! filter rules are installed before peers are added, and installation failure rejects (hard rule 6).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_core::time::unix_ms;
use nett_core::transport::{CertFingerprint, TransportConfig};
use nett_trust::admission::Member;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::X25519PublicKey;
use nett_trust::update::accept_update;

use crate::access::{AccessRules, EdgeSpec, FilterSpec, IngressSpec};
use crate::config::{Candidate, DesiredMesh, DeviceRelayDoc, Reachability};
use crate::dataplane::{
    DataPlane, INTERFACE_NAME, InterfaceAddress, InterfaceSpec, MESH_MTU, ObfsSpec, PeerSpec,
    PeerStat,
};
use crate::devices::{Device, Devices};
use crate::event::{Event, EventSink};
use crate::helper::{AssignedMember, RelayAssignment};
use crate::kex::SESSION_LIFE;
use crate::key::{PresharedKey, PrivateKey};
use crate::limits::Limits;
use crate::loopback::LoopbackPorts;
use crate::members::{MemberSet, OwnPolicy};
use crate::path::{CandidateState, PathKind, Role, Route, SwitchReason};
use crate::probe::{KeyId, NatType};
use crate::prober::{ACTIVE_WINDOW, Incoming, Loopbacks, Outgoing, Prober, Switch};
use crate::routes::Routes;
use crate::status::{
    self, CandidateStateDoc, CandidateStatus, ConfigStatus, NatKind, NatStatus, NodeRef,
    NodeStatus, PathKindDoc, PathStatus, PeerRole, PeerState, PeerStatus, RelayStatus, StatusDoc,
};
use crate::store::{Saved, TrustStore};
use crate::traffic::Counts;
use nett_core::prefix::IpPrefix;

/// Persistent keepalive interval (seconds) of `dial-only` members for each peer, keeping the NAT mapping
/// alive (design/mesh.md section 4).
pub const DIAL_ONLY_KEEPALIVE_SECS: u16 = 25;
/// Interval for reading each peer's state (traffic, endpoint): after an endpoint is changed by roaming it
/// is corrected within this time (section 8.3).
const STATS_INTERVAL: Duration = Duration::from_millis(100);
/// A machine tells its peers that it restarted at most this long after its mesh started: later, the
/// probes have recovered every pair (design/mesh.md section 8.4).
const RESTART_NOTICE_WITHIN: Duration = Duration::from_secs(60);
/// After a data plane update fails, the desired state in effect is applied again after this long,
/// then after twice as long each time, up to [`RETRY_MAX`] (design/mesh.md section 15).
pub(crate) const RETRY_FIRST: Duration = Duration::from_secs(1);
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(30);
/// How often a smart gateway installs its forwarding again: a firewall that started after the mesh
/// process (Docker at boot) may have put a chain that drops forwarded traffic in front of it.
const FORWARDING_RECHECK: Duration = Duration::from_secs(60);
/// How often the routes to other members' prefixes are worked out again from this machine's own
/// networks, and installed where the system's own route held them back (design/mesh.md section 10).
const ROUTES_RECHECK: Duration = Duration::from_secs(10);

/// The reason a desired state needs the other data plane, or `None` when the one running suits it.
pub type DataPlaneFit = fn(&DesiredMesh) -> Option<&'static str>;

/// A desired state whose application hit a data plane failure, to apply again at `due`.
struct Retry {
    desired: DesiredMesh,
    due: Instant,
    delay: Duration,
}

/// Passes every event on, and notes whether a data plane operation failed: that application is then
/// tried again, since the cause (an interface the system has not made available yet, a kernel that
/// refused a change) can pass without anything in the desired state changing.
struct FailureWatch<'a, E> {
    inner: &'a mut E,
    failed: bool,
}

impl<E: EventSink> EventSink for FailureWatch<'_, E> {
    fn emit(&mut self, event: Event) {
        self.failed |= matches!(event, Event::DataPlaneFailed { .. });
        self.inner.emit(event);
    }
}

/// The mesh interface that is already ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// The interface configuration most recently applied successfully.
    pub spec: InterfaceSpec,
    /// The port WireGuard actually listens on: when the desired state has no port, the system assigns one
    /// (design/mesh.md section 5.4).
    pub listen_port: u16,
}

pub struct Engine<D> {
    node_id: NodeId,
    private_key: PrivateKey,
    dataplane: D,
    members: MemberSet,
    interface: Option<Interface>,
    /// The configuration most recently handed to the TLS transport.
    transport: Option<TransportConfig>,
    /// The assignment of the relay on this machine (design/mesh.md section 5.2), and the fingerprint and
    /// time nett-relay reported when it last fetched it.
    relay: Option<RelayAssignment>,
    relay_fetched: Option<(CertFingerprint, Instant)>,
    /// nett-node's Hub session is up, as nett-node last reported.
    hub: bool,
    reachability: Reachability,
    prober: Option<Prober>,
    /// The preshared key with each member, from the key exchanges (design/mesh.md section 4.3); a
    /// member without one is no WireGuard peer.
    keys: HashMap<X25519PublicKey, PresharedKey>,
    /// The filter for the members known now is in place, so a member that gets its key becomes a
    /// peer at once (hard rule 6).
    admits_peers: bool,
    /// The relays the devices linked with this machine use.
    device_relays: Vec<DeviceRelayDoc>,
    /// Peers already configured on the data plane: the side that follows through roaming sets the endpoint
    /// only when adding a peer, and afterwards leaves it to WireGuard's roaming.
    configured: HashSet<X25519PublicKey>,
    traffic: HashMap<X25519PublicKey, Traffic>,
    /// The time of the most recent re-handshake execution (Unix milliseconds): a handshake time reported by
    /// WireGuard that is not earlier than it is the completion of this handshake (section 8.4). Between
    /// deciding and executing, what is read is still the old peer's handshake time.
    rehandshaked_at: HashMap<X25519PublicKey, u64>,
    last_stats: Option<Instant>,
    /// The first advance, taken as the start of the mesh, and whether its restart notices went out or
    /// their time passed (section 8.4).
    started: Option<Instant>,
    restart_told: bool,
    clock_trusted: bool,
    /// Loopback endpoints of TLS relays on the TLS transport, and the idle ports most recently set
    /// (design/mesh.md section 5.3).
    tls_endpoints: BTreeSet<SocketAddr>,
    tls_guarded: Option<Vec<u16>>,
    access: AccessRules,
    /// The limits set on this machine (design/mesh.md section 12.2), and whether they were ever read.
    limits: Limits,
    limits_read: bool,
    routes: Routes,
    devices: Devices,
    /// When the forwarding rules were last installed.
    ingress_at: Option<Instant>,
    /// Filter rules, Edge settings, smart gateway forwarding rules, and routes for other members' prefixes
    /// already installed on the data plane.
    filter: Option<FilterSpec>,
    edge: Option<Option<EdgeSpec>>,
    ingress: Option<Option<IngressSpec>>,
    /// The obfuscated ports applied to the data plane; `None` until applied, and after a failure.
    obfs: Option<ObfsSpec>,
    installed_routes: Option<Vec<IpPrefix>>,
    /// Prefixes of `installed_routes` left to a route the system already had: tried again at each
    /// check of the routes.
    held_routes: Vec<IpPrefix>,
    routes_checked_at: Option<Instant>,
    /// Node names in the most recently accepted desired state, and the time of acceptance (local status,
    /// design/status.md sections 5 and 6).
    names: BTreeMap<NodeId, NodeName>,
    /// Aliases in the most recently accepted desired state (design/mesh.md section 11).
    aliases: BTreeMap<NodeName, crate::config::AliasTarget>,
    applied_at: Option<Instant>,
    /// The desired state to apply again after a data plane failure; what the failure left closed stays
    /// closed until then (hard rule 6).
    retry: Option<Retry>,
    /// Whether the data plane this process runs suits a desired state: the reason it does not, for
    /// the process to start again on the one that does (design/userspace.md section 4.2).
    fit: Option<DataPlaneFit>,
    /// An accepted desired state needs the other data plane.
    restart: bool,
    /// The transports' loopback ports, opened before WireGuard is pointed at them.
    loopback: Option<Arc<LoopbackPorts>>,
    /// Loopback ports of TLS relays on the TLS transport -> the relay's TLS address: local status shows
    /// the latter.
    tls_relays: BTreeMap<SocketAddr, SocketAddr>,
    /// The relays' own addresses, their UDP and obfuscated ports, from the candidates in the desired
    /// state: a relay sends to a `public` member from these, at the member's own obfuscated port when
    /// it offers one (design/mesh.md section 5.1), so a follower whose WireGuard endpoint is one of
    /// them reaches its peer through that relay.
    relay_addresses: BTreeMap<SocketAddr, (KeyId, PathKind)>,
    /// This machine's trust store: the pinned trust anchors and the versions in effect for each artifact
    /// (design/mesh.md section 4.2).
    trust: TrustStore,
}

/// The traffic of a peer as read from the data plane, and the time its sent and received byte counts last
/// changed.
#[derive(Debug, Clone, Default)]
struct Traffic {
    rx_bytes: u64,
    tx_bytes: u64,
    last_rx: Option<Instant>,
    last_tx: Option<Instant>,
    endpoint: Option<SocketAddr>,
    /// The endpoint came in on this machine's obfuscated port.
    obfs: bool,
    last_handshake: Option<SystemTime>,
}

impl<D: DataPlane> Engine<D> {
    pub fn new(node_id: NodeId, private_key: PrivateKey, dataplane: D) -> Self {
        Self {
            node_id,
            private_key,
            dataplane,
            members: MemberSet::default(),
            interface: None,
            transport: None,
            relay: None,
            relay_fetched: None,
            hub: false,
            reachability: Reachability::Public,
            prober: None,
            keys: HashMap::new(),
            admits_peers: false,
            device_relays: Vec::new(),
            configured: HashSet::new(),
            traffic: HashMap::new(),
            rehandshaked_at: HashMap::new(),
            last_stats: None,
            started: None,
            restart_told: false,
            clock_trusted: false,
            tls_endpoints: BTreeSet::new(),
            tls_guarded: None,
            access: AccessRules::default(),
            limits: Limits::default(),
            limits_read: false,
            routes: Routes::default(),
            devices: Devices::default(),
            ingress_at: None,
            filter: None,
            edge: None,
            ingress: None,
            obfs: None,
            installed_routes: None,
            held_routes: Vec::new(),
            routes_checked_at: None,
            names: BTreeMap::new(),
            aliases: BTreeMap::new(),
            applied_at: None,
            retry: None,
            fit: None,
            restart: false,
            loopback: None,
            tls_relays: BTreeMap::new(),
            relay_addresses: BTreeMap::new(),
            trust: TrustStore::in_memory(),
        }
    }

    /// Checks each accepted desired state with `fit`: one it gives a reason for is saved, and the
    /// process is asked to start again ([`Engine::restart_wanted`]).
    pub fn with_data_plane_fit(mut self, fit: DataPlaneFit) -> Self {
        self.fit = Some(fit);
        self
    }

    /// Opens each new loopback port of the transports in `ports` before WireGuard is pointed at it
    /// (design/mesh.md section 5.3); the transports take them from there.
    pub fn with_loopback(mut self, ports: Arc<LoopbackPorts>) -> Self {
        self.loopback = Some(ports);
        self
    }

    /// An accepted desired state needs the other data plane: the process exits once it is saved, and
    /// the service manager starts it again, as after an upgrade.
    pub fn restart_wanted(&self) -> bool {
        self.restart
    }

    /// Takes this trust store as the verification baseline: restores revocations and the versions previously
    /// accepted for each artifact.
    pub fn with_trust_store(mut self, trust: TrustStore) -> Self {
        if let Some(saved) = trust.saved() {
            self.members
                .restore(&saved.revoked, &saved.revoked_credentials, &saved.members);
            self.access.restore(saved.access_rules);
            self.routes.restore(&saved.routes);
        }
        self.trust = trust;
        self
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    /// Node names in the most recently accepted desired state.
    pub fn names(&self) -> &BTreeMap<NodeId, NodeName> {
        &self.names
    }

    /// Probes every path to `peer` at the next tick (design/status.md section 4.3); `None` when no member
    /// has that node ID.
    pub fn probe_now(&mut self, peer: &NodeId, now: Instant) -> Option<usize> {
        self.prober.as_mut()?.probe_now(peer, now)
    }

    /// The probe that authenticates the TLS transport's new connection through `listen` (design/mesh.md
    /// section 5.3).
    pub(crate) fn authenticate_tls(
        &mut self,
        listen: SocketAddr,
        now: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        self.prober
            .as_mut()
            .and_then(|p| p.authenticate_tls(listen, now, now_ms))
            .into_iter()
            .collect()
    }

    /// Who `address` belongs to, from the verified admission material and the verified advertised routes
    /// only (design/names-and-diagnostics.md section 4).
    pub fn whois(&self, address: IpAddr) -> status::Whois {
        let node_ref = |id: &NodeId| NodeRef {
            id: id.clone(),
            name: self.names.get(id).cloned(),
        };
        let answer = |kind, m: &Member, prefix| status::Whois {
            address,
            kind,
            node: Some(node_ref(&m.node_id)),
            device: None,
            mesh: mesh_addrs(m),
            roles: m.roles.clone(),
            prefix,
        };
        let members = self.members.members();
        if let Some(m) = members.values().find(|m| mesh_addrs(m).contains(&address)) {
            return answer(status::WhoisKind::Member, m, None);
        }
        if let Some(m) = members.values().find(|m| edge_addrs(m).contains(&address)) {
            return answer(status::WhoisKind::Edge, m, None);
        }
        for m in members.values() {
            if let Some(prefix) = self
                .routes
                .of(&m.node_id)
                .iter()
                .find(|p| p.contains(address))
            {
                return answer(status::WhoisKind::Route, m, Some(*prefix));
            }
        }
        if let Some(d) = self.devices.find(address) {
            return status::Whois {
                address,
                kind: status::WhoisKind::Device,
                node: Some(node_ref(&d.relay)),
                device: Some(status::DeviceRef {
                    credential: d.credential_id.clone(),
                    name: d.name.clone(),
                }),
                mesh: d.addrs().to_vec(),
                roles: vec![],
                prefix: None,
            };
        }
        status::Whois {
            address,
            kind: status::WhoisKind::None,
            node: None,
            device: None,
            mesh: vec![],
            roles: vec![],
            prefix: None,
        }
    }

    /// What the DNS responder answers (design/names-and-diagnostics.md section 2): the names in the
    /// desired state, with the addresses this machine verified. Members come first, then devices,
    /// then aliases, and a name taken stays with what took it, so an alias never hides a member.
    pub fn name_table(&self) -> crate::dns::NameTable {
        use crate::config::AliasTarget;
        use crate::dns::Addrs;
        let mut table = crate::dns::NameTable::new();
        let members = self.members.members();
        for m in members.values() {
            if let Some(name) = self.names.get(&m.node_id) {
                table.insert(
                    name.as_str().to_ascii_lowercase(),
                    Addrs::both(m.addresses.ipv4, m.addresses.ipv6),
                );
            }
        }
        for d in self.devices.all() {
            if let Some(name) = &d.name {
                table
                    .entry(name.as_str().to_ascii_lowercase())
                    .or_insert(Addrs::both(d.addresses.ipv4, d.addresses.ipv6));
            }
        }
        for (alias, target) in &self.aliases {
            let addrs = match target {
                AliasTarget::Node(id) => members
                    .get(id)
                    .map(|m| Addrs::both(m.addresses.ipv4, m.addresses.ipv6)),
                AliasTarget::Address(ip) => members
                    .keys()
                    .any(|id| self.routes.of(id).iter().any(|p| p.contains(*ip)))
                    .then(|| Addrs::one(*ip)),
            };
            if let Some(addrs) = addrs {
                table
                    .entry(alias.as_str().to_ascii_lowercase())
                    .or_insert(addrs);
            }
        }
        table
    }

    /// The addresses of the devices linked with this machine: the DNS responder forwards the queries
    /// of those a rule lets reach it (design/names-and-diagnostics.md section 2.1).
    pub fn device_sources(&self) -> BTreeSet<IpAddr> {
        self.devices.linked().flat_map(Device::addrs).collect()
    }

    pub fn members(&self) -> &MemberSet {
        &self.members
    }

    /// Opens the sockets used for probing through the data plane at runtime ([`DataPlane::wg_port_probes`],
    /// [`DataPlane::bind_tunnel`]).
    pub fn dataplane(&self) -> &D {
        &self.dataplane
    }

    pub fn dataplane_mut(&mut self) -> &mut D {
        &mut self.dataplane
    }

    /// The mesh interface is ready (probe sockets can bind to the mesh address).
    pub fn interface(&self) -> Option<&Interface> {
        self.interface.as_ref()
    }

    /// The ports this machine serves to its services on loopback, from its own admitted node policy
    /// (design/mesh.md section 12.1); none while it is not admitted.
    pub fn served(&self) -> &[nett_trust::payload::ServedPort] {
        self.members
            .get(&self.node_id)
            .map_or(&[], |m| m.serve.as_slice())
    }

    /// Takes the limits set on this machine as read from their file, and installs the filter again when
    /// they changed. When they cannot be read, the ones in effect stay, and at start, with none in
    /// effect yet, every new connection from the mesh is refused (ADR 0037).
    pub fn set_limits(&mut self, limits: Result<Limits, String>, events: &mut impl EventSink) {
        let limits = match limits {
            Ok(limits) => {
                events.emit(Event::LimitsRead);
                self.limits_read = true;
                limits
            }
            Err(reason) => {
                events.emit(Event::LimitsUnreadable { reason });
                if self.limits_read {
                    return;
                }
                Limits::everything()
            }
        };
        if limits == self.limits {
            return;
        }
        events.emit(Event::LimitsChanged {
            limits: limits.to_string(),
        });
        self.limits = limits;
        // Without a filter there is no peer either, and the next desired state installs both
        if self.filter.is_some() && !self.install_filter(events) {
            self.remove_peers(events);
        }
    }

    /// Applies a desired state. When the whole is rejected (not meant for this machine, or the trust anchors
    /// differ from the ones pinned on this machine) returns the reason and keeps using the state already
    /// in effect; after the whole is accepted it is written to the trust store.
    pub fn apply(
        &mut self,
        desired: &DesiredMesh,
        events: &mut impl EventSink,
    ) -> Result<(), String> {
        if let Some(problem) = self.trust.take_problem() {
            events.emit(Event::TrustStoreFailed { reason: problem });
        }
        let mut anchors_updated = false;
        let rejected = if desired.node_id != self.node_id {
            Some(format!(
                "desired state is for {}, this node is {}",
                desired.node_id, self.node_id
            ))
        } else {
            match self.trust.saved().map(|saved| &saved.trust_anchors) {
                Some(held) if *held != desired.trust_anchors => {
                    match accept_update(
                        held,
                        &desired.trust_anchors,
                        &desired.trust_handovers,
                        desired.trust_update.as_ref(),
                    ) {
                        Ok(_) => {
                            anchors_updated = true;
                            None
                        }
                        Err(why) => Some(format!(
                            "its trust anchors (version {}) do not replace the ones this node holds \
                             (version {}): {why}; trust anchors change only through an update the \
                             recovery key signed, a handover to a new recovery key that both \
                             signed, or after this node leaves the network",
                            desired.trust_anchors.version, held.version
                        )),
                    }
                }
                _ => None,
            }
        };
        if let Some(reason) = rejected {
            events.emit(Event::ConfigRejected {
                reason: reason.clone(),
            });
            return Err(reason);
        }
        if anchors_updated {
            self.drop_untrusted(desired, events);
        }
        // When the trust store has just been created (the first desired state), the expiry of this machine's
        // node policy is not checked (design/mesh.md section 4.2)
        let now = self.trust.saved().is_some().then(Timestamp::now);
        self.applied_at = Some(Instant::now());
        self.retry = None;
        if self.apply_watched(desired, now, events) {
            self.retry = Some(Retry {
                desired: desired.clone(),
                due: Instant::now() + RETRY_FIRST,
                delay: RETRY_FIRST,
            });
        }
        self.save_trust(desired, events);
        if let Some(reason) = self.fit.and_then(|fit| fit(desired))
            && !self.restart
        {
            self.restart = true;
            events.emit(Event::DataPlaneChanges {
                reason: reason.to_owned(),
            });
        }
        Ok(())
    }

    /// Applies an accepted desired state; returns whether a data plane operation failed.
    fn apply_watched(
        &mut self,
        desired: &DesiredMesh,
        now: Option<Timestamp>,
        events: &mut impl EventSink,
    ) -> bool {
        let mut watch = FailureWatch {
            inner: events,
            failed: false,
        };
        self.apply_accepted(desired, now, &mut watch);
        watch.failed
    }

    /// Applies the desired state in effect again when an earlier application failed and its retry is
    /// due, doubling the wait after each failure.
    fn retry_due(&mut self, now: Instant, events: &mut impl EventSink) {
        let Some(retry) = self.retry.take_if(|r| now >= r.due) else {
            return;
        };
        let policy_now = self.trust.saved().is_some().then(Timestamp::now);
        if self.apply_watched(&retry.desired, policy_now, events) {
            let delay = (retry.delay * 2).min(RETRY_MAX);
            self.retry = Some(Retry {
                due: now + delay,
                delay,
                ..retry
            });
        } else {
            events.emit(Event::DataPlaneRecovered);
        }
    }

    /// The whole desired state file was rejected at startup: uses the last whole desired state accepted in the
    /// trust store instead. Returns `false` when there is none.
    pub fn apply_saved(&mut self, events: &mut impl EventSink) -> bool {
        let doc = match self.trust.accepted() {
            Ok(Some(doc)) => doc,
            Ok(None) => return false,
            Err(reason) => {
                events.emit(Event::TrustStoreFailed { reason });
                return false;
            }
        };
        match DesiredMesh::from_doc(doc) {
            Ok(desired) => {
                events.emit(Event::AcceptedStateRestored);
                self.apply(&desired, events).is_ok()
            }
            Err(e) => {
                events.emit(Event::TrustStoreFailed {
                    reason: format!("the saved desired state is not valid: {e}"),
                });
                false
            }
        }
    }

    /// After a trust anchor update, what no key in the new list signed stops counting before the
    /// desired state applies its artifacts, those signed again among them (design/auth.md section
    /// 11.2). Device credentials need nothing here: each application verifies them all again.
    fn drop_untrusted(&mut self, desired: &DesiredMesh, events: &mut impl EventSink) {
        let anchors = &desired.anchors;
        let mut dropped: Vec<String> = self
            .members
            .retain_trusted(anchors, events)
            .into_iter()
            .map(|id| format!("member {id}"))
            .collect();
        if let Some(version) = self.access.retain_trusted(anchors) {
            dropped.push(format!("access rules v{version}"));
        }
        dropped.extend(
            self.routes
                .retain_trusted(anchors)
                .into_iter()
                .map(|id| format!("routes of {id}")),
        );
        events.emit(Event::TrustAnchorsUpdated {
            version: desired.trust_anchors.version,
            dropped,
        });
    }

    fn save_trust(&mut self, desired: &DesiredMesh, events: &mut impl EventSink) {
        let revoked = self.members.revoked().clone();
        let saved = Saved {
            members: self.members.saved_versions(),
            access_rules: self.access.saved_version(),
            routes: self.routes.saved_versions(&revoked),
            revoked,
            revoked_credentials: self.members.revocations().credentials().clone(),
            ..Saved::new(self.node_id.clone(), desired.trust_anchors.clone())
        };
        match self.trust.save(saved, desired.doc()) {
            Ok(()) => events.emit(Event::TrustStoreSaved),
            Err(reason) => events.emit(Event::TrustStoreFailed { reason }),
        }
    }

    fn apply_accepted(
        &mut self,
        desired: &DesiredMesh,
        now: Option<Timestamp>,
        events: &mut impl EventSink,
    ) {
        self.admits_peers = false;
        self.names = desired.names.clone();
        self.aliases = desired.aliases.clone();
        self.tls_relays = desired
            .tls_targets()
            .iter()
            .map(|t| (t.listen, t.connect))
            .chain(desired.quic_targets().iter().map(|t| (t.listen, t.connect)))
            .chain(desired.obfs_targets().iter().map(|t| (t.listen, t.connect)))
            .collect();
        let relay = |id: &NodeId| KeyId::of(id.as_str().as_bytes());
        self.relay_addresses = desired
            .paths
            .values()
            .flat_map(|p| &p.candidates)
            .filter_map(|c| match c {
                Candidate::Relay {
                    relay: id,
                    endpoint,
                    ..
                } => Some((*endpoint, (relay(id), PathKind::Relay))),
                Candidate::RelayObfs {
                    relay: id, address, ..
                } => Some((*address, (relay(id), PathKind::RelayObfs))),
                _ => None,
            })
            .collect();
        let own = OwnPolicy {
            node_id: &self.node_id,
            now,
        };
        self.members.apply(desired, &own, events);
        self.routes.apply(desired, self.members.members(), events);
        self.devices.apply(
            desired,
            self.members.members(),
            self.members.revocations(),
            events,
        );

        let Some(me) = self.members.get(&self.node_id) else {
            events.emit(Event::SelfNotAdmitted {
                node_id: self.node_id.clone(),
            });
            // This machine has been revoked: no communication with any peer
            if self.interface.is_some() {
                self.remove_peers(events);
                self.sync_routes(Vec::new(), events);
            }
            self.prober = None;
            self.keys.clear();
            return;
        };

        let spec = interface_spec(me, desired);
        if self.interface.as_ref().map(|i| &i.spec) != Some(&spec) {
            match self.dataplane.ensure_interface(&spec, &self.private_key) {
                Ok(state) if state.public_key == me.mesh_public_key => {
                    if self.interface.as_ref().map(|i| i.listen_port) != Some(state.listen_port) {
                        events.emit(Event::InterfaceReady {
                            listen_port: state.listen_port,
                        });
                    }
                    self.interface = Some(Interface {
                        spec,
                        listen_port: state.listen_port,
                    });
                    // Connections in progress continue with the keys WireGuard still has
                    for (peer, key) in state.preshared_keys {
                        self.keys.entry(peer).or_insert(key);
                    }
                }
                Ok(state) => {
                    events.emit(Event::DataPlaneFailed {
                        reason: format!(
                            "interface public key {} does not match this node's admitted mesh key {}",
                            state.public_key, me.mesh_public_key
                        ),
                    });
                    return;
                }
                Err(e) => {
                    events.emit(Event::DataPlaneFailed {
                        reason: e.to_string(),
                    });
                    return;
                }
            }
        }

        let own_key = me.mesh_public_key;
        let edge = EdgeSpec::of(me);
        self.update_transport(desired, events);
        self.update_relay(desired, events);
        if !self.apply_access(desired, edge, events) {
            // Access control cannot be installed: no communication with any peer
            self.remove_peers(events);
            return;
        }
        self.apply_ingress(events);
        self.apply_obfs(desired, events);

        self.reachability = desired.reachability;
        let (trusted, hub) = (self.clock_trusted, self.hub);
        let trust = &mut self.trust;
        let guarded = self.tls_guarded.as_deref().unwrap_or_default();
        let prober = self.prober.get_or_insert_with(|| {
            let mut prober = Prober::new(&own_key);
            prober.set_clock_trusted(trusted);
            prober.set_hub(hub);
            prober.set_blocked(trust.blocked());
            prober.set_guarded(guarded);
            prober
        });
        let inline = self.dataplane.inline_obfs();
        prober.update(
            &self.node_id,
            desired.reachability,
            &self.private_key,
            self.members.members(),
            &desired.paths,
            Loopbacks {
                tls: desired.tls_endpoints(),
                quic: desired.quic_endpoints(),
                obfs: desired.obfs_endpoints(),
                peer_obfs: (!inline).then(|| desired.peer_obfs_endpoints()),
            },
        );
        prober.monitor_device_relays(&desired.device_relays);
        let members = self.members.members();
        self.keys
            .retain(|key, _| members.values().any(|m| m.mesh_public_key == *key));
        for m in members.values() {
            if self.keys.contains_key(&m.mesh_public_key) {
                prober.resume_key(&m.node_id, Instant::now());
            }
        }
        self.device_relays.clone_from(&desired.device_relays);
        // A transport's loopback port nobody uses is guarded, TLS and obfuscated UDP alike
        let peer_obfs = desired.peer_obfs_endpoints().values().filter(|_| !inline);
        self.tls_endpoints = desired
            .tls_endpoints()
            .values()
            .chain(desired.quic_endpoints().values())
            .chain(desired.obfs_endpoints().values())
            .chain(peer_obfs)
            .copied()
            .collect();
        self.admits_peers = true;
        self.sync_peers(events);
        self.update_routes(Instant::now(), events);
        self.guard_idle_tls(events);
    }

    /// The WireGuard peers: the members this machine has a path to and a key with, and the devices linked
    /// with it. A member without a path is none: a peer kept past its path would keep the endpoint
    /// WireGuard learned, and a `dial-only` side would keep sending it keepalives.
    fn peer_specs(&self) -> Vec<PeerSpec> {
        let Some(prober) = self.prober.as_ref() else {
            return Vec::new();
        };
        let mut peers: Vec<PeerSpec> = self
            .members
            .members()
            .values()
            .filter(|m| m.node_id != self.node_id && prober.is_linked(&m.node_id))
            .filter_map(|m| {
                // The side with path selection state always writes the intended endpoint; the side that
                // follows through roaming writes it only when adding a peer
                let endpoint = prober.desired_endpoint(&m.node_id).or_else(|| {
                    (!self.configured.contains(&m.mesh_public_key))
                        .then(|| prober.endpoint(&m.node_id))
                        .flatten()
                });
                self.member_peer(m, endpoint)
            })
            .collect();
        peers.extend(self.devices.linked().filter_map(|d| {
            // Where a `dial-only` machine reaches the device before its first handshake; from then
            // on WireGuard's roaming keeps the relay's address
            let relay = self
                .device_relays
                .iter()
                .find(|r| r.relay == d.relay && !self.configured.contains(&d.public_key));
            device_peer(d, relay.map(|r| r.endpoint))
        }));
        peers
    }

    /// `None` while there is no key with the member.
    fn member_peer(&self, member: &Member, endpoint: Option<SocketAddr>) -> Option<PeerSpec> {
        let key = self.keys.get(&member.mesh_public_key)?;
        Some(peer_spec(
            member,
            key.clone(),
            self.routes.of(&member.node_id),
            self.reachability,
            endpoint,
        ))
    }

    /// Gives the data plane the keys just agreed (design/mesh.md section 4.3), before the response
    /// that tells the peer of them is sent. When a pair starts, the end that asked starts the handshake:
    /// the other has the key by then, and two handshakes started at once cancel each other.
    fn install_keys(&mut self, now_ms: u64, events: &mut impl EventSink) {
        let agreed = self
            .prober
            .as_mut()
            .map(Prober::take_agreed)
            .unwrap_or_default();
        if agreed.is_empty() {
            return;
        }
        for a in &agreed {
            self.keys.insert(a.public_key, a.key.clone());
        }
        // Until the filter is in place they wait; applying the desired state then takes them
        if !self.admits_peers {
            return;
        }
        // A pair may start on a transport's loopback port that was idle until now
        self.guard_idle_tls(events);
        let before = self.configured.clone();
        let mut started = Vec::new();
        let mut sync = false;
        for a in agreed {
            if !a.start.is_some_and(|s| s.asked) {
                sync = true;
            } else if let Some(peer) = self.members.get(&a.peer).and_then(|m| {
                let endpoint = self.prober.as_ref().and_then(|p| p.endpoint(&a.peer));
                self.member_peer(m, endpoint)
            }) {
                match self.dataplane.handshake_now(&peer) {
                    Ok(()) => {
                        self.configured.insert(peer.public_key);
                    }
                    Err(e) => {
                        events.emit(Event::DataPlaneFailed {
                            reason: e.to_string(),
                        });
                        // Every peer is written again with the others
                        sync = true;
                    }
                }
            }
            if let Some(start) = a.start {
                self.rehandshaked_at.insert(a.public_key, now_ms);
                started.push((a.peer, start));
            }
        }
        if sync {
            self.write_peers(&self.peer_specs(), events);
        }
        // A pair in use agrees on a new key every 2 minutes, which does not change who the peers are
        if self.configured != before {
            self.report_peers(events);
        }
        for (node_id, start) in started {
            let route = self.prober.as_ref().and_then(|p| p.route(&node_id));
            let Some(path) = route.map(|r| route_label(&r)) else {
                continue;
            };
            events.emit(if start.restarted {
                Event::PathSwitched {
                    node_id,
                    to: path,
                    reason: SwitchReason::PeerRestarted,
                    rehandshake: true,
                }
            } else {
                Event::KeyAgreed { node_id, path }
            });
        }
    }

    /// When this machine advertises prefixes, installs the smart gateway forwarding rules (design/mesh.md
    /// section 10). On failure, retried on the next desired state.
    fn apply_ingress(&mut self, events: &mut impl EventSink) {
        let ingress = IngressSpec::of(self.routes.of(&self.node_id));
        if self.ingress.as_ref() == Some(&ingress) {
            return;
        }
        self.ingress_at = Some(Instant::now());
        match self.dataplane.apply_ingress(ingress.as_ref()) {
            Ok(()) => self.ingress = Some(ingress),
            Err(e) => {
                self.ingress = None;
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
            }
        }
    }

    /// This machine's obfuscated port and, where the data plane wraps for them itself, the peers'
    /// ports (design/userspace.md section 4.1): after the filter and before the peers, so the first
    /// handshake to a peer's port is already wrapped. On failure, retried on the next desired state.
    fn apply_obfs(&mut self, desired: &DesiredMesh, events: &mut impl EventSink) {
        // Only a data plane that holds the socket WireGuard reads opens a port of this machine; on
        // another, the port waits for the process to start on one that does
        let spec = ObfsSpec {
            port: desired
                .obfs
                .clone()
                .filter(|_| self.dataplane.inline_obfs()),
            peers: if self.dataplane.inline_obfs() {
                desired
                    .peer_obfs_ports()
                    .map(|(addr, key, padding)| (addr, key.clone(), padding))
                    .collect()
            } else {
                Vec::new()
            },
        };
        if self.obfs.as_ref() == Some(&spec) {
            return;
        }
        match self.dataplane.apply_obfs(&spec) {
            Ok(()) => self.obfs = Some(spec),
            Err(e) => {
                self.obfs = None;
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
            }
        }
    }

    /// The prefixes advertised by other members that this machine routes into the mesh
    /// (design/mesh.md section 10): those an allow rule lets one of its sources reach (its mesh
    /// addresses, its Edge address), outside the networks of its own interfaces.
    fn wanted_routes(&self) -> Vec<IpPrefix> {
        let Some(me) = self.members.get(&self.node_id) else {
            return Vec::new();
        };
        let mut sources = mesh_addrs(me);
        sources.extend(edge_addrs(me));
        let mesh: Vec<IpPrefix> = self
            .interface
            .iter()
            .flat_map(|i| &i.spec.addresses)
            .filter_map(|a| IpPrefix::containing(a.addr, a.prefix_len))
            .collect();
        let local = self.dataplane.local_networks(&mesh);
        self.routes
            .of_others(&self.node_id)
            .filter(|p| !local.iter().any(|n| n.covers(p)))
            .filter(|p| self.access.allows_reaching(&sources, p))
            .collect()
    }

    /// Works out the routes again, after a desired state and every [`ROUTES_RECHECK`]: this
    /// machine's networks change as it moves, and a route the system held may have gone.
    fn update_routes(&mut self, now: Instant, events: &mut impl EventSink) {
        self.routes_checked_at = Some(now);
        let routes = self.wanted_routes();
        self.sync_routes(routes, events);
    }

    /// Makes nett's routes on the mesh interface `routes`. On failure, retried at the next check.
    fn sync_routes(&mut self, routes: Vec<IpPrefix>, events: &mut impl EventSink) {
        if self.installed_routes.as_ref() == Some(&routes) && self.held_routes.is_empty() {
            return;
        }
        match self.dataplane.sync_routes(&routes) {
            Ok(held) => {
                self.held_routes = held;
                self.installed_routes = Some(routes);
            }
            Err(e) => {
                self.installed_routes = None;
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
            }
        }
    }

    /// Verifies the rule set and installs this machine's filter rules and Edge settings (design/mesh.md
    /// section 12, ADR 0015). When the rules cannot be expanded or fail to install, installs rules that
    /// reject all new connections they decide on instead; returns `false` when even that cannot be installed or
    /// the Edge settings fail, and the caller adds no peers.
    fn apply_access(
        &mut self,
        desired: &DesiredMesh,
        edge: Option<EdgeSpec>,
        events: &mut impl EventSink,
    ) -> bool {
        self.access.apply(desired, events);
        if self.edge.as_ref() != Some(&edge) {
            match self.dataplane.apply_edge(edge.as_ref()) {
                Ok(()) => self.edge = Some(edge),
                Err(e) => {
                    self.edge = None;
                    events.emit(Event::DataPlaneFailed {
                        reason: e.to_string(),
                    });
                    return false;
                }
            }
        }
        self.install_filter(events)
    }

    /// Installs the filter the signed rules and this machine's limits make (design/mesh.md section 12),
    /// or one that refuses everything when that fails. `false` when neither can be installed.
    fn install_filter(&mut self, events: &mut impl EventSink) -> bool {
        let devices: Vec<IpPrefix> = self
            .devices
            .all()
            .flat_map(Device::addrs)
            .map(IpPrefix::host)
            .collect();
        let filter = self
            .access
            .filter(
                &self.node_id,
                self.members.members(),
                devices.clone(),
                &self.limits,
            )
            .unwrap_or_else(|e| {
                events.emit(Event::AccessRulesRejected {
                    reason: e.to_string(),
                });
                FilterSpec::deny_all(devices.clone())
            });
        if self.filter.as_ref() == Some(&filter) {
            return true;
        }
        match self.dataplane.apply_filter(&filter) {
            Ok(()) => {
                self.filter = Some(filter);
                return true;
            }
            Err(e) => events.emit(Event::DataPlaneFailed {
                reason: e.to_string(),
            }),
        }
        let deny = FilterSpec::deny_all(devices);
        match self.dataplane.apply_filter(&deny) {
            Ok(()) => {
                self.filter = Some(deny);
                true
            }
            Err(e) => {
                self.filter = None;
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
                false
            }
        }
    }

    /// Configuration of the TLS and obfuscated transports (design/mesh.md section 5.3): their targets
    /// and the actual WireGuard port, handed out when changed. Called before peers are configured, and
    /// opens each new loopback port first: what WireGuard sends there waits for the transport instead
    /// of being refused.
    fn update_transport(&mut self, desired: &DesiredMesh, events: &mut impl EventSink) {
        let Some(interface) = &self.interface else {
            return;
        };
        let config = desired.transport(interface.listen_port, self.dataplane.inline_obfs());
        if self.transport.as_ref() != Some(&config) {
            if let Some(ports) = &self.loopback {
                let listen: Vec<SocketAddr> = config
                    .targets
                    .iter()
                    .map(|t| t.listen)
                    .chain(config.quic.iter().map(|t| t.listen))
                    .chain(config.obfs.iter().map(|t| t.listen))
                    .collect();
                ports.prepare(&listen);
            }
            events.emit(Event::TransportConfigChanged {
                config: config.clone(),
            });
            self.transport = Some(config);
        }
    }

    /// The relay assignment for nett-relay (design/mesh.md section 5.2): members resolved to their mesh
    /// public keys from the verified admission material, and devices to theirs from the verified
    /// credentials; those that are not admitted are left out with their links, so the relay forwards
    /// only between admitted members and devices (hard rule 4).
    fn update_relay(&mut self, desired: &DesiredMesh, events: &mut impl EventSink) {
        // This machine's WireGuard is reached on loopback: a peer that reaches the relay, over UDP
        // or TLS, then needs no path to this machine's WireGuard port (section 5.1)
        let own = self
            .interface
            .as_ref()
            .map(|i| SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), i.listen_port));
        let assignment = desired.relay.as_ref().map(|doc| {
            let key = |id: &NodeId| self.members.get(id).map(|m| m.mesh_public_key);
            let devices: Vec<(X25519PublicKey, &[NodeId])> = doc
                .devices
                .iter()
                .filter_map(|d| {
                    let device = self.devices.get(&d.credential)?;
                    Some((device.public_key, d.links.as_slice()))
                })
                .collect();
            RelayAssignment {
                port: doc.port,
                tls_port: doc.tls_port,
                quic_port: doc.quic_port,
                proxied: doc.proxied,
                members: doc
                    .members
                    .iter()
                    .filter_map(|m| {
                        let this = m.node == self.node_id;
                        Some(AssignedMember {
                            public_key: key(&m.node)?,
                            address: if this { own } else { m.address },
                            token: Some(m.token.clone()),
                            obfs: m.obfs.clone().filter(|_| !this),
                        })
                    })
                    .chain(devices.iter().map(|(public_key, _)| AssignedMember {
                        public_key: *public_key,
                        address: None,
                        token: None,
                        obfs: None,
                    }))
                    .collect(),
                links: doc
                    .links
                    .iter()
                    .filter_map(|[a, b]| Some([key(a)?, key(b)?]))
                    .chain(devices.iter().flat_map(|(device, links)| {
                        links.iter().filter_map(|n| Some([*device, key(n)?]))
                    }))
                    .collect(),
                obfs: doc.obfs.clone(),
            }
        });
        if assignment != self.relay {
            events.emit(Event::RelayAssignmentChanged {
                members: assignment.as_ref().map_or(0, |a| a.members.len()),
                links: assignment.as_ref().map_or(0, |a| a.links.len()),
            });
            if assignment.is_none() {
                self.relay_fetched = None;
            }
            self.relay = assignment;
        }
    }

    /// The relay in the daemon asks for its assignment (ADR 0032).
    pub fn relay_assignment(&self) -> Option<RelayAssignment> {
        self.relay.clone()
    }

    /// nett-relay asks where to listen, reporting the fingerprint of its TLS certificate.
    pub fn tls_entry(
        &mut self,
        fingerprint: CertFingerprint,
        now: Instant,
    ) -> Option<crate::helper::EntryListen> {
        let relay = self.relay.as_ref()?;
        if relay.tls_port.is_none() && relay.quic_port.is_none() {
            return None;
        }
        let listen = crate::helper::EntryListen {
            tls_port: relay.tls_port,
            proxied: relay.proxied,
            quic_port: relay.quic_port,
        };
        self.relay_fetched = Some((fingerprint, now));
        Some(listen)
    }

    /// The TLS transport asks for its configuration.
    pub fn transport_config(&self) -> Option<TransportConfig> {
        self.transport.clone().map(|config| TransportConfig {
            interface: self.dataplane.underlay_interface(),
            ..config
        })
    }

    /// nett-node reports whether its Hub session is up (design/status.md section 4.2).
    pub fn set_hub(&mut self, up: bool) {
        self.hub = up;
        if let Some(prober) = self.prober.as_mut() {
            prober.set_hub(up);
        }
    }

    /// A switch message or a restart notice from a peer, relayed through the Hub (design/mesh.md
    /// section 8.4).
    pub fn on_hub_message(
        &mut self,
        peer: &NodeId,
        data: &[u8],
        at: Instant,
        now_ms: u64,
    ) -> Vec<Outgoing> {
        match self.prober.as_mut() {
            Some(prober) => prober.on_hub_message(peer, data, at, now_ms),
            None => Vec::new(),
        }
    }

    /// Once nett-node reports the Hub session up, within [`RESTART_NOTICE_WITHIN`] of the start, tells
    /// each peer this machine has no key with yet that it restarted (section 8.4): the peer then asks
    /// for one on a path that works from there. Kernel WireGuard keeps its keys across a restart of
    /// the mesh; the userspace data plane, and every machine that rebooted, has none.
    fn tell_restart(&mut self, now: Instant, now_ms: u64) -> Vec<Outgoing> {
        let started = *self.started.get_or_insert(now);
        if self.restart_told {
            return Vec::new();
        }
        let age = now.saturating_duration_since(started);
        if age >= RESTART_NOTICE_WITHIN {
            self.restart_told = true;
            return Vec::new();
        }
        let Some(prober) = self.prober.as_ref() else {
            return Vec::new();
        };
        if !self.hub {
            return Vec::new();
        }
        self.restart_told = true;
        let started_ms = now_ms.saturating_sub(u64::try_from(age.as_millis()).unwrap_or(0));
        prober.restart_notices(&prober.without_key(), started_ms, now_ms)
    }

    /// TLS loopback ports that no peer is using: drops packets entering the WireGuard port from them
    /// (design/mesh.md section 5.3). Called before performing switches: the port switched to TLS is opened
    /// first, and the port switched away from is blocked afterwards. On failure, retried on the next
    /// advance.
    fn guard_idle_tls(&mut self, events: &mut impl EventSink) {
        let (Some(prober), Some(interface)) = (self.prober.as_mut(), self.interface.as_ref())
        else {
            return;
        };
        let in_use: BTreeSet<SocketAddr> = prober
            .peer_ids()
            .filter_map(|(id, _)| prober.endpoint(id))
            .collect();
        let idle: Vec<u16> = self
            .tls_endpoints
            .difference(&in_use)
            .map(SocketAddr::port)
            .collect();
        if self.tls_guarded.as_ref() == Some(&idle)
            || (self.tls_guarded.is_none() && self.tls_endpoints.is_empty())
        {
            return;
        }
        match self.dataplane.guard_tls_ports(interface.listen_port, &idle) {
            Ok(()) => {
                prober.set_guarded(&idle);
                self.tls_guarded = Some(idle);
            }
            Err(e) => {
                prober.set_guarded(&[]);
                self.tls_guarded = None;
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
            }
        }
    }

    /// Access control is not in place, or this machine is not admitted: no communication with any peer.
    fn remove_peers(&mut self, events: &mut impl EventSink) {
        self.admits_peers = false;
        if self.write_peers(&[], events) {
            self.report_peers(events);
        }
    }

    fn sync_peers(&mut self, events: &mut impl EventSink) {
        if self.write_peers(&self.peer_specs(), events) {
            self.report_peers(events);
        }
    }

    fn report_peers(&self, events: &mut impl EventSink) {
        events.emit(Event::PeersApplied {
            peers: self.configured.len(),
        });
    }

    /// Whether the data plane took them.
    fn write_peers(&mut self, peers: &[PeerSpec], events: &mut impl EventSink) -> bool {
        match self.dataplane.sync_peers(peers) {
            Ok(()) => {
                self.configured = peers.iter().map(|p| p.public_key).collect();
                true
            }
            Err(e) => {
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
                false
            }
        }
    }

    /// A peer is probing at high frequency the better path it just switched away from because of a failure
    /// (design/mesh.md section 7), or is waiting for a re-handshake to complete (section 8.4): the runtime
    /// must advance more densely than [`crate::path::FAST_RECOVERY_INTERVAL`].
    pub fn needs_fine_ticks(&self, now: Instant) -> bool {
        self.prober
            .as_ref()
            .is_some_and(|p| p.needs_fine_ticks(now))
    }

    /// Whether the local clock error is within 2 seconds (design/mesh.md section 8.4), updated periodically
    /// by the runtime.
    pub fn set_clock_trusted(&mut self, trusted: bool) {
        self.clock_trusted = trusted;
        if let Some(prober) = self.prober.as_mut() {
            prober.set_clock_trusted(trusted);
        }
    }

    /// Called periodically (about every 100 ms): reads peer state, corrects endpoints, advances path
    /// selection, and returns the probes to send.
    pub(crate) fn tick(
        &mut self,
        now: Instant,
        now_ms: u64,
        events: &mut impl EventSink,
    ) -> Vec<Outgoing> {
        self.retry_due(now, events);
        if self.interface.is_none() {
            return Vec::new();
        }
        if self
            .routes_checked_at
            .is_none_or(|t| now.saturating_duration_since(t) >= ROUTES_RECHECK)
        {
            self.update_routes(now, events);
        }
        // A gateway's forwarding can be turned off, or a firewall loaded that drops it, while it runs
        let forwarding = matches!(&self.ingress, Some(Some(_)));
        if forwarding
            && self.retry.is_none()
            && self
                .ingress_at
                .is_none_or(|t| now.saturating_duration_since(t) >= FORWARDING_RECHECK)
        {
            self.ingress = None;
            let mut watch = FailureWatch {
                inner: &mut *events,
                failed: false,
            };
            self.apply_ingress(&mut watch);
            // Retried as a whole with the desired state in effect, as after a failed apply, so the
            // problem goes once a retry succeeds
            if watch.failed
                && let Ok(Some(doc)) = self.trust.accepted()
                && let Ok(desired) = DesiredMesh::from_doc(doc)
            {
                self.retry = Some(Retry {
                    desired,
                    due: now + RETRY_FIRST,
                    delay: RETRY_FIRST,
                });
            }
        }
        // Also read when a re-handshake's confirmation is due: decide whether to re-handshake again based on
        // the handshake state just read
        let handshake_due = self.prober.as_ref().is_some_and(|p| p.handshake_due(now));
        if handshake_due
            || self
                .last_stats
                .is_none_or(|t| now.saturating_duration_since(t) >= STATS_INTERVAL)
        {
            self.last_stats = Some(now);
            self.check_peers(now, events);
        }
        let Some(prober) = self.prober.as_mut() else {
            return Vec::new();
        };
        let (out, switches) = prober.tick(now, now_ms);
        for event in prober.take_events() {
            events.emit(event);
        }
        if let Some(blocked) = prober.take_blocked_change()
            && let Err(reason) = self.trust.save_blocked(blocked)
        {
            events.emit(Event::TrustStoreFailed { reason });
        }
        self.guard_idle_tls(events);
        self.carry_out(switches, now, now_ms, events);
        let mut out = out;
        out.extend(self.tell_restart(now, now_ms));
        out
    }

    /// Reads each peer's traffic and endpoint: peers with traffic are probed at the frequency of section 7;
    /// when the decider finds the endpoint changed by roaming it changes it back (section 8.3).
    /// Carries out switches: a re-handshake removes the peer and adds it back with the new endpoint,
    /// another switch only moves its endpoint.
    fn carry_out(
        &mut self,
        switches: Vec<Switch>,
        now: Instant,
        now_ms: u64,
        events: &mut impl EventSink,
    ) {
        for switch in switches {
            // Without a key there is no peer to move: it is added where the path layer is by then
            if !self.keys.contains_key(&switch.public_key) {
                continue;
            }
            let result = if switch.rehandshake {
                let member = self.members.get(&switch.peer);
                match member.and_then(|m| self.member_peer(m, Some(switch.to.endpoint()))) {
                    Some(spec) => {
                        let result = self.dataplane.rehandshake(&spec);
                        if result.is_ok() {
                            self.rehandshaked_at.insert(switch.public_key, now_ms);
                        }
                        result
                    }
                    None => continue,
                }
            } else {
                self.dataplane
                    .set_endpoint(&switch.public_key, switch.to.endpoint())
            };
            let silent = self
                .prober
                .as_ref()
                .is_some_and(|p| p.is_silent(&switch.peer, now));
            match result {
                // No change of the pair's state: it looks for the peer on one path after the other
                Ok(()) if silent => {
                    tracing::debug!(node_id = %switch.peer, to = %route_label(&switch.to), "looking for the peer")
                }
                Ok(()) => events.emit(Event::PathSwitched {
                    node_id: switch.peer,
                    to: route_label(&switch.to),
                    reason: switch.reason,
                    rehandshake: switch.rehandshake,
                }),
                Err(e) => events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                }),
            }
        }
    }

    fn check_peers(&mut self, now: Instant, events: &mut impl EventSink) {
        let Some(prober) = self.prober.as_mut() else {
            return;
        };
        let stats = match self.dataplane.peer_stats() {
            Ok(stats) => stats,
            Err(e) => {
                events.emit(Event::DataPlaneFailed {
                    reason: e.to_string(),
                });
                return;
            }
        };
        let by_key: HashMap<X25519PublicKey, NodeId> = prober
            .peer_ids()
            .map(|(id, key)| (*key, id.clone()))
            .collect();
        self.rehandshaked_at
            .retain(|key, _| stats.iter().any(|s| s.public_key == *key));
        self.traffic
            .retain(|key, _| stats.iter().any(|s| s.public_key == *key));
        for stat in stats {
            let Some(id) = by_key.get(&stat.public_key) else {
                // A device linked with this machine: only its traffic is recorded, for the status
                if self
                    .devices
                    .linked()
                    .any(|d| d.public_key == stat.public_key)
                {
                    let traffic = self.traffic.entry(stat.public_key).or_default();
                    if traffic.rx_bytes != stat.rx_bytes {
                        traffic.last_rx = Some(now);
                    }
                    traffic.rx_bytes = stat.rx_bytes;
                    traffic.tx_bytes = stat.tx_bytes;
                    traffic.endpoint = stat.endpoint;
                    traffic.obfs = stat.port == crate::dataplane::UdpPort::Obfs;
                    traffic.last_handshake = stat.last_handshake;
                }
                continue;
            };
            let before = self
                .traffic
                .get(&stat.public_key)
                .map(|t| (t.rx_bytes, t.tx_bytes));
            let traffic = self.traffic.entry(stat.public_key).or_default();
            if before.is_some_and(|(rx, _)| rx != stat.rx_bytes) {
                traffic.last_rx = Some(now);
            }
            if before.is_some_and(|(_, tx)| tx != stat.tx_bytes) {
                traffic.last_tx = Some(now);
            }
            traffic.rx_bytes = stat.rx_bytes;
            traffic.tx_bytes = stat.tx_bytes;
            traffic.endpoint = stat.endpoint;
            traffic.obfs = stat.port == crate::dataplane::UdpPort::Obfs;
            traffic.last_handshake = stat.last_handshake;
            // A handshake the clock puts ahead is as fresh
            let session = stat.last_handshake.is_some_and(|t| {
                SystemTime::now()
                    .duration_since(t)
                    .map_or(true, |age| age < SESSION_LIFE)
            });
            prober.on_wireguard(id, stat.endpoint, stat.port, session, now);
            prober.on_counts(id, now, counts_of(&stat));
            prober.on_usage(id, now, counts_of(&stat), session);
            if before.is_some_and(|(rx, _)| rx != stat.rx_bytes) {
                prober.on_receive(id, now);
            }
            if handshake_since(
                stat.last_handshake,
                self.rehandshaked_at.get(&stat.public_key).copied(),
            ) {
                prober.on_handshake(id);
            }
            let Some(want) = prober.desired_endpoint(id) else {
                continue;
            };
            if stat.endpoint != Some(want) {
                match self.dataplane.set_endpoint(&stat.public_key, want) {
                    Ok(()) => events.emit(Event::EndpointCorrected {
                        node_id: id.clone(),
                        from: stat.endpoint,
                        to: want,
                    }),
                    Err(e) => events.emit(Event::DataPlaneFailed {
                        reason: e.to_string(),
                    }),
                }
            }
        }
    }

    /// Snapshot of local status (design/status.md section 6). `now` and `wall` are the same moment. Problems,
    /// recent events, and the time and reason of switches are filled in by
    /// [`crate::status::Recorder::fill`].
    pub fn status(&self, now: Instant, wall: SystemTime, started_at: Timestamp) -> StatusDoc {
        let relays: HashMap<KeyId, &NodeId> = self
            .members
            .members()
            .keys()
            .map(|id| (KeyId::of(id.as_str().as_bytes()), id))
            .collect();
        let node_ref = |key: &KeyId| {
            relays.get(key).map(|id| NodeRef {
                id: (*id).clone(),
                name: self.names.get(*id).cloned(),
            })
        };
        // Where WireGuard sees a peer that reaches this machine through the relay on it
        let own_relay = self
            .relay
            .as_ref()
            .map(|r| SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), r.port));
        let path_status = |route: Route, kind: PathKind, punched: bool| PathStatus {
            kind: kind_doc(kind),
            relay: match &route {
                Route::Relay { relay, .. } => node_ref(relay),
                Route::Direct(_) => None,
            },
            endpoint: Some(self.shown_endpoint(&route, kind)),
            punched,
            since: None,
            reason: None,
        };
        let me = self.members.get(&self.node_id);
        let node = NodeStatus {
            id: self.node_id.clone(),
            name: self.names.get(&self.node_id).cloned(),
            admitted: me.is_some(),
            mesh: me.map(mesh_addrs).unwrap_or_default(),
            edge: me.map(edge_addrs).unwrap_or_default(),
            routes: self.routes.of(&self.node_id).to_vec(),
            serve: self.served().iter().map(|p| p.port).collect(),
            limits: self.limits.clone(),
            reachability: self.reachability,
            dataplane: self.dataplane.kind(),
            listen_port: self.interface.as_ref().map(|i| i.listen_port),
            nat: self
                .prober
                .as_ref()
                .filter(|_| self.reachability == Reachability::DialOnly)
                .map(|p| {
                    let own = p.own_nat(now);
                    NatStatus {
                        kind: match own.nat {
                            NatType::Cone => NatKind::Cone,
                            NatType::Symmetric => NatKind::Symmetric,
                            NatType::Unknown => NatKind::Unknown,
                        },
                        ipv4: own.v4.map(SocketAddr::V4),
                        ipv6: own.v6.map(SocketAddr::V6),
                    }
                }),
            lan: crate::lan::addresses(
                &self
                    .interface
                    .as_ref()
                    .map(|i| {
                        i.spec
                            .addresses
                            .iter()
                            .filter_map(|a| IpPrefix::containing(a.addr, a.prefix_len))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            ),
            clock_trusted: self.clock_trusted,
            started_at,
        };
        let recent = |t: Option<Instant>| {
            t.is_some_and(|t| now.saturating_duration_since(t) < ACTIVE_WINDOW)
        };
        let peers = self
            .members
            .members()
            .values()
            .filter(|m| m.node_id != self.node_id)
            .map(|m| {
                let view = self
                    .prober
                    .as_ref()
                    .and_then(|p| p.peer_view(&m.node_id, now));
                let traffic = self.traffic.get(&m.mesh_public_key);
                let last_rx = traffic.and_then(|t| t.last_rx);
                let ever_received = last_rx.is_some()
                    || traffic.is_some_and(|t| t.rx_bytes > 0 || t.last_handshake.is_some());
                let linked = view.as_ref().is_some_and(|v| v.linked);
                let key = view.as_ref().map(|v| v.key).unwrap_or_default();
                let state = if recent(last_rx) {
                    PeerState::Connected
                } else if !linked {
                    PeerState::NoPath
                } else if key.agreed_at.is_none() {
                    PeerState::Connecting
                } else if recent(traffic.and_then(|t| t.last_tx)) {
                    if ever_received {
                        PeerState::Unreachable
                    } else {
                        PeerState::Connecting
                    }
                } else {
                    PeerState::Idle
                };
                let role = linked.then(|| match view.as_ref().and_then(|v| v.role) {
                    Some(Role::Decide | Role::DecideTogether) => PeerRole::Decider,
                    Some(Role::FollowTogether) | None => PeerRole::Follower,
                });
                let candidates = view.as_ref().map(|v| &v.candidates[..]).unwrap_or_default();
                let path = match candidates
                    .iter()
                    .find(|c| c.state == CandidateState::Current)
                {
                    Some(c) => Some(path_status(c.route, c.kind, c.punched)),
                    // Following through roaming: which of this machine's candidates WireGuard's current endpoint is,
                    // the relay on this machine, or another relay's own address (section 5.1); otherwise it is
                    // direct. A peer reaching this machine's obfuscated port sends from its own WireGuard port,
                    // so a direct path is obfuscated when the endpoint came in on that port (design/status.md
                    // section 6)
                    None => traffic.and_then(|t| t.endpoint.map(|e| (e, t.obfs))).map(
                        |(endpoint, obfs)| {
                            let (route, kind) = view
                                .as_ref()
                                .and_then(|v| {
                                    v.routes.iter().find(|(r, _)| r.endpoint() == endpoint)
                                })
                                .copied()
                                .or_else(|| {
                                    (Some(endpoint) == own_relay).then(|| {
                                        let relay = KeyId::of(self.node_id.as_str().as_bytes());
                                        (Route::Relay { relay, endpoint }, PathKind::Relay)
                                    })
                                })
                                .or_else(|| {
                                    self.relay_addresses.get(&endpoint).map(|&(relay, kind)| {
                                        (Route::Relay { relay, endpoint }, kind)
                                    })
                                })
                                .unwrap_or((Route::Direct(endpoint), PathKind::Direct));
                            let kind = match kind {
                                PathKind::Lan | PathKind::Direct if obfs => PathKind::DirectObfs,
                                kind => kind,
                            };
                            path_status(route, kind, false)
                        },
                    ),
                };
                let tunnel = view.as_ref().and_then(|v| v.tunnel);
                PeerStatus {
                    id: m.node_id.clone(),
                    name: self.names.get(&m.node_id).cloned(),
                    mesh: mesh_addrs(m),
                    edge: edge_addrs(m),
                    routes: self.routes.of(&m.node_id).to_vec(),
                    state,
                    role,
                    path,
                    rtt_ms: tunnel.and_then(|t| t.rtt_ms),
                    loss: tunnel.and_then(|t| t.loss),
                    jitter_ms: tunnel.and_then(|t| t.rtt_ms.map(|_| t.jitter_ms)),
                    last_handshake: traffic
                        .and_then(|t| t.last_handshake)
                        .map(status::timestamp),
                    key_agreed: key
                        .agreed_at
                        .filter(|_| linked)
                        .map(|t| status::wall_time(now, wall, t)),
                    last_received: last_rx.map(|t| status::wall_time(now, wall, t)),
                    rx_bytes: traffic.map_or(0, |t| t.rx_bytes),
                    tx_bytes: traffic.map_or(0, |t| t.tx_bytes),
                    candidates: candidates
                        .iter()
                        .map(|c| CandidateStatus {
                            kind: kind_doc(c.kind),
                            relay: match &c.route {
                                Route::Relay { relay, .. } => node_ref(relay),
                                Route::Direct(_) => None,
                            },
                            endpoint: self.shown_endpoint(&c.route, c.kind),
                            punched: c.punched,
                            rtt_ms: c.rtt_ms,
                            loss: c.loss,
                            state: match c.state {
                                CandidateState::Current => CandidateStateDoc::Current,
                                CandidateState::Ok => CandidateStateDoc::Ok,
                                CandidateState::Failing => CandidateStateDoc::Failing,
                                CandidateState::Untested => CandidateStateDoc::Untested,
                                CandidateState::Blocked => CandidateStateDoc::Blocked,
                            },
                            chosen: c.chosen,
                        })
                        .collect(),
                }
            })
            .collect();
        let relay = self.relay.as_ref().map(|a| RelayStatus {
            port: a.port,
            tls_port: a.tls_port,
            quic_port: a.quic_port,
            proxied: a.proxied,
            members: a.members.len(),
            links: a.links.len(),
            fingerprint: self.relay_fetched.map(|(f, _)| f),
            fetched_at: self
                .relay_fetched
                .map(|(_, at)| status::wall_time(now, wall, at)),
        });
        let devices: Vec<status::DeviceStatus> = self
            .devices
            .linked()
            .map(|d| {
                let traffic = self.traffic.get(&d.public_key);
                status::DeviceStatus {
                    credential: d.credential_id.clone(),
                    name: d.name.clone(),
                    mesh: d.addrs().to_vec(),
                    relay: NodeRef {
                        id: d.relay.clone(),
                        name: self.names.get(&d.relay).cloned(),
                    },
                    endpoint: traffic.and_then(|t| t.endpoint),
                    last_handshake: traffic
                        .and_then(|t| t.last_handshake)
                        .map(status::timestamp),
                    rx_bytes: traffic.map_or(0, |t| t.rx_bytes),
                    tx_bytes: traffic.map_or(0, |t| t.tx_bytes),
                }
            })
            .collect();
        StatusDoc {
            v: status::VERSION,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            node,
            relay,
            devices,
            config: ConfigStatus {
                applied_at: self.applied_at.map(|t| status::wall_time(now, wall, t)),
                access_rules_version: self.access.version(),
            },
            peers,
            problems: self.key_problems(now, wall),
            events: Vec::new(),
        }
    }

    /// The peers that are heard and answer no key request (design/mesh.md section 4.3).
    fn key_problems(&self, now: Instant, wall: SystemTime) -> Vec<status::Problem> {
        let Some(prober) = self.prober.as_ref() else {
            return Vec::new();
        };
        prober
            .peer_ids()
            .filter_map(|(id, _)| {
                let key = prober.peer_view(id, now)?.key;
                Some(status::Problem {
                    kind: status::ProblemKind::KeyExchange,
                    node: Some(NodeRef {
                        id: id.clone(),
                        name: self.names.get(id).cloned(),
                    }),
                    at: status::wall_time(now, wall, key.failing_since?),
                    reason: match key.agreed_at {
                        Some(_) => {
                            "it answers probes and no key request; its last key stays in use"
                        }
                        None => "it answers probes and no key request, so there is no connection",
                    }
                    .to_owned(),
                })
            })
            .collect()
    }

    /// The address shown in local status: a relay reached through a transport shows its TLS or
    /// obfuscated address, not the transport's loopback port.
    fn shown_endpoint(&self, route: &Route, kind: PathKind) -> SocketAddr {
        let endpoint = route.endpoint();
        match kind {
            PathKind::RelayTls
            | PathKind::RelayQuic
            | PathKind::RelayObfs
            | PathKind::DirectObfs => self.tls_relays.get(&endpoint).copied().unwrap_or(endpoint),
            _ => endpoint,
        }
    }

    /// Handles one of the mesh's messages and returns the reply to send. A key it agreed on is in the
    /// data plane when this returns.
    pub(crate) fn on_packet(
        &mut self,
        kind: Incoming,
        from: SocketAddr,
        data: &[u8],
        at: Instant,
        now_ms: u64,
        events: &mut impl EventSink,
    ) -> Vec<Outgoing> {
        let Some(prober) = self.prober.as_mut() else {
            return Vec::new();
        };
        // Both ends compare what they had counted when the packet passed, so they are read now. A
        // failed read shows at the next regular one
        if kind == Incoming::Tunnel
            && prober.needs_counts(from, data, at)
            && let Ok(stats) = self.dataplane.peer_stats()
        {
            let ids: Vec<(NodeId, X25519PublicKey)> = prober
                .peer_ids()
                .map(|(id, key)| (id.clone(), *key))
                .collect();
            for (id, key) in ids {
                if let Some(stat) = stats.iter().find(|s| s.public_key == key) {
                    prober.on_counts(&id, at, counts_of(stat));
                }
            }
        }
        let out = prober.on_packet(kind, from, data, at, now_ms);
        self.install_keys(now_ms, events);
        out
    }
}

fn counts_of(stat: &PeerStat) -> Counts {
    Counts {
        rx: stat.rx_bytes,
        tx: stat.tx_bytes,
    }
}

fn kind_doc(kind: PathKind) -> PathKindDoc {
    match kind {
        PathKind::Lan => PathKindDoc::Lan,
        PathKind::Direct => PathKindDoc::Direct,
        PathKind::Relay => PathKindDoc::Relay,
        PathKind::DirectObfs => PathKindDoc::DirectObfs,
        PathKind::RelayObfs => PathKindDoc::RelayObfs,
        PathKind::RelayQuic => PathKindDoc::RelayQuic,
        PathKind::RelayTls => PathKindDoc::RelayTls,
    }
}

fn mesh_addrs(m: &Member) -> Vec<IpAddr> {
    vec![IpAddr::V4(m.addresses.ipv4), IpAddr::V6(m.addresses.ipv6)]
}

fn edge_addrs(m: &Member) -> Vec<IpAddr> {
    m.edge
        .iter()
        .flat_map(|e| [IpAddr::V4(e.addresses.ipv4), IpAddr::V6(e.addresses.ipv6)])
        .collect()
}

fn route_label(route: &Route) -> String {
    match route {
        Route::Direct(e) => format!("direct {e}"),
        Route::Relay { endpoint, .. } => format!("relay {endpoint}"),
    }
}

fn interface_spec(me: &Member, desired: &DesiredMesh) -> InterfaceSpec {
    InterfaceSpec {
        name: INTERFACE_NAME.to_owned(),
        listen_port: desired.listen_port,
        mtu: MESH_MTU,
        addresses: vec![
            InterfaceAddress {
                addr: IpAddr::V4(me.addresses.ipv4),
                prefix_len: desired.prefixes.ipv4.prefix_len(),
            },
            InterfaceAddress {
                addr: IpAddr::V6(me.addresses.ipv6),
                prefix_len: desired.prefixes.ipv6.prefix_len(),
            },
        ],
    }
}

/// Whether a handshake has completed since the most recent re-handshake (`rehandshaked_ms`, Unix
/// milliseconds). With no re-handshake there is nothing to confirm; a handshake time earlier than the
/// re-handshake belongs to the old peer (state read between deciding and executing).
fn handshake_since(last_handshake: Option<SystemTime>, rehandshaked_ms: Option<u64>) -> bool {
    let done_ms = last_handshake.map(unix_ms);
    matches!((done_ms, rehandshaked_ms), (Some(done), Some(at)) if done >= at)
}

fn peer_spec(
    member: &Member,
    preshared_key: PresharedKey,
    routes: &[IpPrefix],
    own: Reachability,
    endpoint: Option<SocketAddr>,
) -> PeerSpec {
    // The mesh address, the Edge address when there is an `edge` role, and the prefixes it advertises
    // (design/mesh.md section 4)
    let edge = member.edge.iter().map(|e| e.addresses);
    PeerSpec {
        public_key: member.mesh_public_key,
        preshared_key,
        allowed_ips: std::iter::once(member.addresses)
            .chain(edge)
            .flat_map(|a| [IpAddr::V4(a.ipv4), IpAddr::V6(a.ipv6)])
            .map(IpPrefix::host)
            .chain(routes.iter().copied())
            .collect(),
        endpoint,
        persistent_keepalive: (own == Reachability::DialOnly).then_some(DIAL_ONLY_KEEPALIVE_SECS),
    }
}

/// A device linked with this machine (design/devices.md section 6): WireGuard keeps the address its
/// packets come from; it is not a member, so it gets no keepalive and the path layer leaves it alone.
fn device_peer(device: &Device, endpoint: Option<SocketAddr>) -> Option<PeerSpec> {
    Some(PeerSpec {
        public_key: device.public_key,
        preshared_key: device.preshared_key.clone()?,
        allowed_ips: device.addrs().into_iter().map(IpPrefix::host).collect(),
        endpoint,
        persistent_keepalive: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::VecSink;
    use crate::kex::Exchange;
    use crate::store::MemoryBackend;
    use crate::testutil::{
        FAKE_AUTO_PORT, FakeDataPlane, Mesh, allow, mesh_key, node_id, validated,
    };
    use nett_trust::revocation::Revocation;

    fn engine(me: u8) -> Engine<FakeDataPlane> {
        Engine::new(
            node_id(me),
            PrivateKey::from_bytes([me; 32]),
            FakeDataPlane::new(mesh_key(me)),
        )
    }

    fn peer_keys(e: &Engine<FakeDataPlane>) -> Vec<u8> {
        e.dataplane
            .peers
            .as_ref()
            .expect("peers applied")
            .iter()
            .map(|p| p.public_key.as_bytes()[0])
            .collect()
    }

    fn rejected(events: &VecSink) -> Vec<Option<NodeId>> {
        events
            .0
            .iter()
            .filter_map(|e| match e {
                Event::MemberRejected { node_id, .. } => Some(node_id.clone()),
                _ => None,
            })
            .collect()
    }

    /// A device is a WireGuard peer of the machines its links name, and of no other: no machine
    /// decrypts its traffic for another, and no member's peer carries its addresses (ADR 0008)
    #[test]
    fn a_linked_device_is_a_peer_of_its_own() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let materials = || {
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ]
        };
        let device = crate::testutil::device_addresses(9);
        let hosts = [
            IpPrefix::host(IpAddr::V4(device.ipv4)),
            IpPrefix::host(IpAddr::V6(device.ipv6)),
        ];
        let peers_of = |me: u8, linked: bool| {
            let mut doc = mesh.desired(me, materials());
            doc.devices = vec![if linked {
                mesh.linked_device(9, 1)
            } else {
                mesh.device(9, 1)
            }];
            let mut e = engine(me);
            e.apply(&validated(doc), &mut VecSink::default())
                .expect("accepted");
            let calls = &e.dataplane.calls;
            let filter_at = calls.iter().position(|c| *c == "apply_filter");
            let peers_at = calls.iter().position(|c| *c == "sync_peers");
            assert!(filter_at < peers_at, "{calls:?}");
            assert!(e.dataplane.ingress.is_none(), "nothing is forwarded for it");
            // A device filters nothing, so this machine applies the rules to what it opens to one
            let filter = e.dataplane.filter.clone().expect("filter");
            assert_eq!(filter.devices, hosts);
            assert_eq!(
                e.whois(IpAddr::V4(device.ipv4)).kind,
                status::WhoisKind::Device
            );
            assert_eq!(e.device_sources().is_empty(), !linked);
            e.dataplane.peers.clone().expect("peers")
        };
        let is_device = |p: &&PeerSpec| p.public_key == crate::testutil::device_key(9);
        // The relay's machine, and another one
        for me in [1, 2] {
            let peers = peers_of(me, true);
            assert_eq!(peers.len(), 3);
            let peer = peers.iter().find(is_device).expect("device peer");
            assert_eq!(peer.allowed_ips, hosts);
            assert_eq!((peer.endpoint, peer.persistent_keepalive), (None, None));
            assert!(
                peers
                    .iter()
                    .filter(|p| !is_device(p))
                    .all(|p| hosts.iter().all(|h| !p.allowed_ips.contains(h)))
            );
        }
        // A machine not linked with it has no peer for it
        let peers = peers_of(3, false);
        assert_eq!(peers.len(), 2);
        assert!(!peers.iter().any(|p| is_device(&p)));
        assert!(
            peers
                .iter()
                .all(|p| hosts.iter().all(|h| !p.allowed_ips.contains(h)))
        );
    }

    /// Nothing dials a `dial-only` machine, so it probes the relay of the devices linked with it, and
    /// starts with that relay as their endpoint; afterwards WireGuard's roaming keeps the endpoint
    /// (design/devices.md sections 6 and 7)
    #[test]
    fn a_dial_only_machine_reaches_its_devices_through_their_relay() {
        use crate::config::{DeviceRelayDoc, ProbeToken};
        let mesh = Mesh::new(&[1, 2]);
        let relay: SocketAddr = "192.0.2.1:41822".parse().expect("addr");
        let mut doc = mesh.desired(2, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.devices = vec![mesh.linked_device(9, 1)];
        doc.device_relays = vec![DeviceRelayDoc {
            relay: node_id(1),
            endpoint: relay,
            token: ProbeToken([7; 32]),
        }];
        let mut e = engine(2);
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        let endpoint = |e: &Engine<FakeDataPlane>| {
            let peers = e.dataplane.peers.as_ref().expect("peers");
            peers
                .iter()
                .find(|p| p.public_key == crate::testutil::device_key(9))
                .expect("device peer")
                .endpoint
        };
        assert_eq!(endpoint(&e), Some(relay));
        let out = e.tick(Instant::now(), 0, &mut events);
        assert!(
            out.iter()
                .any(|o| matches!(o, Outgoing::WgPort { to, .. } if *to == relay)),
            "the relay is probed from the WireGuard port"
        );
        // Applied again, the endpoint is left to WireGuard
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert_eq!(endpoint(&e), None);
    }

    /// The relay gets the keys of the devices whose credentials this machine verified, without a
    /// probe token or address; a link of one it did not verify goes with it (hard rule 4)
    #[test]
    fn the_relay_assignment_names_only_verified_devices() {
        use crate::config::{ProbeToken, RelayDeviceDoc, RelayDoc, RelayMemberDoc};
        use crate::testutil::{credential_id, device_key};
        let mesh = Mesh::new(&[1, 2]);
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.devices = vec![mesh.linked_device(9, 1), mesh.forged_device(10, 1)];
        let device = |n: u8| RelayDeviceDoc {
            credential: credential_id(n),
            links: vec![node_id(1), node_id(2)],
        };
        doc.relay = Some(RelayDoc {
            port: 41822,
            tls_port: None,
            proxied: None,
            quic_port: None,
            members: [1, 2]
                .map(|n| RelayMemberDoc {
                    node: node_id(n),
                    address: None,
                    token: ProbeToken([n; 32]),
                    obfs: None,
                })
                .into(),
            links: vec![[node_id(1), node_id(2)]],
            devices: vec![device(9), device(10)],
            obfs: None,
        });
        let mut e = engine(1);
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        let assignment = e.relay_assignment().expect("this machine relays");
        let devices: Vec<_> = assignment
            .members
            .iter()
            .filter(|m| m.token.is_none())
            .map(|m| (m.public_key, m.address))
            .collect();
        assert_eq!(devices, [(device_key(9), None)]);
        assert_eq!(
            assignment.links,
            [
                [mesh_key(1), mesh_key(2)],
                [device_key(9), mesh_key(1)],
                [device_key(9), mesh_key(2)],
            ]
        );
    }

    /// Devices and aliases resolve only to what this machine verified, and an alias never hides a
    /// member or a device (design/names-and-diagnostics.md section 2); a machine forwards the queries
    /// of the devices linked with it only (section 2.1)
    #[test]
    fn devices_and_aliases_resolve_to_what_was_verified() {
        use crate::config::AliasTarget;
        use crate::dns::Addrs;
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.router_material(2, 1),
                mesh.material(3, 1),
            ],
        );
        doc.advertised_routes = vec![mesh.sign(&mesh.routes_doc(2, 1, &["192.0.2.0/24"]))];
        doc.devices = vec![mesh.linked_device(20, 1)];
        let alias = |n: &str| -> NodeName { n.parse().expect("name") };
        doc.aliases = [
            (alias("grafana"), AliasTarget::Node(node_id(2))),
            (
                alias("printer"),
                AliasTarget::Address("192.0.2.10".parse().expect("ip")),
            ),
            (
                alias("outside"),
                AliasTarget::Address("198.51.100.1".parse().expect("ip")),
            ),
            (alias("ghost"), AliasTarget::Node(node_id(9))),
            (alias("node-3"), AliasTarget::Node(node_id(2))),
            (alias("device-20"), AliasTarget::Node(node_id(3))),
        ]
        .into();
        let mut linked = engine(1);
        linked
            .apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        let names = linked.name_table();
        let addrs = |n: u8| {
            let m = linked.members().get(&node_id(n)).expect("member").addresses;
            Addrs::both(m.ipv4, m.ipv6)
        };
        let device = crate::testutil::device_addresses(20);
        assert_eq!(names.get("grafana"), Some(&addrs(2)));
        assert_eq!(
            names.get("printer"),
            Some(&Addrs::one("192.0.2.10".parse().expect("ip")))
        );
        assert_eq!(names.get("outside"), None, "outside every verified route");
        assert_eq!(names.get("ghost"), None, "no admitted member");
        assert_eq!(
            names.get("node-3"),
            Some(&addrs(3)),
            "the member keeps its name"
        );
        assert_eq!(
            names.get("device-20"),
            Some(&Addrs::both(device.ipv4, device.ipv6)),
            "the device keeps its name"
        );
        assert_eq!(
            linked.device_sources(),
            [IpAddr::V4(device.ipv4), IpAddr::V6(device.ipv6)].into()
        );

        let mut other = doc;
        other.node_id = node_id(3);
        other.devices = vec![mesh.device(20, 1)];
        let mut member = engine(3);
        member
            .apply(&validated(other), &mut VecSink::default())
            .expect("accepted");
        assert!(member.device_sources().is_empty(), "not linked with it");
        assert_eq!(member.name_table().get("grafana"), Some(&addrs(2)));
    }

    #[test]
    fn a_gateway_whose_forwarding_breaks_lists_it_until_a_retry_succeeds() {
        let mesh = Mesh::new(&[1, 2]);
        let mut doc = mesh.desired(1, vec![mesh.router_material(1, 1), mesh.material(2, 1)]);
        doc.advertised_routes = vec![mesh.sign(&mesh.routes_doc(1, 1, &["192.0.2.0/24"]))];
        let mut e = engine(1);
        let mut events = VecSink::default();
        e.apply(&validated(doc), &mut events).expect("accepted");
        // Forwarding goes off after the gateway was set up: the next check finds it
        e.dataplane.fail_ingress = true;
        let start = Instant::now();
        e.tick(start + FORWARDING_RECHECK, 0, &mut events);
        assert!(
            events
                .0
                .iter()
                .any(|ev| matches!(ev, Event::DataPlaneFailed { .. }))
        );
        // Back on: the retry that follows succeeds and the problem goes
        e.dataplane.fail_ingress = false;
        e.tick(start + FORWARDING_RECHECK + RETRY_FIRST, 0, &mut events);
        assert!(
            events
                .0
                .iter()
                .any(|ev| matches!(ev, Event::DataPlaneRecovered)),
            "{:?}",
            events.0
        );
    }

    /// A desired state the running data plane does not suit is applied without what only the other
    /// one does, saved, and asks once for the process to start again (design/userspace.md section
    /// 4.2): on kernel WireGuard the obfuscated port waits for the userspace data plane.
    #[test]
    fn a_desired_state_for_the_other_data_plane_is_saved_and_asks_for_a_restart() {
        fn needs_userspace(desired: &DesiredMesh) -> Option<&'static str> {
            desired.obfs.is_some().then_some("an obfuscated port")
        }
        let mesh = Mesh::new(&[1, 2]);
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.reachability = Reachability::Public;
        let backend = crate::store::MemoryBackend::default();
        let mut e = engine(1)
            .with_trust_store(TrustStore::open(Box::new(backend.clone())))
            .with_data_plane_fit(needs_userspace);
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        assert!(!e.restart_wanted());

        doc.obfs = Some(crate::config::ObfsPortDoc {
            port: 30000,
            key: crate::config::ObfsSecret([5; 32]),
            padding: crate::config::ObfsPadding { min: 8, max: 64 },
        });
        for _ in 0..2 {
            e.apply(&validated(doc.clone()), &mut events)
                .expect("accepted");
        }
        assert!(e.restart_wanted());
        let count = |f: fn(&Event) -> bool| events.0.iter().filter(|ev| f(ev)).count();
        assert_eq!(count(|ev| matches!(ev, Event::DataPlaneChanges { .. })), 1);
        assert_eq!(
            count(|ev| matches!(ev, Event::DataPlaneFailed { .. })),
            0,
            "{:?}",
            events.0
        );
        assert!(e.dataplane.peers.as_ref().is_some_and(|p| !p.is_empty()));
        let mut store = TrustStore::open(Box::new(backend));
        assert_eq!(
            store.accepted().expect("readable").and_then(|d| d.obfs),
            doc.obfs
        );
    }

    #[test]
    fn a_revoked_credential_stays_revoked_after_a_restart() {
        let mesh = Mesh::new(&[1, 2]);
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.revocations = vec![nett_trust::revocation::Revocation::DeviceCredential {
            credential_id: crate::testutil::credential_id(9),
        }];
        let backend = crate::store::MemoryBackend::default();
        let mut e = engine(1).with_trust_store(TrustStore::open(Box::new(backend.clone())));
        e.apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        // Restarted, and given the credential without the revocation: it is still refused
        let mut e = engine(1).with_trust_store(TrustStore::open(Box::new(backend)));
        doc.revocations.clear();
        doc.devices = vec![mesh.linked_device(9, 1)];
        let mut events = VecSink::default();
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert!(
            events
                .0
                .iter()
                .any(|ev| matches!(ev, Event::DeviceRejected { .. })),
            "{:?}",
            events.0
        );
        assert!(
            !e.dataplane
                .peers
                .as_ref()
                .expect("peers")
                .iter()
                .any(|p| p.public_key == crate::testutil::device_key(9))
        );
    }

    #[test]
    fn configures_interface_and_admitted_peers() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ],
        );
        e.apply(&validated(doc), &mut events).expect("accepted");

        let iface = &e.dataplane.interfaces[0];
        assert_eq!(iface.name, "nett0");
        assert_eq!(iface.mtu, 1280);
        assert_eq!(iface.addresses[0].addr.to_string(), "100.88.0.1");
        assert_eq!(iface.addresses[0].prefix_len, 16);
        assert_eq!(iface.addresses[1].prefix_len, 48);

        let peers = e.dataplane.peers.as_ref().expect("peers");
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].public_key, mesh_key(2));
        assert_eq!(
            peers[0].endpoint,
            Some("192.0.2.2:41820".parse().expect("addr"))
        );
        assert_eq!(
            peers[0]
                .allowed_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["100.88.0.2/32", "fd00:88::2/128"]
        );
        assert_eq!(
            peers[0].persistent_keepalive,
            Some(DIAL_ONLY_KEEPALIVE_SECS)
        );
        assert!(events.0.contains(&Event::PeersApplied { peers: 2 }));
    }

    /// The TLS transport's configuration names the interface the underlay sockets are bound to
    /// at the time it fetches it, so its TLS connections take the same way out (design/userspace.md
    /// section 6.2).
    #[test]
    fn the_transport_config_carries_the_underlay_interface() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(e.transport_config().map(|c| c.interface), Some(None));
        e.dataplane.underlay_interface = Some(7);
        assert_eq!(e.transport_config().map(|c| c.interface), Some(Some(7)));
    }

    /// The relay on this machine reaches this machine's WireGuard on loopback, so a peer that reaches
    /// the relay over TLS reaches this machine without UDP between them (design/mesh.md section 5.1).
    #[test]
    fn the_relay_reaches_this_machine_on_its_wireguard_port_over_loopback() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.relay = Some(crate::config::RelayDoc {
            port: 41822,
            tls_port: Some(443),
            proxied: None,
            quic_port: None,
            members: [1, 2]
                .map(|n| crate::config::RelayMemberDoc {
                    node: node_id(n),
                    address: Some(SocketAddr::new([192, 0, 2, n].into(), 41820)),
                    token: crate::config::ProbeToken([n; 32]),
                    obfs: None,
                })
                .into(),
            links: vec![[node_id(1), node_id(2)]],
            devices: vec![],
            obfs: None,
        });
        let mut events = VecSink::default();
        e.apply(&validated(doc), &mut events).expect("accepted");
        let assignment = e.relay_assignment().expect("this machine relays");
        let address = |n: u8| {
            assignment
                .members
                .iter()
                .find(|m| m.public_key == mesh_key(n))
                .and_then(|m| m.address)
        };
        assert_eq!(address(1), Some("127.0.0.1:41820".parse().expect("addr")));
        assert_eq!(address(2), Some("192.0.2.2:41820".parse().expect("addr")));
    }

    #[test]
    fn without_a_port_the_assigned_one_is_reported_and_handed_to_the_transport() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.listen_port = None;
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        assert_eq!(e.dataplane.interfaces[0].listen_port, None);
        assert_eq!(e.interface().map(|i| i.listen_port), Some(FAKE_AUTO_PORT));
        assert!(events.0.contains(&Event::InterfaceReady {
            listen_port: FAKE_AUTO_PORT
        }));
        // The TLS transport gets the actual port, and before the peers are configured
        let at = |pred: &dyn Fn(&Event) -> bool| events.0.iter().position(pred);
        let transport = at(
            &|e| matches!(e, Event::TransportConfigChanged { config } if config.wireguard_port == FAKE_AUTO_PORT),
        );
        let peers = at(&|e| matches!(e, Event::PeersApplied { .. }));
        assert!(transport.expect("transport config") < peers.expect("peers"));
        // No further report when nothing has changed
        let mut again = VecSink::default();
        e.apply(&validated(doc), &mut again).expect("accepted");
        assert!(!again.0.iter().any(|e| matches!(
            e,
            Event::InterfaceReady { .. } | Event::TransportConfigChanged { .. }
        )));
    }

    #[test]
    fn access_rules_are_installed_before_peers() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(
            e.dataplane.calls,
            [
                "apply_edge",
                "apply_filter",
                "apply_ingress",
                "sync_peers",
                "sync_routes"
            ]
        );
        // Packets from member 2 to this machine's in-tunnel probe port are allowed (IPv4, IPv6), with no other
        // rules
        assert_eq!(e.dataplane.filter.as_ref().map(|f| f.rules.len()), Some(2));
        assert_eq!(e.dataplane.edge, None);
        // No reinstall when nothing has changed
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(
            e.dataplane.calls,
            [
                "apply_edge",
                "apply_filter",
                "apply_ingress",
                "sync_peers",
                "sync_routes",
                "sync_peers"
            ]
        );
    }

    /// The limits set on the machine take effect with no new desired state. A file that cannot be read
    /// refuses everything at start and changes nothing afterwards (ADR 0037)
    #[test]
    fn limits_are_installed_on_their_own_and_fail_closed() {
        let mesh = Mesh::new(&[1, 2]);
        let doc = || validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]));
        let refusals = |e: &Engine<FakeDataPlane>| -> Vec<Vec<crate::access::Match>> {
            let filter = e.dataplane.filter.as_ref().expect("a filter");
            let refused = filter.rules.iter().filter(|r| !r.accept);
            refused.map(|r| r.matches.clone()).collect()
        };
        let ssh = Limits {
            ports: vec!["22/tcp".parse().expect("port")],
            ..Limits::default()
        };
        let mut e = engine(1);
        let mut events = VecSink::default();
        e.set_limits(Ok(ssh.clone()), &mut events);
        assert!(
            e.dataplane.calls.is_empty(),
            "no filter before the interface"
        );
        e.apply(&doc(), &mut events).expect("accepted");
        assert_eq!(refusals(&e).len(), 1);

        // Lifted and set again while running; peers stay as they are
        e.dataplane.calls.clear();
        e.set_limits(Ok(Limits::default()), &mut events);
        assert!(refusals(&e).is_empty());
        e.set_limits(Ok(ssh), &mut events);
        e.set_limits(Err("not readable".into()), &mut events);
        assert_eq!(refusals(&e).len(), 1);
        assert_eq!(e.dataplane.calls, ["apply_filter", "apply_filter"]);

        let mut started = engine(1);
        started.set_limits(Err("not readable".into()), &mut events);
        started.apply(&doc(), &mut events).expect("accepted");
        assert_eq!(refusals(&started), [vec![crate::access::Match::Arriving]]);
        // Once the file can be read, it alone says what is refused
        started.set_limits(Ok(Limits::default()), &mut events);
        assert!(refusals(&started).is_empty());
    }

    #[test]
    fn failed_filter_falls_back_to_denying_new_inbound_connections() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.dataplane.fail_filter = Some(false);
        let mut events = VecSink::default();
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert_eq!(e.dataplane.filter, Some(FilterSpec::deny_all(vec![])));
        assert_eq!(peer_keys(&e), [2]);
        assert!(
            events
                .0
                .iter()
                .any(|ev| matches!(ev, Event::DataPlaneFailed { .. }))
        );
    }

    /// The interface cannot be created when the mesh starts (on Synology DSM the TUN device
    /// appeared 32 seconds after it): the desired state in effect is applied again, waiting twice as
    /// long each time up to 30 seconds, until the interface comes up, with no new desired state
    #[test]
    fn a_failed_interface_comes_up_on_a_retry() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.dataplane.fail_interface = 7;
        let mut events = VecSink::default();
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert!(e.interface().is_none());
        let failures = |events: &VecSink| {
            events
                .0
                .iter()
                .filter(|ev| matches!(ev, Event::DataPlaneFailed { .. }))
                .count()
        };
        assert_eq!(failures(&events), 1);

        // Ticks every 100 ms: attempts after 1, 2, 4, 8, 16, 30 and 30 more seconds
        let start = Instant::now();
        let mut attempts = Vec::new();
        for step in 1..=1200u64 {
            let at = start + Duration::from_millis(step * 100);
            let before = failures(&events);
            let up = e.interface().is_some();
            e.tick(at, step * 100, &mut events);
            if !up && (failures(&events) > before || e.interface().is_some()) {
                attempts.push(at.duration_since(start).as_secs());
            }
        }
        assert_eq!(attempts, [1, 3, 7, 15, 31, 61, 91]);
        assert!(e.interface().is_some(), "up after the eighth attempt");
        assert_eq!(peer_keys(&e), [2]);
        assert!(
            events
                .0
                .iter()
                .any(|ev| matches!(ev, Event::DataPlaneRecovered))
        );
        assert!(e.retry.is_none(), "nothing left to retry");
    }

    /// A new desired state replaces the one waiting for a retry, and applying it successfully leaves
    /// nothing to retry
    #[test]
    fn a_new_desired_state_replaces_a_pending_retry() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.dataplane.fail_interface = 1;
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        assert!(e.retry.is_some());
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert!(e.interface().is_some());
        assert!(e.retry.is_none());
    }

    #[test]
    fn no_peers_when_no_filter_can_be_installed() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.dataplane.fail_filter = Some(true);
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(e.dataplane.filter, None);
        assert_eq!(e.dataplane.peers, Some(vec![]));
    }

    #[test]
    fn a_node_serves_the_ports_of_its_own_admitted_policy_only() {
        use nett_trust::payload::ServedPort;
        let mesh = Mesh::new(&[1, 2]);
        let mut serving = mesh.policy(1, 1);
        serving.serve = vec![ServedPort::tcp(8080)];
        let members = vec![mesh.material_for(serving, mesh_key(1)), mesh.material(2, 1)];
        let mut own = engine(1);
        own.apply(
            &validated(mesh.desired(1, members.clone())),
            &mut VecSink::default(),
        )
        .expect("accepted");
        assert_eq!(own.served(), [ServedPort::tcp(8080)]);
        assert_eq!(
            own.status(Instant::now(), SystemTime::now(), Timestamp::now())
                .node
                .serve,
            [8080]
        );
        // Another member's served ports are its own business
        let mut other = engine(2);
        other
            .apply(
                &validated(mesh.desired(2, members)),
                &mut VecSink::default(),
            )
            .expect("accepted");
        assert!(other.served().is_empty());
        // A new policy version without the port stops serving it
        let members = vec![mesh.material(1, 2), mesh.material(2, 1)];
        own.apply(
            &validated(mesh.desired(1, members)),
            &mut VecSink::default(),
        )
        .expect("accepted");
        assert!(own.served().is_empty());
    }

    #[test]
    fn edge_addresses_are_routed_to_the_edge_node_and_rewritten_there() {
        let mesh = Mesh::new(&[1, 2]);
        let members = vec![mesh.edge_material(1, 1), mesh.material(2, 1)];
        let mut edge_node = engine(1);
        edge_node
            .apply(
                &validated(mesh.desired(1, members.clone())),
                &mut VecSink::default(),
            )
            .expect("accepted");
        let edge = edge_node.dataplane.edge.as_ref().expect("edge rules");
        assert_eq!(edge.addresses.ipv4.to_string(), "100.88.1.1");
        assert_eq!(edge.containers[0].to_string(), "172.17.0.0/16");

        let mut other = engine(2);
        other
            .apply(
                &validated(mesh.desired(2, members)),
                &mut VecSink::default(),
            )
            .expect("accepted");
        assert_eq!(other.dataplane.edge, None);
        let peers = other.dataplane.peers.as_ref().expect("peers");
        assert_eq!(
            peers[0]
                .allowed_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "100.88.0.1/32",
                "fd00:88::1/128",
                "100.88.1.1/32",
                "fd00:88::1:1/128"
            ]
        );
        // A source that is an Edge address with no rule allowing it is rejected: only in-tunnel probes are
        // allowed, and their source is the mesh address
        let edge_source: IpPrefix = "100.88.1.1/32".parse().expect("prefix");
        let filter = other.dataplane.filter.as_ref().expect("filter");
        assert!(!filter.rules.iter().any(|r| {
            r.accept
                && r.matches
                    .iter()
                    .any(|m| matches!(m, crate::access::Match::Source(s) if s.covers(&edge_source)))
        }));
    }

    #[test]
    fn advertised_routes_reach_peers_routes_filter_and_forwarding() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let members = vec![
            mesh.edge_material(1, 1),
            mesh.router_material(2, 1),
            mesh.material(3, 1),
        ];
        let with_routes = |me: u8| {
            let mut d = mesh.desired(me, members.clone());
            d.advertised_routes = vec![mesh.sign(&mesh.routes_doc(2, 1, &["192.0.2.10/32"]))];
            d.access_rules =
                Some(mesh.sign(&mesh.rules_doc(1, vec![allow("100.88.1.1/32", "192.0.2.10/32")])));
            validated(d)
        };
        let route: IpPrefix = "192.0.2.10/32".parse().expect("prefix");
        // The member whose Edge a rule lets reach the prefix: the peer's AllowedIPs and the routes on
        // the mesh interface both have it
        let mut edge = engine(1);
        edge.apply(&with_routes(1), &mut VecSink::default())
            .expect("accepted");
        let peer2 = edge
            .dataplane
            .peers
            .as_ref()
            .and_then(|p| p.iter().find(|p| p.public_key == mesh_key(2)).cloned())
            .expect("peer 2");
        assert!(peer2.allowed_ips.contains(&route));
        assert_eq!(edge.dataplane.routes, [route]);
        assert_eq!(edge.dataplane.ingress, None);

        // The smart gateway itself: forwards to its prefixes what the filter lets in, which is what a
        // rule names, and adds no route for its own prefixes
        let mut router = engine(2);
        router
            .apply(&with_routes(2), &mut VecSink::default())
            .expect("accepted");
        let ingress = router.dataplane.ingress.as_ref().expect("ingress");
        assert_eq!(ingress.routes, [route]);
        assert!(router.dataplane.routes.is_empty());
        let filter = router.dataplane.filter.as_ref().expect("filter");
        let to_route = |r: &crate::access::FilterRule| {
            r.accept
                && r.matches
                    .iter()
                    .any(|m| matches!(m, crate::access::Match::Destination(d) if d.covers(&route)))
        };
        assert_eq!(filter.rules.iter().filter(|r| to_route(r)).count(), 1);
        assert!(filter.rules.iter().filter(|r| to_route(r)).all(|r| {
            r.matches.contains(&crate::access::Match::Source(
                "100.88.1.1/32".parse().expect("prefix"),
            ))
        }));

        // A member no rule lets reach it routes nothing into the mesh
        let mut other = engine(3);
        other
            .apply(&with_routes(3), &mut VecSink::default())
            .expect("accepted");
        assert!(other.dataplane.routes.is_empty());
    }

    /// Every member installed a route for every advertised prefix, also one no rule let it reach:
    /// its traffic to that prefix, which went over its LAN before, went into the mesh and was
    /// dropped at the gateway. A member routes a prefix when an allow rule names one of its sources:
    /// its mesh addresses, its Edge address (design/mesh.md section 10)
    #[test]
    fn a_member_routes_only_the_prefixes_its_rules_let_it_reach() {
        let mesh = Mesh::new(&[1, 2, 3, 4, 5]);
        let members = vec![
            mesh.material(1, 1),
            mesh.router_material(2, 1),
            mesh.material(3, 1),
            mesh.material(4, 1),
            mesh.edge_material(5, 1),
        ];
        let (lan, host, other): (IpPrefix, IpPrefix, IpPrefix) = (
            "192.0.2.0/24".parse().expect("prefix"),
            "192.0.2.10/32".parse().expect("prefix"),
            "198.51.100.10/32".parse().expect("prefix"),
        );
        let doc = |me: u8| {
            let mut d = mesh.desired(me, members.clone());
            d.advertised_routes =
                vec![mesh.sign(&mesh.routes_doc(2, 1, &["192.0.2.0/24", "198.51.100.10/32"]))];
            d.devices = vec![mesh.linked_device(9, 4)];
            d.access_rules = Some(mesh.sign(&mesh.rules_doc(
                1,
                vec![
                    // A rule naming one host of the LAN routes the whole advertised prefix
                    allow("100.88.0.1/32", "192.0.2.10/32"),
                    allow("100.88.0.9/32", "198.51.100.10/32"),
                    allow("100.88.1.5/32", "198.51.100.10/32"),
                    allow("100.88.0.3/32", "100.88.0.2/32"),
                ],
            )));
            validated(d)
        };
        let routes = |me: u8| {
            let mut e = engine(me);
            e.apply(&doc(me), &mut VecSink::default())
                .expect("accepted");
            let allowed = e
                .dataplane
                .peers
                .as_ref()
                .and_then(|p| p.iter().find(|p| p.public_key == mesh_key(2)).cloned())
                .map(|p| p.allowed_ips)
                .unwrap_or_default();
            assert!(
                allowed.contains(&lan) && allowed.contains(&other),
                "replies from every prefix are accepted: {allowed:?}"
            );
            e.dataplane.routes
        };
        assert_eq!(routes(1), [lan], "its mesh address reaches {host}");
        assert_eq!(routes(3), [], "no rule names the prefixes");
        assert_eq!(
            routes(4),
            [],
            "a rule for a device linked with it is not its own"
        );
        assert_eq!(routes(5), [other], "its Edge address reaches it");
    }

    /// A member's own LAN was routed into the mesh when another member advertised it, and on Linux
    /// the route replaced the system's: once the routes were removed, the LAN had no route. A member
    /// does not route a prefix on its own networks, leaves a route the system already has, and
    /// takes the prefix up once that route or network goes (design/mesh.md section 10)
    #[test]
    fn a_member_leaves_its_own_networks_and_the_systems_routes_alone() {
        let mesh = Mesh::new(&[1, 2]);
        let mut d = mesh.desired(1, vec![mesh.material(1, 1), mesh.router_material(2, 1)]);
        d.advertised_routes = vec![mesh.sign(&mesh.routes_doc(
            2,
            1,
            &["192.0.2.0/24", "10.1.2.0/24", "198.51.100.10/32"],
        ))];
        d.access_rules = Some(mesh.sign(&mesh.rules_doc(
            1,
            vec![
                allow("100.88.0.1/32", "192.0.2.0/24"),
                allow("100.88.0.1/32", "10.1.2.0/24"),
                allow("100.88.0.1/32", "198.51.100.10/32"),
            ],
        )));
        let p = |s: &str| -> IpPrefix { s.parse().expect("prefix") };
        let mut e = engine(1);
        // On the LAN 192.0.2.0/24 itself, and on 10.1.0.0/16, which holds 10.1.2.0/24; the system
        // has its own route to 198.51.100.10/32
        e.dataplane.local_networks = vec![p("192.0.2.0/24"), p("10.1.0.0/16")];
        e.dataplane.system_routes = vec![p("198.51.100.10/32")];
        e.apply(&validated(d), &mut VecSink::default())
            .expect("accepted");
        assert!(e.dataplane.routes.is_empty(), "{:?}", e.dataplane.routes);

        // The machine leaves 192.0.2.0/24 and the other program's route goes: both are routed at the
        // next check
        e.dataplane.local_networks = vec![p("10.1.0.0/16")];
        e.dataplane.system_routes.clear();
        let start = Instant::now();
        e.tick(start + ROUTES_RECHECK, 0, &mut VecSink::default());
        assert_eq!(
            e.dataplane.routes,
            [p("192.0.2.0/24"), p("198.51.100.10/32")]
        );
    }

    /// The responder's names and `whois` come from the verified members: a name in the desired state
    /// for a node that is not admitted resolves to nothing (design/names-and-diagnostics.md).
    #[test]
    fn names_and_whois_follow_the_verified_members() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let members = vec![
            mesh.edge_material(1, 1),
            mesh.router_material(2, 1),
            mesh.material(3, 1),
        ];
        let mut d = mesh.desired(1, members);
        d.advertised_routes = vec![mesh.sign(&mesh.routes_doc(2, 1, &["192.0.2.10/32"]))];
        d.names.insert(node_id(9), "ghost".parse().expect("name"));
        let mut e = engine(1);
        e.apply(&validated(d), &mut VecSink::default())
            .expect("accepted");
        let names = e.name_table();
        let member2 = e.members().get(&node_id(2)).expect("member 2").addresses;
        assert_eq!(
            names.get("node-2"),
            Some(&crate::dns::Addrs::both(member2.ipv4, member2.ipv6))
        );
        assert!(
            !names.contains_key("ghost"),
            "a name for no admitted member"
        );
        assert_eq!(names.len(), 3);

        let who = e.whois(IpAddr::V4(member2.ipv4));
        assert_eq!(who.kind, status::WhoisKind::Member);
        assert_eq!(who.node.map(|n| n.id), Some(node_id(2)));
        let edge = e
            .members()
            .get(&node_id(1))
            .and_then(|m| m.edge.as_ref())
            .expect("edge")
            .addresses
            .ipv4;
        assert_eq!(e.whois(IpAddr::V4(edge)).kind, status::WhoisKind::Edge);
        let routed = e.whois("192.0.2.10".parse().expect("ip"));
        assert_eq!(routed.kind, status::WhoisKind::Route);
        assert_eq!(routed.node.map(|n| n.id), Some(node_id(2)));
        assert_eq!(
            e.whois("203.0.113.1".parse().expect("ip")).kind,
            status::WhoisKind::None
        );
    }

    #[test]
    fn unchanged_state_does_not_touch_the_interface_again() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(e.dataplane.interfaces.len(), 1);
    }

    #[test]
    fn invalid_members_are_not_configured() {
        let mesh = Mesh::new(&[1, 2, 3, 4, 5]);
        let mut e = engine(1);
        let mut events = VecSink::default();

        // 3: the mesh public key in the admission proof does not match the signature; 4: the address is outside
        // the mesh prefixes; 5: the node policy has no mesh module
        let mut bad_proof = mesh.material(3, 1);
        bad_proof.proof.as_mut().expect("proof").signature[0] ^= 1;
        let mut outside = mesh.policy(4, 1);
        outside.addresses.mesh.ipv4 = "100.99.0.4".parse().expect("ipv4");
        let mut no_mesh = mesh.policy(5, 1);
        no_mesh.modules.clear();
        let members = vec![
            mesh.material(1, 1),
            mesh.material(2, 1),
            bad_proof,
            mesh.material_for(outside, mesh_key(4)),
            mesh.material_for(no_mesh, mesh_key(5)),
        ];
        e.apply(&validated(mesh.desired(1, members)), &mut events)
            .expect("accepted");

        assert_eq!(peer_keys(&e), [2]);
        assert_eq!(
            rejected(&events),
            [Some(node_id(3)), Some(node_id(5)), Some(node_id(4))]
        );
    }

    #[test]
    fn revocation_is_permanent_and_absence_is_not_revocation() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut e = engine(1);
        let all = vec![
            mesh.material(1, 1),
            mesh.material(2, 1),
            mesh.material(3, 1),
        ];
        e.apply(&validated(mesh.desired(1, all)), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(peer_keys(&e), [2, 3]);

        // Missing from the snapshot: 3 is not deleted
        let without_3 = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        e.apply(&validated(without_3), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(peer_keys(&e), [2, 3]);

        // Revoke 3: it is deleted; signed material of a higher version afterwards cannot restore it either
        let mut revoke = mesh.desired(1, vec![]);
        revoke.revocations = vec![Revocation::Node {
            node_id: node_id(3),
        }];
        let mut events = VecSink::default();
        e.apply(&validated(revoke), &mut events).expect("accepted");
        assert!(events.0.contains(&Event::MemberRemoved {
            node_id: node_id(3)
        }));
        assert_eq!(peer_keys(&e), [2]);

        let mut events = VecSink::default();
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(3, 9)])),
            &mut events,
        )
        .expect("accepted");
        assert_eq!(peer_keys(&e), [2]);
        assert_eq!(rejected(&events), [Some(node_id(3))]);
    }

    #[test]
    fn versions_only_move_forward() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 2)])),
            &mut VecSink::default(),
        )
        .expect("accepted");
        let mut older = mesh.policy(2, 1);
        older.addresses.mesh.ipv4 = "100.88.0.42".parse().expect("ipv4");
        let mut events = VecSink::default();
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material_for(older, mesh_key(2))])),
            &mut events,
        )
        .expect("accepted");
        assert_eq!(rejected(&events), [Some(node_id(2))]);
        let peers = e.dataplane.peers.as_ref().expect("peers");
        assert_eq!(peers[0].allowed_ips[0].to_string(), "100.88.0.2/32");

        // Two versions of the same node in one desired state: the higher is adopted and the lower is rejected
        let mut e = engine(1);
        let mut events = VecSink::default();
        let both = vec![
            mesh.material(1, 1),
            mesh.material(2, 1),
            mesh.material(2, 3),
        ];
        e.apply(&validated(mesh.desired(1, both)), &mut events)
            .expect("accepted");
        assert_eq!(
            e.members().get(&node_id(2)).map(|m| m.policy_version),
            Some(3)
        );
        assert_eq!(rejected(&events), [Some(node_id(2))]);
    }

    #[test]
    fn conflicting_addresses_and_keys_keep_the_existing_member() {
        let mesh = Mesh::new(&[1, 2, 3, 4]);
        let mut e = engine(1);
        let mut same_addr = mesh.policy(3, 1);
        same_addr.addresses.mesh.ipv6 = "fd00:88::2".parse().expect("ipv6");
        let members = vec![
            mesh.material(1, 1),
            mesh.material(2, 1),
            mesh.material_for(same_addr, mesh_key(3)),
            mesh.material_for(mesh.policy(4, 1), mesh_key(2)),
        ];
        let mut events = VecSink::default();
        e.apply(&validated(mesh.desired(1, members)), &mut events)
            .expect("accepted");
        assert_eq!(peer_keys(&e), [2]);
        assert_eq!(rejected(&events), [Some(node_id(3)), Some(node_id(4))]);
    }

    #[test]
    fn interface_key_must_match_own_admission() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = Engine::new(
            node_id(1),
            PrivateKey::from_bytes([1; 32]),
            FakeDataPlane::new(mesh_key(9)),
        );
        let mut events = VecSink::default();
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)])),
            &mut events,
        )
        .expect("accepted");
        assert!(e.dataplane.peers.is_none());
        assert!(
            events
                .0
                .iter()
                .any(|e| matches!(e, Event::DataPlaneFailed { .. }))
        );
    }

    #[test]
    fn self_revoked_clears_peers() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)])),
            &mut VecSink::default(),
        )
        .expect("accepted");
        let mut revoke = mesh.desired(1, vec![]);
        revoke.revocations = vec![Revocation::Node {
            node_id: node_id(1),
        }];
        let mut events = VecSink::default();
        e.apply(&validated(revoke), &mut events).expect("accepted");
        assert!(events.0.contains(&Event::SelfNotAdmitted {
            node_id: node_id(1)
        }));
        assert_eq!(peer_keys(&e), Vec::<u8>::new());
    }

    /// A member is a WireGuard peer only while this machine has a connection with it (design/mesh.md
    /// section 4): when the connection goes, the peer goes with it, so no endpoint, keepalive or session
    /// outlives it, and a connection that comes back adds the peer again.
    #[test]
    fn a_peer_goes_with_its_connection() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut e = engine(1);
        let doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ],
        );
        e.apply(&validated(doc.clone()), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(peer_keys(&e), vec![2, 3]);

        let mut without = doc.clone();
        without.paths.retain(|p| p.peer != node_id(3));
        let mut events = VecSink::default();
        e.apply(&validated(without), &mut events).expect("accepted");
        assert_eq!(peer_keys(&e), vec![2]);
        assert!(events.0.contains(&Event::PeersApplied { peers: 1 }));
        let status = e.status(Instant::now(), SystemTime::now(), Timestamp::now());
        let third = status
            .peers
            .iter()
            .find(|p| p.id == node_id(3))
            .expect("still a member");
        assert_eq!(third.state, PeerState::NoPath);
        assert_eq!(third.path, None);

        e.apply(&validated(doc), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(peer_keys(&e), vec![2, 3]);
    }

    #[test]
    fn rejects_state_for_another_node() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        e.apply(&validated(mesh.desired(2, vec![])), &mut events)
            .expect_err("the state is for another node");
        assert!(matches!(events.0[..], [Event::ConfigRejected { .. }]));
        assert!(e.dataplane.interfaces.is_empty());
    }

    #[test]
    fn only_a_handshake_after_the_rehandshake_confirms_it() {
        use std::time::UNIX_EPOCH;
        let at = |ms: u64| Some(UNIX_EPOCH + Duration::from_millis(ms));
        // No handshake yet after re-joining
        assert!(!handshake_since(None, Some(1_000)));
        // The old peer's handshake read after the decision and before the execution
        assert!(!handshake_since(at(900), Some(1_000)));
        assert!(!handshake_since(at(900), None));
        assert!(handshake_since(at(1_000), Some(1_000)));
        assert!(handshake_since(at(1_030), Some(1_000)));
    }

    /// Once nett-node has the Hub session, a machine that just started tells the peers it has no key
    /// with that it restarted, once; a peer whose key kernel WireGuard kept is not told, and nothing
    /// is sent once the first minute has passed (design/mesh.md section 8.4).
    #[test]
    fn a_machine_that_started_tells_the_peers_it_has_no_key_with() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ],
        );
        let told = |late: Duration| {
            let mut e = engine(1);
            let mut events = VecSink::default();
            // Kernel WireGuard kept the key with 3 across the restart
            e.dataplane.kept_keys.retain(|(k, _)| *k == mesh_key(3));
            e.apply(&validated(doc.clone()), &mut events)
                .expect("accepted");
            assert_eq!(peer_keys(&e), [3]);
            let start = Instant::now();
            let hub = |out: Vec<Outgoing>| -> Vec<NodeId> {
                out.into_iter()
                    .filter_map(|o| match o {
                        Outgoing::Hub { peer, .. } => Some(peer),
                        _ => None,
                    })
                    .collect()
            };
            let before = hub(e.tick(start, 1_000_000, &mut events));
            assert!(before.is_empty(), "no Hub yet: {before:?}");
            e.set_hub(true);
            let at = start + late;
            let mut sent = hub(e.tick(at, 1_000_000, &mut events));
            sent.extend(hub(e.tick(
                at + Duration::from_secs(1),
                1_001_000,
                &mut events,
            )));
            sent
        };
        assert_eq!(told(Duration::from_millis(300)), [node_id(2)]);
        assert!(told(RESTART_NOTICE_WITHIN).is_empty());
    }

    /// A peer that says it restarted is asked for a new key at once, once per restart
    /// (design/mesh.md section 8.4).
    #[test]
    fn a_peer_that_restarted_is_asked_for_a_key() {
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        // The peer decides, so this end asks for nothing by itself
        doc.reachability = Reachability::Public;
        doc.paths[0].peer_reachability = Reachability::DialOnly;
        e.apply(&validated(doc), &mut events).expect("accepted");
        let now_ms = 1_800_000_000_000u64;
        let start = Instant::now();
        let mut asked = |e: &mut Engine<FakeDataPlane>, after: u64| {
            e.tick(
                start + Duration::from_millis(after),
                now_ms + after,
                &mut events,
            )
            .iter()
            .filter(|o| matches!(o, Outgoing::WgPort { data, .. } if data[0] == crate::kex::KEY_REQUEST))
            .count()
        };
        assert_eq!(asked(&mut e, 0), 0);
        // The pair's key is the same at both ends
        let key =
            crate::probe::ProbeKey::path_switch(&PrivateKey::from_bytes([1; 32]), &mesh_key(2))
                .expect("key");
        let notice = |started_ms: u64| {
            crate::probe::RestartNotice { started_ms }
                .seal(now_ms, &key)
                .to_vec()
        };
        e.on_hub_message(&node_id(2), &notice(7), start, now_ms);
        assert_eq!(asked(&mut e, 100), 1);
        // The same restart once more: handled already, so the request waits for its retry
        e.on_hub_message(&node_id(2), &notice(7), start, now_ms);
        assert_eq!(asked(&mut e, 200), 0);
        e.on_hub_message(&node_id(2), &notice(8), start, now_ms);
        assert_eq!(asked(&mut e, 300), 1);
    }

    /// Member 2 with a key pair of its own, as the other end of the exchange.
    struct Other {
        mesh: Mesh,
        private: PrivateKey,
        exchange: Exchange,
    }

    impl Other {
        fn new() -> Self {
            let private = PrivateKey::from_bytes([2; 32]);
            let own = PrivateKey::from_bytes([1; 32]);
            Self {
                mesh: Mesh::new(&[1, 2]),
                exchange: Exchange::new(&private, &own.public_key()).expect("exchange"),
                private,
            }
        }

        fn key(&self) -> X25519PublicKey {
            self.private.public_key()
        }

        fn at() -> SocketAddr {
            "192.0.2.2:41820".parse().expect("addr")
        }

        /// The engine of member 1, whose WireGuard has no key from before, with this state for it.
        fn engine(&self) -> (Engine<FakeDataPlane>, crate::config::DesiredMeshDoc) {
            let own = PrivateKey::from_bytes([1; 32]);
            let material = |n, key| self.mesh.material_for(self.mesh.policy(n, 1), key);
            let doc = self.mesh.desired(
                1,
                vec![material(1, own.public_key()), material(2, self.key())],
            );
            let mut dataplane = FakeDataPlane::new(own.public_key());
            dataplane.kept_keys.clear();
            (Engine::new(node_id(1), own, dataplane), doc)
        }

        fn request(&mut self, now: Instant) -> Vec<u8> {
            let pair = crate::kex::Pair {
                path: Self::at(),
                again: false,
                active: true,
                session: false,
                heard: true,
            };
            self.exchange.poll(now, 1_000, &pair).expect("a request")
        }
    }

    /// The data plane has the key before the response goes out, and the end that asked starts the
    /// handshake (design/mesh.md section 4.3).
    #[test]
    fn a_member_is_a_peer_once_there_is_a_key_with_it() {
        let mut other = Other::new();
        let (mut e, doc) = other.engine();
        let mut events = VecSink::default();
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert_eq!(e.dataplane.peers.as_deref(), Some(&[][..]));
        let now = Instant::now();
        let state = |e: &Engine<FakeDataPlane>| e.status(now, SystemTime::now(), Timestamp::now());
        let peer = state(&e).peers.remove(0);
        assert_eq!((peer.state, peer.key_agreed), (PeerState::Connecting, None));

        // The peer asks
        let request = other.request(now);
        let out = e.on_packet(Incoming::WgPort, Other::at(), &request, now, 1, &mut events);
        let [Outgoing::WgPort { to, data }] = &out[..] else {
            panic!("{out:?}");
        };
        assert_eq!(*to, Other::at());
        let (agreed, _) = other.exchange.on_response(data, now).expect("a key");
        let peers = e.dataplane.peers.clone().expect("peers");
        assert_eq!(peers.len(), 1);
        assert_eq!(
            (&peers[0].preshared_key, peers[0].endpoint),
            (&agreed.key, Some(Other::at()))
        );
        assert!(
            e.dataplane.handshakes_started.is_empty(),
            "the peer starts it"
        );
        assert!(events.0.contains(&Event::KeyAgreed {
            node_id: node_id(2),
            path: "direct 192.0.2.2:41820".into(),
        }));
        assert!(state(&e).peers[0].key_agreed.is_some());

        // This machine asks: it decides the path, so it renews
        let mut other = Other::new();
        let (mut e, doc) = other.engine();
        e.apply(&validated(doc), &mut events).expect("accepted");
        let request = e
            .tick(now, 1_000, &mut events)
            .into_iter()
            .find_map(|o| match o {
                Outgoing::WgPort { data, .. } if data[0] == crate::kex::KEY_REQUEST => Some(data),
                _ => None,
            })
            .expect("a request");
        let (response, agreed) = other
            .exchange
            .on_request(&request, now, 1_000)
            .expect("answered");
        let out = e.on_packet(
            Incoming::WgPort,
            Other::at(),
            &response,
            now,
            1_000,
            &mut events,
        );
        assert!(out.is_empty());
        let [peer] = &e.dataplane.handshakes_started[..] else {
            panic!("this end starts the handshake");
        };
        assert_eq!(Some(&peer.preshared_key), agreed.as_ref().map(|a| &a.key));
        assert_eq!(peer.endpoint, Some(Other::at()));
    }

    /// The peers are reported when a desired state is applied and when the set of them changes, not at
    /// every new key: a pair in use agrees on one every 2 minutes.
    #[test]
    fn a_new_key_for_the_same_peers_is_not_reported_as_peers() {
        let mut other = Other::new();
        let (mut e, doc) = other.engine();
        let start = Instant::now();
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        let mut keys = Vec::new();
        for round in 0..3u32 {
            let after = Duration::from_secs(200) * round;
            let (now, now_ms) = (start + after, 1_000 + after.as_millis() as u64);
            let pair = crate::kex::Pair {
                path: Other::at(),
                again: false,
                active: true,
                session: round > 0,
                heard: true,
            };
            let request = other.exchange.poll(now, now_ms, &pair).expect("a request");
            let out = e.on_packet(
                Incoming::WgPort,
                Other::at(),
                &request,
                now,
                now_ms,
                &mut events,
            );
            let [Outgoing::WgPort { data, .. }] = &out[..] else {
                panic!("{out:?}");
            };
            let (agreed, _) = other.exchange.on_response(data, now).expect("a key");
            let peers = e.dataplane.peers.as_ref().expect("peers");
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].preshared_key, agreed.key, "the data plane has it");
            assert!(!keys.contains(&agreed.key), "a new one");
            keys.push(agreed.key);
        }
        let reported = |events: &VecSink| -> Vec<usize> {
            let of = |e: &Event| match e {
                Event::PeersApplied { peers } => Some(*peers),
                _ => None,
            };
            events.0.iter().filter_map(of).collect()
        };
        assert_eq!(reported(&events), [0, 1]);

        let mut again = VecSink::default();
        e.apply(&validated(doc), &mut again).expect("accepted");
        assert_eq!(reported(&again), [1]);
    }

    /// Without the filter in place, a key agreed makes no peer (hard rule 6); it does once the filter
    /// is.
    #[test]
    fn a_key_makes_no_peer_before_the_filter_is_in_place() {
        let mut other = Other::new();
        let (mut e, doc) = other.engine();
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        e.dataplane.fail_filter = Some(true);
        let mut narrower = doc;
        narrower.access_rules = Some(
            other.mesh.sign(
                &other
                    .mesh
                    .rules_doc(1, vec![allow("100.88.0.2/32", "100.88.0.1/32")]),
            ),
        );
        e.apply(&validated(narrower), &mut events)
            .expect("accepted");
        let now = Instant::now();
        let request = other.request(now);
        let out = e.on_packet(Incoming::WgPort, Other::at(), &request, now, 1, &mut events);
        assert_eq!(out.len(), 1);
        assert_eq!(e.dataplane.peers.as_deref(), Some(&[][..]));
        assert!(e.dataplane.handshakes_started.is_empty());

        e.dataplane.fail_filter = None;
        e.tick(Instant::now() + RETRY_FIRST * 2, 2_000, &mut events);
        assert_eq!(e.dataplane.peers.as_ref().map(Vec::len), Some(1));
    }

    /// The transports' loopback ports are handed to be opened when the desired state is applied,
    /// before WireGuard is pointed at them (design/mesh.md section 5.3); a new list lets go of the
    /// ports no longer in it.
    #[test]
    fn loopback_ports_are_opened_before_wireguard_is_pointed_at_them() {
        use crate::config::{Candidate, PathDoc, ProbeToken};
        use nett_core::transport::CertFingerprint;
        let mesh = Mesh::new(&[1, 2]);
        let ports = Arc::new(LoopbackPorts::default());
        let mut e = engine(1).with_loopback(ports.clone());
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![Candidate::RelayTls {
                relay: node_id(9),
                address: "198.51.100.9:443".parse().expect("addr"),
                fingerprint: Some(CertFingerprint([1; 32])),
                domain: None,
                token: ProbeToken([9; 32]),
            }],
            choice: None,
        }];
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        let loopback = SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            crate::config::TLS_LOOPBACK_BASE,
        );
        assert_eq!(ports.listed(), [loopback]);
        let peers = e.dataplane.peers.as_ref().expect("peers");
        assert_eq!(peers[0].endpoint, Some(loopback));

        doc.paths[0].candidates = vec![Candidate::Direct {
            endpoint: "192.0.2.2:41820".parse().expect("addr"),
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert!(ports.listed().is_empty());
    }

    #[test]
    fn guards_tls_ports_nobody_uses() {
        use crate::config::{Candidate, PathDoc, ProbeToken};
        use nett_core::transport::CertFingerprint;
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        let tls = Candidate::RelayTls {
            relay: node_id(9),
            address: "198.51.100.9:443".parse().expect("addr"),
            fingerprint: Some(CertFingerprint([1; 32])),
            domain: None,
            token: ProbeToken([9; 32]),
        };
        let direct = Candidate::Direct {
            endpoint: "192.0.2.2:41820".parse().expect("addr"),
        };
        // The current path is direct: the TLS port is idle, block it
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![direct.clone(), tls.clone()],
            choice: None,
        }];
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        assert_eq!(
            e.dataplane.tls_guards,
            vec![vec![crate::config::TLS_LOOPBACK_BASE]]
        );
        // A through probe from 2 that comes in from the guarded port goes unanswered, as WireGuard
        // drops what comes from there
        let now_ms = 1_700_000_000_000;
        let through = crate::probe::Through {
            kind: crate::probe::THROUGH_PROBE,
            sender: crate::probe::KeyId::of(mesh_key(2).as_bytes()),
            seq: 1,
            sent_ms: now_ms,
            receiver: crate::probe::KeyId::of(mesh_key(1).as_bytes()),
        }
        .encode_probe(
            // The key the pair shares, as 1 derives it
            &crate::probe::ProbeKey::direct(&PrivateKey::from_bytes([1; 32]), &mesh_key(2))
                .expect("key"),
            &crate::probe::ProbeKey::from_token(&[9; 32]),
        );
        let from = SocketAddr::from(([127, 0, 0, 1], crate::config::TLS_LOOPBACK_BASE));
        let answered = |e: &mut Engine<FakeDataPlane>| {
            let sink = &mut VecSink::default();
            !e.on_packet(
                Incoming::WgPort,
                from,
                &through,
                Instant::now(),
                now_ms,
                sink,
            )
            .is_empty()
        };
        assert!(!answered(&mut e));
        let direct_port = SocketAddr::from(([192, 0, 2, 2], 41820));
        assert!(
            !e.on_packet(
                Incoming::WgPort,
                direct_port,
                &through,
                Instant::now(),
                now_ms,
                &mut events,
            )
            .is_empty()
        );
        // Only TLS candidates remain: it is the current path, open it
        doc.paths[0].candidates = vec![tls];
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        assert_eq!(e.dataplane.tls_guards.last(), Some(&vec![]));
        assert!(answered(&mut e));
        // Nodes without TLS candidates set nothing
        let mut plain = engine(1);
        doc.paths[0].candidates = vec![direct];
        plain.apply(&validated(doc), &mut events).expect("accepted");
        assert!(plain.dataplane.tls_guards.is_empty());
    }

    /// Snapshot of local status (design/status.md section 6): node names; peer state changes with traffic; TLS
    /// relays show their real addresses; the reply contains no private key or probe token.
    #[test]
    fn status_reports_peers_paths_and_no_secrets() {
        use crate::config::{Candidate, PathDoc, ProbeToken};
        use crate::status::{PathKindDoc, PeerRole, PeerState};
        use base64::Engine as _;
        use nett_core::transport::CertFingerprint;

        let mesh = Mesh::new(&[1, 2, 3, 4]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, (1..=4).map(|n| mesh.material(n, 1)).collect());
        let token = ProbeToken([9; 32]);
        doc.paths = vec![
            PathDoc {
                peer: node_id(2),
                peer_reachability: Reachability::Public,
                candidates: vec![
                    Candidate::RelayTls {
                        relay: node_id(3),
                        address: "198.51.100.3:443".parse().expect("addr"),
                        fingerprint: Some(CertFingerprint([1; 32])),
                        domain: None,
                        token: token.clone(),
                    },
                    Candidate::Direct {
                        endpoint: "192.0.2.2:41820".parse().expect("addr"),
                    },
                ],
                choice: None,
            },
            PathDoc {
                peer: node_id(3),
                peer_reachability: Reachability::Public,
                candidates: vec![Candidate::Direct {
                    endpoint: "192.0.2.3:41820".parse().expect("addr"),
                }],
                choice: None,
            },
        ];
        // Node 4 has no path
        e.apply(&validated(doc), &mut events).expect("accepted");
        // Stats can already include traffic at the first sample after startup.
        e.dataplane.traffic.insert(mesh_key(2), (42, 42));
        let t0 = Instant::now();
        let wall = SystemTime::now();
        e.tick(t0, 0, &mut events);

        let st = e.status(t0, wall, Timestamp::now());
        assert_eq!(st.node.name.as_ref().map(NodeName::as_str), Some("node-1"));
        assert!(st.node.admitted);
        assert_eq!(st.node.mesh[0].to_string(), "100.88.0.1");
        assert_eq!(st.node.listen_port, Some(41820));
        let peer = |st: &StatusDoc, n: u8| {
            st.peers
                .iter()
                .find(|p| p.id == node_id(n))
                .cloned()
                .expect("peer")
        };
        assert_eq!(st.peers.len(), 3);
        // Only a change since the first sample establishes recent activity.
        assert_eq!(peer(&st, 2).rx_bytes, 42);
        assert_eq!(peer(&st, 2).last_received, None);
        assert_eq!(peer(&st, 2).state, PeerState::Idle);
        assert_eq!(peer(&st, 4).state, PeerState::NoPath);
        assert_eq!(peer(&st, 4).role, None);
        // This machine is dial-only: decides the path for the public peer; the TLS relay shows its TLS address
        // and name
        let p2 = peer(&st, 2);
        assert_eq!(p2.role, Some(PeerRole::Decider));
        let path = p2.path.expect("path");
        assert_eq!(path.kind, PathKindDoc::RelayTls);
        assert_eq!(
            path.endpoint,
            Some("198.51.100.3:443".parse().expect("addr"))
        );
        assert_eq!(
            path.relay.and_then(|r| r.name).map(|n| n.to_string()),
            Some("node-3".to_owned())
        );
        assert_eq!(p2.candidates.len(), 2);

        // Packets in both directions: connected; only sent and never received: connecting
        e.dataplane.traffic.insert(mesh_key(2), (100, 100));
        e.dataplane.traffic.insert(mesh_key(3), (0, 100));
        let t1 = t0 + Duration::from_secs(1);
        e.tick(t1, 1_000, &mut events);
        let st = e.status(t1, wall, Timestamp::now());
        assert_eq!(peer(&st, 2).state, PeerState::Connected);
        assert_eq!(peer(&st, 2).rx_bytes, 100);
        assert_eq!(peer(&st, 3).state, PeerState::Connecting);

        // After that, only sent and not received for more than 30 seconds: not working
        let t2 = t1 + Duration::from_secs(31);
        e.dataplane.traffic.insert(mesh_key(2), (100, 200));
        e.tick(t2, 32_000, &mut events);
        assert_eq!(
            e.status(t2, wall, Timestamp::now()).peers[0].state,
            PeerState::Unreachable
        );
        // No packets in either direction for more than 30 seconds: idle
        let t3 = t2 + Duration::from_secs(31);
        e.tick(t3, 63_000, &mut events);
        assert_eq!(
            peer(&e.status(t3, wall, Timestamp::now()), 2).state,
            PeerState::Idle
        );

        let json = serde_json::to_string(&e.status(t3, wall, Timestamp::now())).expect("json");
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        for secret in [b64.encode([9u8; 32]), b64.encode([1u8; 32])] {
            assert!(!json.contains(&secret), "status leaks {secret}");
        }
    }

    /// The mesh's own messages and WireGuard's keep no pair in use; a user's packet does, and without a
    /// session so does a handshake (design/mesh.md section 7).
    #[test]
    fn only_what_its_users_send_makes_a_pair_active() {
        use crate::config::{Candidate, PathDoc};
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![Candidate::Direct {
                endpoint: "192.0.2.2:41820".parse().expect("addr"),
            }],
            choice: None,
        }];
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        let start = Instant::now();
        let mut counts = (0, 0);
        // A second of the pair: whether it is active then, and how many bytes the mesh sent
        let mut second = |e: &mut Engine<FakeDataPlane>, s: u64, extra: u64, session: bool| {
            counts.1 += extra;
            e.dataplane.traffic.insert(mesh_key(2), counts);
            let handshake = SystemTime::now()
                - if session {
                    Duration::ZERO
                } else {
                    SESSION_LIFE
                };
            e.dataplane.handshakes.insert(mesh_key(2), handshake);
            let at = start + Duration::from_secs(s);
            for o in e.tick(at, s * 1_000, &mut VecSink::default()) {
                if let Outgoing::Tunnel { to, data } = o {
                    counts.1 += crate::traffic::counted(to.ip(), data.len());
                }
            }
            let prober = e.prober.as_ref().expect("prober");
            (prober.is_active(&node_id(2), at), counts.1)
        };
        for s in 0..60 {
            let extra = if s % 25 == 24 { 32 } else { 0 };
            assert!(!second(&mut e, s, extra, true).0, "at {s}");
        }
        assert!(second(&mut e, 60, 0, true).1 > 1_000, "the mesh sent");
        // A new desired state is no use either
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert!(!second(&mut e, 61, 0, true).0);
        second(&mut e, 62, 80, true);
        assert!(second(&mut e, 63, 0, true).0, "a user's packet");
        assert!(second(&mut e, 92, 0, true).0);
        assert!(!second(&mut e, 93, 0, true).0);
        assert!(
            !second(&mut e, 94, 148, true).0,
            "WireGuard renews a session"
        );
        assert!(!second(&mut e, 95, 0, true).0);
        assert!(
            second(&mut e, 96, 148, false).0,
            "and starts one when asked"
        );
    }

    /// This machine is public and the peer is dial-only: this machine follows, the path is judged from
    /// WireGuard's current endpoint, and there is no measurement.
    #[test]
    fn a_follower_reports_the_endpoint_without_measurements() {
        use crate::config::PathDoc;
        use crate::status::{PathKindDoc, PeerRole};
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.reachability = Reachability::Public;
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::DialOnly,
            candidates: vec![],
            choice: None,
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        // After the peer connects in, WireGuard records its address
        let roamed: SocketAddr = "203.0.113.7:53557".parse().expect("addr");
        e.dataplane.peers.as_mut().expect("peers")[0].endpoint = Some(roamed);
        let now = Instant::now();
        e.tick(now, 0, &mut events);
        let st = e.status(now, SystemTime::now(), Timestamp::now());
        let p = &st.peers[0];
        assert_eq!(p.role, Some(PeerRole::Follower));
        assert_eq!(p.rtt_ms, None);
        assert!(p.candidates.is_empty());
        let path = p.path.as_ref().expect("path");
        assert_eq!(
            (path.kind, path.endpoint),
            (PathKindDoc::Direct, Some(roamed))
        );
        assert!(st.node.nat.is_none());
    }

    /// The peer compares its counts with this machine's as they were when its question passed
    /// (design/mesh.md section 7): they are read then, not taken from the latest tick.
    #[test]
    fn a_question_about_the_traffic_is_answered_with_the_counts_of_that_moment() {
        use crate::config::PathDoc;
        use crate::probe;
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.reachability = Reachability::Public;
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::DialOnly,
            candidates: vec![],
            choice: None,
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        e.dataplane.traffic.insert(mesh_key(2), (100, 200));
        let now = Instant::now();
        e.tick(now, 0, &mut events);
        e.dataplane.traffic.insert(mesh_key(2), (150, 260));
        let from: SocketAddr = "100.88.0.2:41821".parse().expect("addr");
        let question = probe::encode_traffic_question(5);
        let at = now + Duration::from_millis(30);
        let out = e.on_packet(Incoming::Tunnel, from, &question, at, 30, &mut events);
        let counts = Counts { rx: 150, tx: 260 };
        assert_eq!(
            out,
            [Outgoing::Tunnel {
                to: from,
                data: probe::encode_traffic_answer(5, counts).to_vec()
            }]
        );
    }

    /// So are this machine's own counts when the answer to its question comes, or nothing would be
    /// measured: here the peer sent a fifth more than arrived.
    #[test]
    fn the_answer_about_the_traffic_is_compared_with_the_counts_of_that_moment() {
        use crate::config::{Candidate, PathDoc};
        use crate::probe;
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![Candidate::Direct {
                endpoint: "192.0.2.2:41820".parse().expect("addr"),
            }],
            choice: None,
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        let from: SocketAddr = "100.88.0.2:41821".parse().expect("addr");
        let start = Instant::now();
        let mut asked = 0;
        for second in 1..=4u64 {
            let now = start + Duration::from_secs(second);
            e.dataplane
                .traffic
                .insert(mesh_key(2), (second * 800_000, 0));
            let question = e
                .tick(now, second * 1_000, &mut events)
                .into_iter()
                .find_map(|out| match out {
                    Outgoing::Tunnel { data, .. } => probe::decode_traffic_question(&data),
                    _ => None,
                });
            let Some(seq) = question else { continue };
            asked += 1;
            // While the question was on its way, another 160 kB came of 200 kB sent
            e.dataplane
                .traffic
                .insert(mesh_key(2), (second * 800_000 + 160_000, 0));
            let theirs = Counts {
                rx: 0,
                tx: second * 1_000_000 + 200_000,
            };
            let answer = probe::encode_traffic_answer(seq, theirs);
            let at = now + Duration::from_millis(200);
            e.on_packet(
                Incoming::Tunnel,
                from,
                &answer,
                at,
                second * 1_000 + 200,
                &mut events,
            );
        }
        assert!(asked >= 2, "asked {asked}");
        let at = start + Duration::from_secs(5);
        let measured = e
            .prober
            .as_ref()
            .and_then(|p| p.traffic_loss(&node_id(2), at));
        assert_eq!(measured, Some(0.2));
    }

    /// A peer that reaches this machine's obfuscated port sends from its WireGuard port, the address
    /// of this machine's direct candidate to it: the port its endpoint came in on, not the address,
    /// makes the follower's path obfuscated (design/status.md section 6), and the same endpoint on
    /// the WireGuard port is plain direct.
    #[test]
    fn a_follower_reached_at_its_obfuscated_port_shows_it() {
        use crate::config::{Candidate, PathDoc};
        use crate::status::{PathKindDoc, PeerRole};
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let peer: SocketAddr = "203.0.113.7:41820".parse().expect("addr");
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.reachability = Reachability::Public;
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::DialOnly,
            candidates: vec![Candidate::Direct { endpoint: peer }],
            choice: None,
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        let key = e.dataplane.peers.as_ref().expect("peers")[0].public_key;
        e.dataplane.peers.as_mut().expect("peers")[0].endpoint = Some(peer);
        // Each reading a second after the last, past the interval statistics are read at
        let mut now = Instant::now();
        let mut path = |obfs: bool| {
            if obfs {
                e.dataplane.obfs_endpoints.insert(key);
            } else {
                e.dataplane.obfs_endpoints.remove(&key);
            }
            now += Duration::from_secs(1);
            e.tick(now, 0, &mut events);
            let st = e.status(now, SystemTime::now(), Timestamp::now());
            assert_eq!(st.peers[0].role, Some(PeerRole::Follower));
            let path = st.peers[0].path.clone().expect("path");
            (path.kind, path.endpoint)
        };
        assert_eq!(path(true), (PathKindDoc::DirectObfs, Some(peer)));
        assert_eq!(path(false), (PathKindDoc::Direct, Some(peer)));
    }

    /// A relay sends to a `public` member from its own address, at the member's obfuscated port when
    /// it offers one (design/mesh.md section 5.1): the follower shows that relay, where it reaches the
    /// relay itself through the transport's loopback port.
    #[test]
    fn a_follower_reached_through_a_relay_shows_that_relay() {
        use crate::config::{Candidate, ObfsPadding, ObfsSecret, PathDoc, ProbeToken};
        use crate::status::{PathKindDoc, PeerRole};
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let (plain, obfuscated): (SocketAddr, SocketAddr) = (
            "192.0.2.30:41822".parse().expect("addr"),
            "192.0.2.30:30018".parse().expect("addr"),
        );
        let mut doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ],
        );
        doc.reachability = Reachability::Public;
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::DialOnly,
            candidates: vec![
                Candidate::RelayObfs {
                    relay: node_id(3),
                    address: obfuscated,
                    key: ObfsSecret([5; 32]),
                    padding: ObfsPadding { min: 0, max: 64 },
                    token: ProbeToken([2; 32]),
                },
                Candidate::Relay {
                    relay: node_id(3),
                    endpoint: plain,
                    token: ProbeToken([2; 32]),
                },
            ],
            choice: None,
        }];
        e.apply(&validated(doc), &mut events).expect("accepted");
        let key = e.dataplane.peers.as_ref().expect("peers")[0].public_key;
        let mut now = Instant::now();
        let mut path = |endpoint: SocketAddr, obfs: bool| {
            e.dataplane.peers.as_mut().expect("peers")[0].endpoint = Some(endpoint);
            if obfs {
                e.dataplane.obfs_endpoints.insert(key);
            } else {
                e.dataplane.obfs_endpoints.remove(&key);
            }
            now += Duration::from_secs(1);
            e.tick(now, 0, &mut events);
            let st = e.status(now, SystemTime::now(), Timestamp::now());
            assert_eq!(st.peers[0].role, Some(PeerRole::Follower));
            let path = st.peers[0].path.clone().expect("path");
            (path.kind, path.relay.map(|r| r.id), path.endpoint)
        };
        assert_eq!(
            path(obfuscated, true),
            (PathKindDoc::RelayObfs, Some(node_id(3)), Some(obfuscated))
        );
        assert_eq!(
            path(plain, false),
            (PathKindDoc::Relay, Some(node_id(3)), Some(plain))
        );
    }

    /// A peer that reaches this machine through the relay on this machine shows that relay as its
    /// path: WireGuard follows to the relay's port on loopback (design/mesh.md section 5.1).
    #[test]
    fn a_follower_reached_through_its_own_relay_shows_that_relay() {
        use crate::config::{PathDoc, ProbeToken, RelayDoc, RelayMemberDoc};
        use crate::status::PathKindDoc;
        let mesh = Mesh::new(&[1, 2]);
        let mut e = engine(1);
        let mut events = VecSink::default();
        let mut doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.reachability = Reachability::Public;
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::DialOnly,
            candidates: vec![],
            choice: None,
        }];
        doc.relay = Some(RelayDoc {
            port: 41822,
            tls_port: Some(443),
            proxied: None,
            quic_port: None,
            members: [1, 2]
                .map(|n| RelayMemberDoc {
                    node: node_id(n),
                    address: None,
                    token: ProbeToken([n; 32]),
                    obfs: None,
                })
                .into(),
            links: vec![[node_id(1), node_id(2)]],
            devices: vec![],
            obfs: None,
        });
        e.apply(&validated(doc), &mut events).expect("accepted");
        let relay: SocketAddr = "127.0.0.1:41822".parse().expect("addr");
        e.dataplane.peers.as_mut().expect("peers")[0].endpoint = Some(relay);
        let now = Instant::now();
        e.tick(now, 0, &mut events);
        let st = e.status(now, SystemTime::now(), Timestamp::now());
        let path = st.peers[0].path.as_ref().expect("path");
        assert_eq!(
            (path.kind, path.relay.as_ref().map(|r| &r.id), path.endpoint),
            (PathKindDoc::Relay, Some(&node_id(1)), Some(relay))
        );
    }

    /// An engine that shares the trust store with `backend`: constructing a new one is equivalent to a mesh
    /// process restart.
    fn engine_with(me: u8, backend: &MemoryBackend) -> Engine<FakeDataPlane> {
        engine(me).with_trust_store(TrustStore::open(Box::new(backend.clone())))
    }

    fn version_of(e: &Engine<FakeDataPlane>, n: u8) -> Option<u64> {
        e.members().get(&node_id(n)).map(|m| m.policy_version)
    }

    #[test]
    fn trust_anchors_are_pinned_by_the_first_accepted_state() {
        let mesh = Mesh::new(&[1, 2]);
        let backend = MemoryBackend::default();
        let mut e = engine_with(1, &backend);
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)])),
            &mut VecSink::default(),
        )
        .expect("accepted");
        // A rewritten desired state: signed by a different recovery key, with an attacker's member 3 added
        let attacker = Mesh::new(&[1, 2, 3]);
        let mut forged = attacker.desired(
            1,
            vec![
                attacker.material(1, 2),
                attacker.material(2, 2),
                attacker.material(3, 1),
            ],
        );
        for (version, why) in [(1, "not higher"), (2, "another recovery key")] {
            forged.trust_anchors.version = version;
            let reason = e
                .apply(&validated(forged.clone()), &mut VecSink::default())
                .expect_err("other trust anchors");
            assert!(reason.contains(why), "{reason}");
        }
        assert_eq!(peer_keys(&e), vec![2]);
        assert_eq!(version_of(&e, 2), Some(1));
        // Also rejected after a restart
        engine_with(1, &backend)
            .apply(&validated(forged), &mut VecSink::default())
            .expect_err("still pinned after a restart");
    }

    mod signers {
        use super::*;
        use crate::config::DesiredMeshDoc;
        use nett_trust::admission::AdmissionMaterial;
        use nett_trust::anchors::{SignerDoc, TrustAnchorsDoc};
        use nett_trust::payload::PayloadDoc;
        use nett_trust::signed::SignedPayload;
        use nett_trust::signing::SignerKeyPair;

        fn signer_id() -> nett_core::id::SignerId {
            "sgn_01J9Z3K8Q2T7V4X6Y8A0B2C4D6".parse().expect("id")
        }

        fn anchors(mesh: &Mesh, version: u64, signer: Option<&SignerKeyPair>) -> TrustAnchorsDoc {
            TrustAnchorsDoc {
                version,
                signers: signer
                    .map(|key| SignerDoc {
                        id: signer_id(),
                        name: "laptop".parse().expect("name"),
                        alg: key.alg(),
                        public_key: key.public_key(),
                    })
                    .into_iter()
                    .collect(),
                ..mesh.desired(1, vec![]).trust_anchors
            }
        }

        /// A desired state with `list`, carrying the update for it signed by `by`.
        fn with_list(
            mut doc: DesiredMeshDoc,
            list: TrustAnchorsDoc,
            by: impl Fn(Vec<u8>) -> SignedPayload,
        ) -> DesiredMeshDoc {
            let update = PayloadDoc::TrustUpdate {
                v: 1,
                anchors: list.clone(),
            };
            doc.trust_update = Some(by(update.to_canonical().expect("canonical")));
            doc.trust_anchors = list;
            doc
        }

        fn by_signer(key: &SignerKeyPair, material: AdmissionMaterial) -> AdmissionMaterial {
            AdmissionMaterial {
                policy: key
                    .sign(&signer_id(), material.policy.payload)
                    .expect("sign"),
                proof: material.proof,
            }
        }

        #[test]
        fn removing_a_signer_drops_what_only_it_signed() {
            let mesh = Mesh::new(&[1, 2, 3]);
            let laptop = SignerKeyPair::generate_earlier().expect("key");
            let backend = MemoryBackend::default();
            let mut e = engine_with(1, &backend);
            e.apply(
                &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)])),
                &mut VecSink::default(),
            )
            .expect("first list");

            // The laptop joins the list, then signs member 3 and the access rules
            let rules =
                |version| mesh.rules_doc(version, vec![allow("100.88.0.2/32", "100.88.0.1/32")]);
            let mut added = mesh.desired(
                1,
                vec![
                    mesh.material(1, 1),
                    mesh.material(2, 1),
                    by_signer(&laptop, mesh.material(3, 1)),
                ],
            );
            added.access_rules = Some(
                laptop
                    .sign(&signer_id(), rules(1).to_canonical().expect("canonical"))
                    .expect("sign"),
            );
            let added = with_list(added, anchors(&mesh, 2, Some(&laptop)), |p| {
                mesh.recovery.sign(p).expect("sign")
            });
            e.keys
                .insert(mesh_key(3), PresharedKey::from_bytes([3; 32]));
            e.apply(&validated(added.clone()), &mut VecSink::default())
                .expect("the laptop's list");
            assert_eq!(peer_keys(&e), vec![2, 3]);
            assert_eq!(e.access.version(), Some(1));

            // The laptop leaves the list: the access rules are signed again, member 3 is not
            let mut removed = mesh.desired(
                1,
                vec![
                    mesh.material(1, 1),
                    mesh.material(2, 1),
                    by_signer(&laptop, mesh.material(3, 1)),
                ],
            );
            removed.access_rules = Some(mesh.sign(&rules(2)));
            let removed = with_list(removed, anchors(&mesh, 3, None), |p| {
                mesh.recovery.sign(p).expect("sign")
            });
            let mut events = VecSink::default();
            e.apply(&validated(removed), &mut events)
                .expect("the list without the laptop");
            assert!(events.0.contains(&Event::TrustAnchorsUpdated {
                version: 3,
                dropped: vec![format!("member {}", node_id(3)), "access rules v1".into()],
            }));
            assert_eq!(peer_keys(&e), vec![2]);
            assert_eq!(e.access.version(), Some(2));

            // The list with the laptop is older now, also after a restart
            let reason = engine_with(1, &backend)
                .apply(&validated(added), &mut VecSink::default())
                .expect_err("an older list");
            assert!(reason.contains("not higher"), "{reason}");
        }

        #[test]
        fn only_the_recovery_key_changes_the_list() {
            let mesh = Mesh::new(&[1, 2]);
            let laptop = SignerKeyPair::generate_earlier().expect("key");
            let mut e = engine(1);
            let members = || vec![mesh.material(1, 1), mesh.material(2, 1)];
            e.apply(
                &validated(with_list(
                    mesh.desired(1, members()),
                    anchors(&mesh, 2, Some(&laptop)),
                    |p| mesh.recovery.sign(p).expect("sign"),
                )),
                &mut VecSink::default(),
            )
            .expect("the first list may come with its update");
            let thief = SignerKeyPair::generate_earlier().expect("key");
            let mut list = anchors(&mesh, 3, Some(&laptop));
            list.signers.push(SignerDoc {
                id: "sgn_01J9Z3K8Q2T7V4X6Y8A0B2C4D7".parse().expect("id"),
                name: "thief".parse().expect("name"),
                alg: thief.alg(),
                public_key: thief.public_key(),
            });
            let reason = e
                .apply(
                    &validated(with_list(mesh.desired(1, members()), list, |p| {
                        laptop.sign(&signer_id(), p).expect("sign")
                    })),
                    &mut VecSink::default(),
                )
                .expect_err("a signer cannot change the list");
            assert!(
                reason.contains("not signed by the recovery key"),
                "{reason}"
            );
        }

        /// The list of `mesh` at `version`, and the update for it that `sign` signs.
        fn next(
            mesh: &Mesh,
            version: u64,
            sign: impl Fn(Vec<u8>) -> SignedPayload,
        ) -> (TrustAnchorsDoc, SignedPayload) {
            let list = anchors(mesh, version, None);
            let update = PayloadDoc::TrustUpdate {
                v: 1,
                anchors: list.clone(),
            };
            let signed = sign(update.to_canonical().expect("canonical"));
            (list, signed)
        }

        #[test]
        fn a_handover_replaces_every_signature_and_keeps_every_peer() {
            let nodes = [1, 2, 3];
            let (old, new) = (Mesh::new(&nodes), Mesh::hybrid(&nodes));
            let members = |mesh: &Mesh, version| nodes.map(|n| mesh.material(n, version)).to_vec();
            let rules = |mesh: &Mesh, version| {
                mesh.sign(&mesh.rules_doc(version, vec![allow("100.88.0.2/32", "100.88.0.1/32")]))
            };
            let backend = MemoryBackend::default();
            let mut e = engine_with(1, &backend);
            let mut before = old.desired(1, members(&old, 4));
            before.access_rules = Some(rules(&old, 7));
            e.apply(&validated(before.clone()), &mut VecSink::default())
                .expect("the first list");
            let filter = e.dataplane.filter.clone();
            e.dataplane.calls.clear();

            let (list, handover) = next(&new, 2, |p| {
                old.recovery.hand_over(&new.recovery, p).expect("sign")
            });
            let mut after = new.desired(1, members(&new, 5));
            after.trust_anchors = list;
            after.trust_handovers = vec![handover];
            after.access_rules = Some(rules(&new, 8));
            // A member the new key has not signed again would leave
            let mut partial = after.clone();
            partial.members[2] = old.material(3, 5);
            let mut other = engine_with(1, &MemoryBackend::default());
            other
                .apply(&validated(before.clone()), &mut VecSink::default())
                .expect("the first list");
            let mut events = VecSink::default();
            other
                .apply(&validated(partial), &mut events)
                .expect("the handover");
            assert_eq!(peer_keys(&other), vec![2]);
            assert_eq!(rejected(&events), [Some(node_id(3))]);

            let mut events = VecSink::default();
            e.apply(&validated(after.clone()), &mut events)
                .expect("the handover");
            assert!(rejected(&events).is_empty());
            assert_eq!(peer_keys(&e), vec![2, 3]);
            assert_eq!(version_of(&e, 2), Some(5));
            assert_eq!(e.access.version(), Some(8));
            // The filter in effect was never without the rules, so no connection noticed
            assert_eq!(e.dataplane.filter, filter);
            assert_eq!(
                e.dataplane
                    .calls
                    .iter()
                    .filter(|c| **c == "sync_peers")
                    .count(),
                1
            );

            // The replaced key signs nothing more, however high the version, also after a restart
            for mut e in [e, engine_with(1, &backend)] {
                let mut late = old.desired(1, members(&old, 9));
                late.trust_anchors.version = 9;
                let reason = e
                    .apply(&validated(late), &mut VecSink::default())
                    .expect_err("a list of the replaced key");
                assert!(reason.contains("another recovery key"), "{reason}");
                let mut mixed = after.clone();
                mixed.members[1] = old.material(2, 9);
                let mut events = VecSink::default();
                e.apply(&validated(mixed), &mut events).expect("the list");
                assert_eq!(rejected(&events), [Some(node_id(2))]);
                assert_ne!(version_of(&e, 2), Some(9));
            }
        }

        #[test]
        fn a_node_that_was_away_follows_every_handover() {
            let nodes = [1, 2];
            let sites = [
                Mesh::new(&nodes),
                Mesh::hybrid(&nodes),
                Mesh::hybrid(&nodes),
            ];
            let mut e = engine(1);
            let first = &sites[0];
            e.apply(
                &validated(first.desired(1, vec![first.material(1, 1), first.material(2, 1)])),
                &mut VecSink::default(),
            )
            .expect("the first list");

            let handover = |i: usize, version| {
                next(&sites[i], version, |p| {
                    sites[i - 1]
                        .recovery
                        .hand_over(&sites[i].recovery, p)
                        .expect("sign")
                })
                .1
            };
            let last = &sites[2];
            let (list, update) = next(last, 6, |p| last.recovery.sign(p).expect("sign"));
            let mut desired = last.desired(1, vec![last.material(1, 3), last.material(2, 3)]);
            desired.trust_anchors = list;
            desired.trust_update = Some(update);
            let mut incomplete = desired.clone();
            incomplete.trust_handovers = vec![handover(2, 4)];
            e.apply(&validated(incomplete), &mut VecSink::default())
                .expect_err("without the first handover");
            assert_eq!(version_of(&e, 2), Some(1));

            desired.trust_handovers = vec![handover(1, 2), handover(2, 4)];
            let mut events = VecSink::default();
            e.apply(&validated(desired), &mut events)
                .expect("both handovers and the update");
            assert_eq!(peer_keys(&e), vec![2]);
            assert_eq!(version_of(&e, 2), Some(3));
            assert!(
                events
                    .0
                    .iter()
                    .any(|event| matches!(event, Event::TrustAnchorsUpdated { version: 6, .. }))
            );
        }
    }

    #[test]
    fn a_restart_keeps_revocations_and_accepted_versions() {
        let mesh = Mesh::new(&[1, 2, 3]);
        let backend = MemoryBackend::default();
        let old = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.material(2, 1),
                mesh.material(3, 1),
            ],
        );
        let mut e = engine_with(1, &backend);
        e.apply(&validated(old.clone()), &mut VecSink::default())
            .expect("accepted");
        let mut newer = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 2)]);
        newer.revocations = vec![Revocation::Node {
            node_id: node_id(3),
        }];
        e.apply(&validated(newer), &mut VecSink::default())
            .expect("accepted");
        assert_eq!(peer_keys(&e), vec![2]);

        // After a restart, an old desired state is received: the revoked 3 and the old version of 2 are both not
        // accepted
        let mut restarted = engine_with(1, &backend);
        let mut events = VecSink::default();
        restarted
            .apply(&validated(old), &mut events)
            .expect("accepted as a whole");
        let mut refused = rejected(&events);
        refused.sort();
        assert_eq!(refused, [Some(node_id(2)), Some(node_id(3))]);
        assert_eq!(version_of(&restarted, 2), None);
        assert_eq!(version_of(&restarted, 3), None);
        assert_eq!(version_of(&restarted, 1), Some(1));
    }

    #[test]
    fn a_rejected_file_at_startup_falls_back_to_the_last_accepted_state() {
        let mesh = Mesh::new(&[1, 2]);
        let backend = MemoryBackend::default();
        engine_with(1, &backend)
            .apply(
                &validated(mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)])),
                &mut VecSink::default(),
            )
            .expect("accepted");
        assert!(backend.get(crate::store::ACCEPTED_FILE).is_some());

        let mut restarted = engine_with(1, &backend);
        let mut events = VecSink::default();
        restarted
            .apply(&validated(mesh.desired(2, vec![])), &mut events)
            .expect_err("not for this node");
        assert!(restarted.apply_saved(&mut events));
        assert!(events.0.contains(&Event::AcceptedStateRestored));
        assert_eq!(peer_keys(&restarted), vec![2]);
    }

    #[test]
    fn a_new_version_of_the_own_policy_must_not_have_expired() {
        let mesh = Mesh::new(&[1, 2]);
        let past = Timestamp::from_unix_seconds(1_000_000_000);
        let expired = |n, v| mesh.material_expiring(mesh.policy(n, v), mesh_key(n), past);
        let mut e = engine(1);
        // The trust store has just been created (after a member already running upgrades): expiry is not checked
        e.apply(
            &validated(mesh.desired(1, vec![expired(1, 1), mesh.material(2, 1)])),
            &mut VecSink::default(),
        )
        .expect("accepted");
        assert_eq!(version_of(&e, 1), Some(1));
        // A new version that appears later has already expired: not accepted, version 1 continues to be used
        let mut events = VecSink::default();
        e.apply(
            &validated(mesh.desired(1, vec![expired(1, 2), mesh.material(2, 1)])),
            &mut events,
        )
        .expect("accepted as a whole");
        assert_eq!(rejected(&events), [Some(node_id(1))]);
        assert_eq!(version_of(&e, 1), Some(1));
        // A new version that has not expired is accepted as usual; other members' expiry is not checked
        e.apply(
            &validated(mesh.desired(1, vec![mesh.material(1, 3), expired(2, 2)])),
            &mut VecSink::default(),
        )
        .expect("accepted");
        assert_eq!(version_of(&e, 1), Some(3));
        assert_eq!(version_of(&e, 2), Some(2));
    }

    #[test]
    fn trust_store_failures_are_reported_until_a_write_succeeds() {
        let mesh = Mesh::new(&[1, 2]);
        let backend = MemoryBackend::default();
        backend.set_fail_writes(true);
        let mut e = engine_with(1, &backend);
        let doc = mesh.desired(1, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        let mut events = VecSink::default();
        e.apply(&validated(doc.clone()), &mut events)
            .expect("accepted");
        assert!(
            events
                .0
                .iter()
                .any(|e| matches!(e, Event::TrustStoreFailed { .. }))
        );
        // Mesh keeps working as usual
        assert_eq!(peer_keys(&e), vec![2]);
        backend.set_fail_writes(false);
        let mut events = VecSink::default();
        e.apply(&validated(doc), &mut events).expect("accepted");
        assert!(events.0.contains(&Event::TrustStoreSaved));
        assert!(backend.get(crate::store::TRUST_FILE).is_some());
    }
}
