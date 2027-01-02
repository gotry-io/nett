//! Desired state of the mesh: the parts of the desired state's `trust` and `mesh` partitions that
//! the mesh uses (design/protocol.md section 6).
//!
//! Sources only deliver documents ([`crate::source`]); validation happens once here at the boundary, and
//! only validated types are passed on afterwards.
//! Signed artifacts are only parsed for format here; signatures and admission are verified item by item by
//! [`crate::members`] and are never skipped because of the source.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use nett_core::id::{CredentialId, NodeId};
use nett_core::name::NodeName;
use nett_core::transport::{
    CertFingerprint, DomainName, MAX_TARGETS, ObfsKeyBytes, ObfsTarget, QuicTarget, TlsCheck,
    TlsTarget, TransportConfig,
};
use nett_trust::admission::AdmissionMaterial;
use nett_trust::anchors::{AnchorsError, TrustAnchors, TrustAnchorsDoc};
use nett_trust::revocation::Revocation;
use nett_trust::signed::SignedPayload;
use serde::{Deserialize, Serialize};

use nett_core::prefix::IpPrefix;

use crate::key::PresharedKey;
use crate::probe::TUNNEL_PROBE_PORT;

/// The site exports this file and the mesh reads it from the machine's configuration directory.
pub const DESIRED_FILE: &str = "desired.json";

/// Document form of the desired state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredMeshDoc {
    pub node_id: NodeId,
    pub reachability: Reachability,
    /// WireGuard port. Required for `public` nodes; for `dial-only` nodes the system assigns one when it is
    /// absent (design/mesh.md section 5.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    pub prefixes: MeshPrefixes,
    pub trust_anchors: TrustAnchorsDoc,
    /// The trust anchor update that made `trust_anchors`, signed by the recovery key; absent while
    /// the list is the site's first or the one the last handover made (design/auth.md section 11.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_update: Option<SignedPayload>,
    /// The handovers that replaced the recovery key, oldest first, for a node that missed some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_handovers: Vec<SignedPayload>,
    pub members: Vec<AdmissionMaterial>,
    pub revocations: Vec<Revocation>,
    pub paths: Vec<PathDoc>,
    /// Signed access rule set (design/mesh.md section 12); when absent, matching uses the default values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_rules: Option<SignedPayload>,
    /// Prefixes advertised by smart gateways, each a signed payload (design/mesh.md section 10).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_routes: Vec<SignedPayload>,
    /// Device credentials (design/devices.md section 4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceDoc>,
    /// The relays of the devices linked with this `dial-only` machine, which it probes so that they
    /// know where it is (design/devices.md section 7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_relays: Vec<DeviceRelayDoc>,
    /// Node name, not signed, used only for display (design/status.md section 5).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<NodeId, NodeName>,
    /// Aliases under the hostname suffix, not signed (design/mesh.md section 11).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<NodeName, AliasTarget>,
    /// The relay this machine runs, with the links assigned to it (design/mesh.md section 5.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayDoc>,
    /// This machine's obfuscated port, beside its WireGuard port (design/obfuscation.md section 2,
    /// ADR 0031).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<ObfsPortDoc>,
}

/// One device credential in the desired state (design/devices.md section 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDoc {
    /// Signed payload carrying the `device_credential` artifact.
    pub credential: SignedPayload,
    /// The member whose relay the device uses. Not signed: a relay only sees ciphertext.
    pub relay: NodeId,
    /// This machine is a WireGuard peer of the device, with this preshared key (design/devices.md
    /// section 8). Not signed: the signed rules decide what the device reaches here (section 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<PresharedKey>,
    /// The device's name, not signed, used only for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<NodeName>,
}

/// A relay this machine probes for the devices linked with it: the address of its UDP relay port and
/// the probe token between the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRelayDoc {
    pub relay: NodeId,
    pub endpoint: SocketAddr,
    pub token: ProbeToken,
}

/// Where an alias points (design/site.md section 4.2). The mesh resolves it only to what it
/// verified: a member it admitted, or an address inside a route a member it admitted advertises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AliasTarget {
    Node(NodeId),
    Address(IpAddr),
}

/// Relay assignment in the desired state (design/mesh.md section 5.2). Members are named by node ID;
/// the mesh resolves them to mesh public keys from the verified admission material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDoc {
    /// UDP relay port.
    pub port: u16,
    /// TCP port of the TLS transport; absent when the relay serves UDP only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_port: Option<u16>,
    /// UDP port of the QUIC transport (ADR 0042); absent when the relay does not serve QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_port: Option<u16>,
    /// Behind a reverse proxy that holds the TLS port: the local address nett-relay listens on for
    /// the proxy's WebSocket connections, instead of serving TLS itself (design/mesh.md section 5.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied: Option<SocketAddr>,
    pub members: Vec<RelayMemberDoc>,
    /// Pairs of members the relay forwards between.
    pub links: Vec<[NodeId; 2]>,
    /// The devices that use this relay, with the members it forwards between each and (design/devices.md
    /// section 7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<RelayDeviceDoc>,
    /// The obfuscated UDP transport, when the relay offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<ObfsPortDoc>,
}

/// A device's links through a relay. The mesh resolves the credential to its key from the verified
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDeviceDoc {
    pub credential: CredentialId,
    pub links: Vec<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayMemberDoc {
    pub node: NodeId,
    /// WireGuard address of a `public` member, bound before its first handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    /// Probe token between this member and the relay.
    pub token: ProbeToken,
    /// The member's own obfuscated port, at the address's IP, which a relay that offers obfuscated
    /// UDP reaches it through instead (design/obfuscation.md section 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<ObfsPortDoc>,
}

/// Network reachability of a node (design/architecture.md section 6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reachability {
    Public,
    DialOnly,
}

/// Mesh prefixes (design/mesh.md section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPrefixes {
    pub ipv4: IpPrefix,
    pub ipv6: IpPrefix,
}

/// Candidate paths to one peer, equivalent to the result of the Hub's computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathDoc {
    pub peer: NodeId,
    /// Reachability of the peer: determines which side decides the path for this pair (design/mesh.md
    /// section 8.3).
    pub peer_reachability: Reachability,
    /// Ordered as given by the Hub; the initial path is the first one, or the first chosen one.
    pub candidates: Vec<Candidate>,
    /// Which of them the user chose for this pair (design/mesh.md section 8.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<PathChoice>,
}

/// The paths the user chose for a pair of machines with `nett site path` (design/mesh.md section 8.6,
/// ADR 0038): the ones that match everything it names. Not signed, like the candidates: every path
/// carries the same ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathChoice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub way: Option<PathWay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<PathTransport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathWay {
    /// Between the two machines, over the LAN or the Internet.
    Direct,
    /// Through this machine's relay.
    Relay(NodeId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathTransport {
    /// Plain WireGuard over UDP.
    Udp,
    /// Obfuscated UDP (design/obfuscation.md).
    Obfs,
    /// QUIC datagrams over UDP 443, through a relay (ADR 0042).
    Quic,
    /// TLS, through a relay (design/mesh.md section 5.3).
    Tls,
}

impl PathChoice {
    /// `relay edge-vps over tls`, `direct`, `obfs`: what the choice names, with `name` for the
    /// relay's machine.
    pub fn text(&self, name: impl Fn(&NodeId) -> String) -> String {
        let way = self.way.as_ref().map(|way| match way {
            PathWay::Direct => "direct".to_owned(),
            PathWay::Relay(id) => format!("relay {}", name(id)),
        });
        match (way, self.transport) {
            (Some(way), Some(t)) => format!("{way} over {}", t.label()),
            (Some(way), None) => way,
            (None, Some(t)) => t.label().to_owned(),
            (None, None) => "any".to_owned(),
        }
    }
}

impl PathTransport {
    pub fn label(self) -> &'static str {
        match self {
            PathTransport::Udp => "udp",
            PathTransport::Obfs => "obfs",
            PathTransport::Quic => "quic",
            PathTransport::Tls => "tls",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Candidate {
    /// Direct public path: the address of the peer's WireGuard port.
    Direct { endpoint: SocketAddr },
    /// Obfuscated UDP to the peer's own obfuscated port (design/obfuscation.md section 5): its
    /// address, its key and the site's padding range. The userspace data plane wraps for it on the
    /// WireGuard socket; on kernel WireGuard the endpoint is the obfuscated transport's loopback port
    /// for this address.
    DirectObfs {
        endpoint: SocketAddr,
        key: ObfsSecret,
        padding: ObfsPadding,
    },
    /// Via a relay: the relay's node ID, the address of the relay port, and the probe token between this
    /// machine and this relay (design/mesh.md section 5.2).
    Relay {
        relay: NodeId,
        endpoint: SocketAddr,
        token: ProbeToken,
    },
    /// TLS transport via a relay (design/mesh.md section 5.3): the relay's TLS address and, exactly
    /// one of the two, the fingerprint of the certificate it serves itself or the domain of the
    /// reverse proxy it sits behind; the token is the same as for the UDP relay and authenticates
    /// the first probe on the WebSocket connection. The endpoint in WireGuard is the TLS transport's
    /// loopback port.
    RelayTls {
        relay: NodeId,
        address: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<CertFingerprint>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<DomainName>,
        token: ProbeToken,
    },
    /// Obfuscated UDP transport via a relay (design/obfuscation.md section 5): the relay's obfuscated
    /// port, its obfuscation key and the site's padding range; the token is the same as for the UDP
    /// relay. The endpoint in WireGuard is the transport's loopback port for this relay.
    RelayObfs {
        relay: NodeId,
        address: SocketAddr,
        key: ObfsSecret,
        padding: ObfsPadding,
        token: ProbeToken,
    },
    /// QUIC transport via a relay (ADR 0042): the relay's public QUIC UDP address and pinned
    /// certificate fingerprint; the token authenticates the first probe on the QUIC connection.
    /// The endpoint in WireGuard is the QUIC transport's loopback port.
    RelayQuic {
        relay: NodeId,
        address: SocketAddr,
        fingerprint: CertFingerprint,
        token: ProbeToken,
    },
    /// LAN direct path (design/mesh.md section 6): the peer's LAN address and WireGuard port, composed by
    /// the Hub when both are on the same LAN.
    Lan { endpoint: SocketAddr },
    /// Try hole punching for a direct path (design/mesh.md section 6.1): both sides are `dial-only`. The
    /// addresses are exchanged during hole punching, not here.
    Punch,
}

/// The TLS transport's loopback ports start here and are allocated in order of the relays' node IDs,
/// going around the machine's own UDP ports (ADR 0013: allocated by the mesh; design/mesh.md
/// section 5.3).
pub const TLS_LOOPBACK_BASE: u16 = 41830;
/// The obfuscated transport's loopback ports, allocated the same way, relays first and then peers'
/// obfuscated ports in the order of their addresses (design/obfuscation.md section 7).
pub const OBFS_LOOPBACK_BASE: u16 = 41850;
/// The QUIC transport's loopback ports, allocated in order of the relays' node IDs (ADR 0042).
pub const QUIC_LOOPBACK_BASE: u16 = 41880;
/// The machine's own UDP ports a transport's loopback ports may have to go around: its WireGuard
/// port, its obfuscated port, its relay port, its relay's obfuscated port and its relay's QUIC
/// port. Each binds every local address, loopback included.
const OWN_UDP_PORTS: u16 = 5;
const TLS_LOOPBACK_LAST: u16 = TLS_LOOPBACK_BASE + MAX_TARGETS as u16 + OWN_UDP_PORTS - 1;
const OBFS_LOOPBACK_LAST: u16 = OBFS_LOOPBACK_BASE + MAX_TARGETS as u16 + OWN_UDP_PORTS - 1;
const QUIC_LOOPBACK_LAST: u16 = QUIC_LOOPBACK_BASE + MAX_TARGETS as u16 + OWN_UDP_PORTS - 1;

/// Size limit of each file in the desired state file and the trust store (design/mesh.md section 17).
pub const MAX_DESIRED_BYTES: u64 = 4 << 20;
/// Upper limit on the number of members (and paths, node names, advertised prefixes) in one desired state.
pub const MAX_MEMBERS: usize = 256;
/// Upper limit on the number of device credentials in one desired state.
pub const MAX_DEVICES: usize = 256;
/// Upper limit on the number of aliases in one desired state.
pub const MAX_ALIASES: usize = 256;
/// Upper limit on the number of revocations: revocations are kept permanently, and each re-enrolled node
/// leaves one.
pub const MAX_REVOCATIONS: usize = 4096;
/// Upper limit on the links assigned to one relay.
pub const MAX_RELAY_LINKS: usize = 8192;

/// The probe port on the mesh address, which neither the WireGuard port nor a relay's ports may be:
/// they bind all local addresses, and the party that binds later fails (design/site.md section 4).
pub fn is_reserved_port(port: u16) -> bool {
    port == TUNNEL_PROBE_PORT
}

/// The ports the transports may take on loopback. A WireGuard port the system assigns avoids them
/// (design/mesh.md section 5.4); the transports go around a port the site gives the machine.
pub fn is_loopback_port(port: u16) -> bool {
    (TLS_LOOPBACK_BASE..=TLS_LOOPBACK_LAST).contains(&port)
        || (OBFS_LOOPBACK_BASE..=OBFS_LOOPBACK_LAST).contains(&port)
        || (QUIC_LOOPBACK_BASE..=QUIC_LOOPBACK_LAST).contains(&port)
}

/// Loopback ports from `base`, going around the machine's own UDP ports.
fn loopback_ports(base: u16, own: &[u16]) -> impl Iterator<Item = u16> + '_ {
    (base..).filter(move |port| !own.contains(port))
}

/// Probe token between a member and a relay. `Debug` does not print the contents (hard rule 10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProbeToken(#[serde(with = "nett_trust::encoding::b64_fixed")] pub [u8; 32]);

impl std::fmt::Debug for ProbeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProbeToken(<redacted>)")
    }
}

/// A relay's obfuscation key (design/obfuscation.md section 4). `Debug` does not print it, and it is
/// zeroized when dropped (hard rule 10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ObfsSecret(#[serde(with = "nett_trust::encoding::b64_fixed")] pub [u8; 32]);

impl std::fmt::Debug for ObfsSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ObfsSecret(<redacted>)")
    }
}

impl Drop for ObfsSecret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

pub use nett_core::transport::ObfsPadding;

/// An obfuscated port, a machine's own or its relay's (design/obfuscation.md section 2): the port, its
/// key and the site's padding range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObfsPortDoc {
    pub port: u16,
    pub key: ObfsSecret,
    pub padding: ObfsPadding,
}

/// Path configuration of one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPathConfig {
    pub reachability: Reachability,
    pub candidates: Vec<Candidate>,
    pub choice: Option<PathChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("desired state is not valid: {0}")]
    Document(String),
    #[error(transparent)]
    Anchors(#[from] AnchorsError),
    #[error("listen port must not be 0; leave it out to have the system pick one")]
    ListenPort,
    #[error("a public node needs a listen port: other members dial it")]
    PublicWithoutPort,
    #[error(
        "listen port {0} is the port nett's probes use on mesh addresses; pick another WireGuard port"
    )]
    ListenPortInUse(u16),
    #[error("mesh prefix {0} is not a private-use range of a sensible size")]
    Prefix(IpPrefix),
    #[error("paths list peer {0} more than once")]
    DuplicatePath(NodeId),
    #[error("TLS relay {0} is listed with different addresses or certificate checks")]
    TlsTargetConflict(NodeId),
    #[error("TLS relay {0} needs either a certificate fingerprint or a domain, not both")]
    TlsCheck(NodeId),
    #[error("paths list more than {MAX_TARGETS} TLS relays")]
    TooManyTlsRelays,
    #[error("QUIC relay {0} is listed with different addresses or certificate fingerprints")]
    QuicTargetConflict(NodeId),
    #[error("paths list more than {MAX_TARGETS} QUIC relays")]
    TooManyQuicRelays,
    #[error("obfuscated port {0} is listed with different keys or padding")]
    ObfsTargetConflict(String),
    #[error("paths list more than {MAX_TARGETS} obfuscated ports, relays' and peers' together")]
    TooManyObfsTargets,
    #[error(
        "obfuscated port {0} has a padding range outside 0-{max}",
        max = nett_core::transport::MAX_OBFS_PADDING
    )]
    ObfsPadding(String),
    #[error("this machine's obfuscated port: {0}")]
    Obfs(String),
    #[error("desired state lists more than {max} {what}")]
    TooMany { what: &'static str, max: usize },
    #[error("relay: {0}")]
    Relay(String),
    #[error("relay {0} of devices is listed twice")]
    DuplicateDeviceRelay(NodeId),
}

/// Validated desired state.
#[derive(Debug, Clone)]
pub struct DesiredMesh {
    pub node_id: NodeId,
    pub reachability: Reachability,
    pub listen_port: Option<u16>,
    pub prefixes: MeshPrefixes,
    pub anchors: TrustAnchors,
    /// Document form of the trust anchor list: compared with the trust anchors pinned on this machine
    /// (design/mesh.md section 4.2).
    pub trust_anchors: TrustAnchorsDoc,
    pub trust_update: Option<SignedPayload>,
    pub trust_handovers: Vec<SignedPayload>,
    pub members: Vec<AdmissionMaterial>,
    pub revocations: Vec<Revocation>,
    pub paths: BTreeMap<NodeId, PeerPathConfig>,
    pub access_rules: Option<SignedPayload>,
    pub advertised_routes: Vec<SignedPayload>,
    pub devices: Vec<DeviceDoc>,
    pub device_relays: Vec<DeviceRelayDoc>,
    pub names: BTreeMap<NodeId, NodeName>,
    pub aliases: BTreeMap<NodeName, AliasTarget>,
    pub relay: Option<RelayDoc>,
    pub obfs: Option<ObfsPortDoc>,
    /// TLS targets of the TLS transport, coming from the same place as [`DesiredMesh::tls_endpoints`].
    tls_targets: Vec<TlsTarget>,
    tls_endpoints: BTreeMap<NodeId, SocketAddr>,
    /// The obfuscated transport's targets and loopback ports, allocated like the TLS ones: relays'
    /// by node ID, peers' obfuscated ports by address.
    obfs_targets: Vec<ObfsTarget>,
    obfs_endpoints: BTreeMap<NodeId, SocketAddr>,
    peer_obfs_endpoints: BTreeMap<SocketAddr, SocketAddr>,
    /// QUIC targets and loopback ports, allocated in order of the relays' node IDs (ADR 0042).
    quic_targets: Vec<QuicTarget>,
    quic_endpoints: BTreeMap<NodeId, SocketAddr>,
    /// The document before validation: saved into the trust store after the whole is accepted, and used when
    /// the desired state file is rejected at startup.
    doc: DesiredMeshDoc,
}

impl DesiredMesh {
    pub fn doc(&self) -> &DesiredMeshDoc {
        &self.doc
    }

    /// The endpoint in WireGuard of each TLS relay: the loopback port the TLS transport opens for it.
    pub fn tls_endpoints(&self) -> &BTreeMap<NodeId, SocketAddr> {
        &self.tls_endpoints
    }

    /// TLS targets of the TLS transport: loopback port and the relay's TLS address.
    pub fn tls_targets(&self) -> &[TlsTarget] {
        &self.tls_targets
    }

    /// The endpoint in WireGuard of each obfuscated relay: the loopback port the transport opens for it.
    pub fn obfs_endpoints(&self) -> &BTreeMap<NodeId, SocketAddr> {
        &self.obfs_endpoints
    }

    /// Targets of the obfuscated transport: loopback port and the obfuscated port it reaches.
    pub fn obfs_targets(&self) -> &[ObfsTarget] {
        &self.obfs_targets
    }

    /// The endpoint in WireGuard of each peer's obfuscated port on kernel WireGuard: the loopback
    /// port the transport opens for it. The userspace data plane wraps for these ports itself and
    /// uses none of them.
    pub fn peer_obfs_endpoints(&self) -> &BTreeMap<SocketAddr, SocketAddr> {
        &self.peer_obfs_endpoints
    }

    /// The endpoint in WireGuard of each QUIC relay: the loopback port the QUIC transport opens for
    /// it (ADR 0042).
    pub fn quic_endpoints(&self) -> &BTreeMap<NodeId, SocketAddr> {
        &self.quic_endpoints
    }

    /// QUIC targets of the QUIC transport: loopback port, relay address and pinned fingerprint.
    pub fn quic_targets(&self) -> &[QuicTarget] {
        &self.quic_targets
    }

    /// The peers' obfuscated ports this machine reaches, with their keys and padding ranges.
    pub fn peer_obfs_ports(&self) -> impl Iterator<Item = (SocketAddr, &ObfsSecret, ObfsPadding)> {
        self.paths
            .values()
            .flat_map(|p| &p.candidates)
            .filter_map(|c| match c {
                Candidate::DirectObfs {
                    endpoint,
                    key,
                    padding,
                } => Some((*endpoint, key, *padding)),
                _ => None,
            })
    }

    /// Configuration handed to the TLS and obfuscated transports: the WireGuard port is the port the
    /// interface actually listens on (possibly assigned by the system); the data plane fills in the
    /// interface when it hands the configuration out. A data plane that wraps for peers' obfuscated
    /// ports itself (`inline_obfs`) leaves them out.
    pub fn transport(&self, wireguard_port: u16, inline_obfs: bool) -> TransportConfig {
        let peers: BTreeSet<SocketAddr> = self.peer_obfs_endpoints.values().copied().collect();
        TransportConfig {
            wireguard_port,
            targets: self.tls_targets.clone(),
            interface: None,
            obfs: self
                .obfs_targets
                .iter()
                .filter(|t| !(inline_obfs && peers.contains(&t.listen)))
                .cloned()
                .collect(),
            quic: self.quic_targets.clone(),
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let doc: DesiredMeshDoc =
            serde_json::from_slice(bytes).map_err(|e| ConfigError::Document(e.to_string()))?;
        Self::from_doc(doc)
    }

    pub fn from_doc(doc: DesiredMeshDoc) -> Result<Self, ConfigError> {
        for (what, len, max) in [
            ("members", doc.members.len(), MAX_MEMBERS),
            ("revocations", doc.revocations.len(), MAX_REVOCATIONS),
            ("paths", doc.paths.len(), MAX_MEMBERS),
            ("names", doc.names.len(), MAX_MEMBERS),
            (
                "advertised routes",
                doc.advertised_routes.len(),
                MAX_MEMBERS,
            ),
            ("devices", doc.devices.len(), MAX_DEVICES),
            ("relays of devices", doc.device_relays.len(), MAX_MEMBERS),
            ("aliases", doc.aliases.len(), MAX_ALIASES),
        ] {
            if len > max {
                return Err(ConfigError::TooMany { what, max });
            }
        }
        let source = doc.clone();
        match doc.listen_port {
            Some(0) => return Err(ConfigError::ListenPort),
            Some(port) if is_reserved_port(port) => {
                return Err(ConfigError::ListenPortInUse(port));
            }
            None if doc.reachability == Reachability::Public => {
                return Err(ConfigError::PublicWithoutPort);
            }
            _ => {}
        }
        for prefix in [doc.prefixes.ipv4, doc.prefixes.ipv6] {
            if !is_sensible_mesh_prefix(&prefix) {
                return Err(ConfigError::Prefix(prefix));
            }
        }
        let mut tls: BTreeMap<NodeId, (SocketAddr, TlsCheck)> = BTreeMap::new();
        for c in doc.paths.iter().flat_map(|p| &p.candidates) {
            if let Candidate::RelayTls {
                relay,
                address,
                fingerprint,
                domain,
                ..
            } = c
            {
                let check = match (fingerprint, domain) {
                    (Some(f), None) => TlsCheck::Fingerprint(*f),
                    (None, Some(d)) => TlsCheck::Domain(d.clone()),
                    _ => return Err(ConfigError::TlsCheck(relay.clone())),
                };
                let target = (*address, check);
                if tls
                    .insert(relay.clone(), target.clone())
                    .is_some_and(|prev| prev != target)
                {
                    return Err(ConfigError::TlsTargetConflict(relay.clone()));
                }
            }
        }
        if tls.len() > MAX_TARGETS {
            return Err(ConfigError::TooManyTlsRelays);
        }
        if let Some(obfs) = &doc.obfs {
            check_own_obfs(&doc, obfs)?;
        }
        let mut own: Vec<u16> = doc
            .listen_port
            .into_iter()
            .chain(doc.obfs.as_ref().map(|o| o.port))
            .chain(doc.relay.iter().flat_map(|r| {
                std::iter::once(r.port)
                    .chain(r.obfs.as_ref().map(|o| o.port))
                    .chain(r.quic_port)
            }))
            .collect();
        let mut tls_endpoints = BTreeMap::new();
        let mut targets = Vec::new();
        for (port, (relay, (connect, check))) in loopback_ports(TLS_LOOPBACK_BASE, &own).zip(tls) {
            let listen = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
            tls_endpoints.insert(relay, listen);
            targets.push(TlsTarget {
                listen,
                connect,
                check,
            });
        }
        own.extend(tls_endpoints.values().map(SocketAddr::port));
        // The obfuscated ports this machine reaches: relays' by node ID, then peers' by address
        type Port<'a> = (SocketAddr, &'a ObfsSecret, ObfsPadding);
        let mut relays: BTreeMap<NodeId, Port> = BTreeMap::new();
        let mut peers: BTreeMap<SocketAddr, (&ObfsSecret, ObfsPadding)> = BTreeMap::new();
        for c in doc.paths.iter().flat_map(|p| &p.candidates) {
            let (named, port) = match c {
                Candidate::RelayObfs {
                    relay,
                    address,
                    key,
                    padding,
                    ..
                } => (relay.to_string(), (*address, key, *padding)),
                Candidate::DirectObfs {
                    endpoint,
                    key,
                    padding,
                } => (endpoint.to_string(), (*endpoint, key, *padding)),
                _ => continue,
            };
            if !port.2.is_valid() {
                return Err(ConfigError::ObfsPadding(named));
            }
            let conflict = match c {
                Candidate::RelayObfs { relay, .. } => relays
                    .insert(relay.clone(), port)
                    .is_some_and(|prev| prev != port),
                _ => peers
                    .insert(port.0, (port.1, port.2))
                    .is_some_and(|prev| prev != (port.1, port.2)),
            };
            if conflict {
                return Err(ConfigError::ObfsTargetConflict(named));
            }
        }
        if relays.len() + peers.len() > MAX_TARGETS {
            return Err(ConfigError::TooManyObfsTargets);
        }
        let mut obfs_endpoints = BTreeMap::new();
        let mut peer_obfs_endpoints = BTreeMap::new();
        let mut obfs_targets = Vec::new();
        let ports = relays
            .into_iter()
            .map(|(relay, port)| (Some(relay), port))
            .chain(
                peers
                    .into_iter()
                    .map(|(addr, (key, padding))| (None, (addr, key, padding))),
            );
        for (port, (relay, (connect, key, padding))) in
            loopback_ports(OBFS_LOOPBACK_BASE, &own).zip(ports)
        {
            let listen = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
            match relay {
                Some(relay) => obfs_endpoints.insert(relay, listen),
                None => peer_obfs_endpoints.insert(connect, listen),
            };
            obfs_targets.push(ObfsTarget {
                listen,
                connect,
                key: ObfsKeyBytes(key.0),
                padding,
            });
        }
        own.extend(obfs_targets.iter().map(|t| t.listen.port()));
        let mut quic: BTreeMap<NodeId, (SocketAddr, CertFingerprint)> = BTreeMap::new();
        for c in doc.paths.iter().flat_map(|p| &p.candidates) {
            if let Candidate::RelayQuic {
                relay,
                address,
                fingerprint,
                ..
            } = c
            {
                let target = (*address, *fingerprint);
                if quic
                    .insert(relay.clone(), target)
                    .is_some_and(|prev| prev != target)
                {
                    return Err(ConfigError::QuicTargetConflict(relay.clone()));
                }
            }
        }
        if quic.len() > MAX_TARGETS {
            return Err(ConfigError::TooManyQuicRelays);
        }
        let mut quic_endpoints = BTreeMap::new();
        let mut quic_targets = Vec::new();
        for (port, (relay, (connect, fingerprint))) in
            loopback_ports(QUIC_LOOPBACK_BASE, &own).zip(quic)
        {
            let listen = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
            quic_endpoints.insert(relay, listen);
            quic_targets.push(QuicTarget {
                listen,
                connect,
                fingerprint,
            });
        }
        if let Some(relay) = &doc.relay {
            check_relay(relay, &doc.prefixes)?;
        }
        let mut device_relays = BTreeSet::new();
        for r in &doc.device_relays {
            if !device_relays.insert(&r.relay) {
                return Err(ConfigError::DuplicateDeviceRelay(r.relay.clone()));
            }
        }
        let mut paths = BTreeMap::new();
        for path in doc.paths {
            let config = PeerPathConfig {
                reachability: path.peer_reachability,
                candidates: path.candidates,
                choice: path.choice,
            };
            if paths.insert(path.peer.clone(), config).is_some() {
                return Err(ConfigError::DuplicatePath(path.peer));
            }
        }
        Ok(Self {
            node_id: doc.node_id,
            reachability: doc.reachability,
            listen_port: doc.listen_port,
            prefixes: doc.prefixes,
            anchors: TrustAnchors::from_doc(&doc.trust_anchors)?,
            trust_anchors: doc.trust_anchors,
            trust_update: doc.trust_update,
            trust_handovers: doc.trust_handovers,
            members: doc.members,
            revocations: doc.revocations,
            paths,
            access_rules: doc.access_rules,
            advertised_routes: doc.advertised_routes,
            devices: doc.devices,
            device_relays: doc.device_relays,
            names: doc.names,
            aliases: doc.aliases,
            relay: doc.relay,
            obfs: doc.obfs,
            tls_targets: targets,
            tls_endpoints,
            obfs_targets,
            obfs_endpoints,
            peer_obfs_endpoints,
            quic_targets,
            quic_endpoints,
            doc: source,
        })
    }
}

/// This machine's obfuscated port is on a `public` machine, has a valid padding range and is none of
/// its other UDP ports.
fn check_own_obfs(doc: &DesiredMeshDoc, obfs: &ObfsPortDoc) -> Result<(), ConfigError> {
    if doc.reachability != Reachability::Public {
        return Err(ConfigError::Obfs(
            "only a public machine offers one: others reach it at its public address".into(),
        ));
    }
    let relay_port = |r: &RelayDoc| {
        r.port == obfs.port
            || r.obfs.as_ref().map(|o| o.port) == Some(obfs.port)
            || r.quic_port == Some(obfs.port)
    };
    if obfs.port == 0
        || is_reserved_port(obfs.port)
        || doc.listen_port == Some(obfs.port)
        || doc.relay.as_ref().is_some_and(relay_port)
    {
        return Err(ConfigError::Obfs(format!(
            "port {} is 0, the probe port, the WireGuard port or one of the relay's ports",
            obfs.port
        )));
    }
    if !obfs.padding.is_valid() {
        return Err(ConfigError::Obfs(format!(
            "padding {}-{} is not within 0-{} with the minimum first",
            obfs.padding.min,
            obfs.padding.max,
            nett_core::transport::MAX_OBFS_PADDING
        )));
    }
    Ok(())
}

/// The relay section is consistent: ports in range, members listed once, links between listed
/// members, and nett-relay behind a proxy only on an address the proxy reaches from this machine.
fn check_relay(relay: &RelayDoc, prefixes: &MeshPrefixes) -> Result<(), ConfigError> {
    if relay.port == 0
        || relay.tls_port == Some(0)
        || relay.quic_port == Some(0)
        || relay.proxied.is_some_and(|a| a.port() == 0)
    {
        return Err(ConfigError::Relay("ports must not be 0".into()));
    }
    if let Some(qp) = relay.quic_port
        && (qp == relay.port || relay.obfs.as_ref().map(|o| o.port) == Some(qp))
    {
        return Err(ConfigError::Relay(
            "the QUIC port must differ from the relay's UDP and obfuscated ports".into(),
        ));
    }
    if let Some(listen) = relay.proxied {
        if relay.tls_port.is_none() {
            return Err(ConfigError::Relay(
                "a relay behind a reverse proxy needs the proxy's TLS port".into(),
            ));
        }
        if !is_local_listen(listen.ip(), prefixes) {
            return Err(ConfigError::Relay(format!(
                "nett-relay listens for the reverse proxy on {listen}, which is not a loopback, \
                 private-use or mesh address"
            )));
        }
    }
    if let Some(obfs) = &relay.obfs {
        if obfs.port == 0 || obfs.port == relay.port {
            return Err(ConfigError::Relay(
                "the obfuscated port must be set and differ from the relay port".into(),
            ));
        }
        if !obfs.padding.is_valid() {
            return Err(ConfigError::Relay(format!(
                "obfuscation padding {}-{} is not within 0-{} with the minimum first",
                obfs.padding.min,
                obfs.padding.max,
                nett_core::transport::MAX_OBFS_PADDING
            )));
        }
    }
    if relay.members.len() > MAX_MEMBERS {
        return Err(ConfigError::TooMany {
            what: "relay members",
            max: MAX_MEMBERS,
        });
    }
    let device_links: usize = relay.devices.iter().map(|d| d.links.len()).sum();
    if relay.links.len() + device_links > MAX_RELAY_LINKS {
        return Err(ConfigError::TooMany {
            what: "relay links",
            max: MAX_RELAY_LINKS,
        });
    }
    if relay.devices.len() > MAX_DEVICES {
        return Err(ConfigError::TooMany {
            what: "relay devices",
            max: MAX_DEVICES,
        });
    }
    let mut members = std::collections::BTreeSet::new();
    for m in &relay.members {
        if !members.insert(&m.node) {
            return Err(ConfigError::Relay(format!(
                "member {} is listed twice",
                m.node
            )));
        }
        if let Some(obfs) = &m.obfs
            && (m.address.is_none() || obfs.port == 0 || !obfs.padding.is_valid())
        {
            return Err(ConfigError::Relay(format!(
                "member {}'s obfuscated port needs its address, a port and a valid padding range",
                m.node
            )));
        }
    }
    for [a, b] in &relay.links {
        if a == b {
            return Err(ConfigError::Relay(format!("link of {a} with itself")));
        }
        if let Some(missing) = [a, b].into_iter().find(|n| !members.contains(n)) {
            return Err(ConfigError::Relay(format!(
                "a link names {missing}, which is not among the relay's members"
            )));
        }
    }
    let mut devices = BTreeSet::new();
    for d in &relay.devices {
        if !devices.insert(&d.credential) {
            return Err(ConfigError::Relay(format!(
                "device {} is listed twice",
                d.credential
            )));
        }
        if let Some(missing) = d.links.iter().find(|n| !members.contains(n)) {
            return Err(ConfigError::Relay(format!(
                "a device's link names {missing}, which is not among the relay's members"
            )));
        }
    }
    Ok(())
}

/// Mesh prefixes may only come from private address ranges and must be of reasonable size: all traffic to
/// the mesh prefixes enters `nett0`, and an oversized prefix (for example `0.0.0.0/0`) would swallow the
/// machine's other traffic (including traffic to the Hub).
/// An address nett-relay may serve plain WebSocket on for a reverse proxy (design/mesh.md section
/// 5.3): loopback, private-use or in the mesh prefixes, which only the machine, its containers and
/// the members the filter lets through reach; never a public one.
pub fn is_local_listen(ip: IpAddr, prefixes: &MeshPrefixes) -> bool {
    let private = match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    };
    ip.is_loopback() || private || prefixes.ipv4.contains(ip) || prefixes.ipv6.contains(ip)
}

fn is_sensible_mesh_prefix(prefix: &IpPrefix) -> bool {
    let private: &[(&str, u8)] = if prefix.is_ipv4() {
        &[
            ("10.0.0.0/8", 30),
            ("172.16.0.0/12", 30),
            ("192.168.0.0/16", 30),
            ("100.64.0.0/10", 30),
        ]
    } else {
        // ULA; Hub generates a /48 at initialization
        &[("fc00::/7", 120)]
    };
    private.iter().any(|(range, max_len)| {
        let range: IpPrefix = range.parse().expect("built-in prefix is valid");
        range.covers(prefix)
            && prefix.prefix_len() <= *max_len
            && prefix.prefix_len() >= min_len(prefix.addr())
    })
}

fn min_len(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 8 } else { 48 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Mesh, credential_id, node_id};

    #[test]
    fn a_relays_devices_are_listed_once_and_linked_with_its_members() {
        let mesh = Mesh::new(&[1]);
        let prefixes = mesh.desired(1, vec![]).prefixes;
        let device = |n: u8, links: Vec<NodeId>| RelayDeviceDoc {
            credential: credential_id(n),
            links,
        };
        let relay = |devices: Vec<RelayDeviceDoc>| RelayDoc {
            port: 41822,
            tls_port: None,
            proxied: None,
            quic_port: None,
            members: vec![RelayMemberDoc {
                node: node_id(1),
                address: None,
                token: ProbeToken([1; 32]),
                obfs: None,
            }],
            links: vec![],
            devices,
            obfs: None,
        };
        let check = |devices| check_relay(&relay(devices), &prefixes);
        check(vec![device(7, vec![node_id(1)]), device(8, vec![])]).expect("valid");
        for refused in [
            vec![device(7, vec![node_id(1)]), device(7, vec![])],
            vec![device(7, vec![node_id(2)])],
        ] {
            assert!(matches!(check(refused), Err(ConfigError::Relay(_))));
        }
        let many = vec![device(7, vec![node_id(1); MAX_RELAY_LINKS + 1])];
        assert_eq!(
            check(many),
            Err(ConfigError::TooMany {
                what: "relay links",
                max: MAX_RELAY_LINKS
            })
        );
    }

    #[test]
    fn a_relay_measured_for_devices_is_listed_once() {
        let mesh = Mesh::new(&[1, 2]);
        let mut doc = mesh.desired(2, vec![mesh.material(1, 1), mesh.material(2, 1)]);
        doc.devices = vec![mesh.linked_device(9, 1)];
        let probed = DeviceRelayDoc {
            relay: node_id(1),
            endpoint: "192.0.2.1:41822".parse().expect("addr"),
            token: ProbeToken([7; 32]),
        };
        doc.device_relays = vec![probed.clone(), probed];
        assert!(matches!(
            DesiredMesh::from_doc(doc),
            Err(ConfigError::DuplicateDeviceRelay(_))
        ));
    }

    #[test]
    fn relay_credentials_are_redacted_in_desired_state_debug_output() {
        let obfs = || ObfsPortDoc {
            port: 41824,
            key: ObfsSecret([9; 32]),
            padding: ObfsPadding { min: 8, max: 64 },
        };
        let relay = RelayDoc {
            port: 41822,
            tls_port: None,
            proxied: None,
            quic_port: None,
            members: vec![RelayMemberDoc {
                node: node_id(1),
                address: None,
                token: ProbeToken([7; 32]),
                obfs: Some(obfs()),
            }],
            links: vec![],
            devices: vec![],
            obfs: Some(obfs()),
        };
        let shown = format!("{relay:?}");
        assert!(shown.contains("ProbeToken(<redacted>)"), "{shown}");
        assert!(shown.contains("ObfsSecret(<redacted>)"), "{shown}");
        assert!(
            !shown.contains("7, 7") && !shown.contains("9, 9"),
            "{shown}"
        );
    }

    #[test]
    fn a_desired_relay_list_stops_at_the_site_member_limit() {
        let mesh = Mesh::new(&[1]);
        let prefixes = mesh.desired(1, vec![]).prefixes;
        let mut relay = RelayDoc {
            port: 41822,
            tls_port: None,
            proxied: None,
            quic_port: None,
            members: (0..=MAX_MEMBERS as u64)
                .map(|n| RelayMemberDoc {
                    node: NodeId::from_parts(n, [0; 10]),
                    address: None,
                    token: ProbeToken([1; 32]),
                    obfs: None,
                })
                .collect(),
            links: vec![],
            devices: vec![],
            obfs: None,
        };
        assert_eq!(
            check_relay(&relay, &prefixes),
            Err(ConfigError::TooMany {
                what: "relay members",
                max: MAX_MEMBERS
            })
        );
        relay.members.pop();
        check_relay(&relay, &prefixes).expect("as many members as the site holds");
    }

    #[test]
    fn revocation_count_is_bounded() {
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        doc.revocations = vec![
            Revocation::Node {
                node_id: node_id(9)
            };
            MAX_REVOCATIONS + 1
        ];
        assert_eq!(
            DesiredMesh::from_doc(doc).err(),
            Some(ConfigError::TooMany {
                what: "revocations",
                max: MAX_REVOCATIONS
            })
        );
    }

    #[test]
    fn mesh_prefixes_must_be_private_and_sized() {
        for (s, ok) in [
            ("100.88.0.0/16", true),
            ("10.0.0.0/8", true),
            ("100.0.0.0/8", false),
            ("0.0.0.0/0", false),
            ("8.8.0.0/16", false),
            ("100.88.0.0/31", false),
            ("fd00:88::/48", true),
            ("fd00::/8", false),
            ("2001:db8::/48", false),
        ] {
            let p: IpPrefix = s.parse().expect(s);
            assert_eq!(is_sensible_mesh_prefix(&p), ok, "{s}");
        }
    }

    #[test]
    fn listen_port_avoids_the_ports_nett_uses_itself() {
        use crate::testutil::Mesh;
        let mesh = Mesh::new(&[1]);
        let with_port = |reachability, port| {
            let mut doc = mesh.desired(1, vec![]);
            doc.reachability = reachability;
            doc.listen_port = port;
            DesiredMesh::from_doc(doc).map(|d| d.listen_port)
        };
        for reachability in [Reachability::Public, Reachability::DialOnly] {
            assert_eq!(
                with_port(reachability, Some(0)).err(),
                Some(ConfigError::ListenPort)
            );
            assert_eq!(
                with_port(reachability, Some(TUNNEL_PROBE_PORT)).err(),
                Some(ConfigError::ListenPortInUse(TUNNEL_PROBE_PORT))
            );
            // The transports' loopback ports go around a port the site gives
            for port in [41820, 41822, TLS_LOOPBACK_BASE, OBFS_LOOPBACK_BASE] {
                assert_eq!(with_port(reachability, Some(port)), Ok(Some(port)));
            }
        }
        // No port: dial-only gets one from the system, public does not (others connect to it by port)
        assert_eq!(with_port(Reachability::DialOnly, None), Ok(None));
        assert_eq!(
            with_port(Reachability::Public, None).err(),
            Some(ConfigError::PublicWithoutPort)
        );
    }

    /// A public machine whose own ports fall among the transports' loopback ports, as a site may
    /// have chosen them before a release took those ports: the desired state stays valid, and the
    /// loopback ports go around the machine's own.
    #[test]
    fn loopback_ports_go_around_the_machines_own_ports() {
        use crate::testutil::{Mesh, node_id};
        let obfs = |relay: u8| Candidate::RelayObfs {
            relay: node_id(relay),
            address: format!("198.51.100.{relay}:30000").parse().expect("addr"),
            key: ObfsSecret([relay; 32]),
            padding: ObfsPadding { min: 0, max: 64 },
            token: ProbeToken([relay; 32]),
        };
        let tls = |relay: u8| Candidate::RelayTls {
            relay: node_id(relay),
            address: format!("198.51.100.{relay}:443").parse().expect("addr"),
            fingerprint: Some(CertFingerprint([relay; 32])),
            domain: None,
            token: ProbeToken([relay; 32]),
        };
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        doc.reachability = Reachability::Public;
        doc.listen_port = Some(OBFS_LOOPBACK_BASE);
        doc.relay = Some(RelayDoc {
            port: OBFS_LOOPBACK_BASE + 2,
            tls_port: Some(443),
            proxied: None,
            quic_port: None,
            members: vec![],
            links: vec![],
            devices: vec![],
            obfs: Some(ObfsPortDoc {
                port: TLS_LOOPBACK_BASE,
                key: ObfsSecret([1; 32]),
                padding: ObfsPadding { min: 0, max: 64 },
            }),
        });
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![obfs(7), obfs(8), obfs(9), tls(7), tls(8)],
            choice: None,
        }];
        let desired = DesiredMesh::from_doc(doc).expect("valid");
        let ports = |endpoints: &BTreeMap<NodeId, SocketAddr>| -> Vec<u16> {
            endpoints.values().map(SocketAddr::port).collect()
        };
        assert_eq!(
            ports(desired.obfs_endpoints()),
            [
                OBFS_LOOPBACK_BASE + 1,
                OBFS_LOOPBACK_BASE + 3,
                OBFS_LOOPBACK_BASE + 4
            ]
        );
        assert_eq!(
            ports(desired.tls_endpoints()),
            [TLS_LOOPBACK_BASE + 1, TLS_LOOPBACK_BASE + 2]
        );
        let transport = desired.transport(OBFS_LOOPBACK_BASE, false);
        assert_eq!(transport.validate(), Ok(()));
    }

    #[test]
    fn tls_relays_get_loopback_ports_in_relay_order() {
        use crate::testutil::{Mesh, node_id};
        let tls = |relay: u8, fp: u8| Candidate::RelayTls {
            relay: node_id(relay),
            address: format!("198.51.100.{relay}:443").parse().expect("addr"),
            fingerprint: Some(CertFingerprint([fp; 32])),
            domain: None,
            token: ProbeToken([relay; 32]),
        };
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        doc.paths = vec![
            PathDoc {
                peer: node_id(2),
                peer_reachability: Reachability::Public,
                candidates: vec![tls(9, 1), tls(8, 2)],
                choice: None,
            },
            PathDoc {
                peer: node_id(3),
                peer_reachability: Reachability::Public,
                candidates: vec![tls(9, 1)],
                choice: None,
            },
        ];
        let desired = DesiredMesh::from_doc(doc.clone()).expect("valid");
        let port = |relay: u8| desired.tls_endpoints()[&node_id(relay)].port();
        assert_eq!(
            (port(8), port(9)),
            (TLS_LOOPBACK_BASE, TLS_LOOPBACK_BASE + 1)
        );
        let transport = desired.transport(51000, false);
        assert_eq!(transport.targets.len(), 2);
        assert_eq!(transport.wireguard_port, 51000);
        assert_eq!(transport.validate(), Ok(()));
        // The same relay was given two different fingerprints
        doc.paths[1].candidates = vec![tls(9, 7)];
        assert!(matches!(
            DesiredMesh::from_doc(doc),
            Err(ConfigError::TlsTargetConflict(_))
        ));
    }

    /// A TLS candidate names how its certificate is checked, by fingerprint or by the domain of the
    /// reverse proxy in front of the relay, never both or neither; the target carries the domain to
    /// the transport.
    #[test]
    fn a_tls_relay_is_checked_by_fingerprint_or_by_domain() {
        use crate::testutil::{Mesh, node_id};
        let tls =
            |fingerprint: Option<CertFingerprint>, domain: Option<&str>| Candidate::RelayTls {
                relay: node_id(9),
                address: "198.51.100.9:443".parse().expect("addr"),
                fingerprint,
                domain: domain.map(|d| d.parse().expect("domain")),
                token: ProbeToken([9; 32]),
            };
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        let with = |c: Candidate| {
            let mut doc = doc.clone();
            doc.paths = vec![PathDoc {
                peer: node_id(2),
                peer_reachability: Reachability::Public,
                candidates: vec![c],
                choice: None,
            }];
            DesiredMesh::from_doc(doc)
        };
        let desired = with(tls(None, Some("relay.example.com"))).expect("valid");
        assert_eq!(
            desired.tls_targets()[0].check,
            TlsCheck::Domain("relay.example.com".parse().expect("domain"))
        );
        for bad in [
            tls(Some(CertFingerprint([1; 32])), Some("relay.example.com")),
            tls(None, None),
        ] {
            assert!(matches!(with(bad), Err(ConfigError::TlsCheck(_))));
        }
        // The two forms of one relay conflict like two fingerprints do
        doc.paths = vec![PathDoc {
            peer: node_id(2),
            peer_reachability: Reachability::Public,
            candidates: vec![
                tls(Some(CertFingerprint([1; 32])), None),
                tls(None, Some("relay.example.com")),
            ],
            choice: None,
        }];
        assert!(matches!(
            DesiredMesh::from_doc(doc),
            Err(ConfigError::TlsTargetConflict(_))
        ));
    }

    /// Behind a reverse proxy nett-relay serves plain WebSocket, so it listens only where the proxy
    /// on the machine reaches it: a loopback, private-use or mesh address, never a public one, and
    /// only with the proxy's TLS port.
    #[test]
    fn nett_relay_behind_a_proxy_listens_on_a_local_address_only() {
        use crate::testutil::Mesh;
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        doc.reachability = Reachability::Public;
        doc.listen_port = Some(41820);
        let with = |tls_port: Option<u16>, listen: &str| {
            let mut doc = doc.clone();
            doc.relay = Some(RelayDoc {
                port: 41822,
                tls_port,
                proxied: Some(listen.parse().expect("addr")),
                quic_port: None,
                members: vec![],
                links: vec![],
                devices: vec![],
                obfs: None,
            });
            DesiredMesh::from_doc(doc)
        };
        let mesh_address = SocketAddr::new(doc.prefixes.ipv4.addr(), 41823);
        for local in [
            mesh_address.to_string().as_str(),
            "127.0.0.1:41823",
            "172.17.0.1:41823",
            "[fd00::1]:41823",
        ] {
            assert!(with(Some(443), local).is_ok(), "{local}");
        }
        for public in ["198.51.100.1:41823", "0.0.0.0:41823", "[2001:db8::1]:41823"] {
            assert!(
                matches!(with(Some(443), public), Err(ConfigError::Relay(_))),
                "{public}"
            );
        }
        assert!(matches!(
            with(None, "127.0.0.1:41823"),
            Err(ConfigError::Relay(_))
        ));
        assert!(matches!(
            with(Some(443), "127.0.0.1:0"),
            Err(ConfigError::Relay(_))
        ));
    }
    /// A peer's obfuscated port gets a loopback port after the relays', for kernel WireGuard; a data
    /// plane that wraps itself leaves it out of the transport. This machine's own obfuscated port is
    /// only on a public machine and is none of its other ports, which the loopback ports go around.
    #[test]
    fn peers_obfuscated_ports_get_loopback_ports_after_the_relays() {
        use crate::testutil::{Mesh, node_id};
        let padding = ObfsPadding { min: 0, max: 64 };
        let direct = |peer: u8| Candidate::DirectObfs {
            endpoint: format!("198.51.100.{peer}:30000").parse().expect("addr"),
            key: ObfsSecret([peer; 32]),
            padding,
        };
        let relay = Candidate::RelayObfs {
            relay: node_id(9),
            address: "198.51.100.9:30001".parse().expect("addr"),
            key: ObfsSecret([9; 32]),
            padding,
            token: ProbeToken([9; 32]),
        };
        let mesh = Mesh::new(&[1]);
        let mut doc = mesh.desired(1, vec![]);
        doc.reachability = Reachability::Public;
        doc.listen_port = Some(41820);
        doc.obfs = Some(ObfsPortDoc {
            port: OBFS_LOOPBACK_BASE + 1,
            key: ObfsSecret([1; 32]),
            padding,
        });
        doc.paths = vec![
            PathDoc {
                peer: node_id(3),
                peer_reachability: Reachability::Public,
                candidates: vec![direct(3), relay.clone()],
                choice: None,
            },
            PathDoc {
                peer: node_id(2),
                peer_reachability: Reachability::Public,
                candidates: vec![direct(2)],
                choice: None,
            },
        ];
        let desired = DesiredMesh::from_doc(doc.clone()).expect("valid");
        let at =
            |peer: u8| -> SocketAddr { format!("198.51.100.{peer}:30000").parse().expect("addr") };
        assert_eq!(
            desired.obfs_endpoints()[&node_id(9)].port(),
            OBFS_LOOPBACK_BASE
        );
        assert_eq!(
            [2, 3].map(|p| desired.peer_obfs_endpoints()[&at(p)].port()),
            [OBFS_LOOPBACK_BASE + 2, OBFS_LOOPBACK_BASE + 3],
            "after the relay, going around this machine's own obfuscated port"
        );
        assert_eq!(desired.peer_obfs_ports().count(), 2);
        let kernel = desired.transport(41820, false);
        let inline = desired.transport(41820, true);
        assert_eq!((kernel.obfs.len(), inline.obfs.len()), (3, 1));
        assert_eq!(inline.obfs[0].listen.port(), OBFS_LOOPBACK_BASE);

        // The same address with another key
        let mut conflict = doc.clone();
        conflict.paths[1].candidates = vec![Candidate::DirectObfs {
            endpoint: at(3),
            key: ObfsSecret([7; 32]),
            padding,
        }];
        assert!(matches!(
            DesiredMesh::from_doc(conflict),
            Err(ConfigError::ObfsTargetConflict(_))
        ));
        // Not public, or on one of its own ports
        for change in [
            |d: &mut DesiredMeshDoc| d.reachability = Reachability::DialOnly,
            |d: &mut DesiredMeshDoc| d.listen_port = Some(OBFS_LOOPBACK_BASE + 1),
            |d: &mut DesiredMeshDoc| {
                d.obfs.as_mut().expect("obfs").port = TUNNEL_PROBE_PORT;
            },
            |d: &mut DesiredMeshDoc| {
                d.obfs.as_mut().expect("obfs").padding = ObfsPadding { min: 9, max: 1 };
            },
        ] {
            let mut bad = doc.clone();
            change(&mut bad);
            assert!(matches!(
                DesiredMesh::from_doc(bad),
                Err(ConfigError::Obfs(_))
            ));
        }
    }
}
