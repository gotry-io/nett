//! Site state (design/site.md section 8): machines, permissions, access rules, and the signed
//! artifacts with their versions. It holds no private key: the recovery key is stored in a separate
//! file in the site directory and read only when signing.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use nett_core::id::{CredentialId, DeviceId, NodeId};
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_core::transport::{CertFingerprint, DomainName, TlsCheck};
use nett_mesh::config::{
    AliasTarget, MAX_ALIASES, MAX_DEVICES, MAX_MEMBERS, MeshPrefixes, ObfsPadding, PathChoice,
    Reachability, is_local_listen, is_reserved_port,
};
use nett_mesh::lan::LanAddress;
use nett_trust::admission::AdmissionMaterial;
use nett_trust::anchors::TrustAnchorsDoc;
use nett_trust::encoding::Sha256Digest;
use nett_trust::keys::{EnrollmentPublicKey, X25519PublicKey};
use nett_trust::payload::{MAX_SERVED_PORTS, MeshAddresses, PortRange, ServedPort};
use nett_trust::release::Version;
use nett_trust::signed::SignedPayload;
use nett_trust::update::MAX_HANDOVERS;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::SiteError;

/// Format version of the site state.
pub const FORMAT_V1: u32 = 1;
/// Default WireGuard port of `public` machines.
pub const DEFAULT_LISTEN_PORT: u16 = 41820;
/// Default UDP port of a relay (design/site.md section 4.1).
pub const DEFAULT_RELAY_PORT: u16 = 41822;
/// Default TCP port of a relay's TLS transport.
pub const DEFAULT_RELAY_TLS_PORT: u16 = 443;
/// Default UDP port of a relay's QUIC transport (ADR 0042).
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 443;
/// Default TCP port nett-relay listens on for a reverse proxy in front of it, on the machine's mesh
/// IPv4 address (design/mesh.md section 5.3).
pub const DEFAULT_RELAY_PROXIED_PORT: u16 = 41823;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub v: u32,
    pub trust_anchors: TrustAnchorsDoc,
    /// The update that made `trust_anchors`, signed by the recovery key; absent while the list is
    /// the site's first or the one the last handover made (design/auth.md section 11.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_update: Option<SignedPayload>,
    /// The handovers that replaced the recovery key, oldest first: the latest [`MAX_HANDOVERS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_handovers: Vec<SignedPayload>,
    /// Mesh prefixes: fixed when the site is created, cannot change afterwards.
    pub prefixes: MeshPrefixes,
    /// Default WireGuard port of `public` machines.
    pub listen_port: u16,
    /// Which address in the mesh prefixes is allocated next. Addresses are not reclaimed
    /// (design/mesh.md section 3).
    pub next_host: u32,
    /// Number of the next rule. Numbers are not reused (design/site.md section 5.1).
    pub next_rule: u32,
    #[serde(default)]
    pub machines: BTreeMap<NodeName, Machine>,
    #[serde(default)]
    pub rules: BTreeMap<RuleId, Rule>,
    /// Removed machines: revocation takes effect permanently, and the addresses are not allocated
    /// again.
    #[serde(default)]
    pub revoked: Vec<Revoked>,
    /// The signed access rule set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_rules: Option<SignedVersion>,
    /// Key the probe tokens between members and relays are derived from (design/site.md section
    /// 4.1); created with the first relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_key: Option<RelayKey>,
    /// Public key the Hub seals its backups to; the private key is `backup.key` in the site
    /// directory (design/hub.md section 8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key: Option<nett_trust::backup::BackupPublicKey>,
    /// Devices, by name (design/devices.md section 3); devices and machines share one namespace.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub devices: BTreeMap<NodeName, Device>,
    /// Removed devices' credentials: revocation takes effect permanently, and the addresses are not
    /// allocated again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_credentials: Vec<RevokedCredential>,
    /// Aliases under the hostname suffix (design/site.md section 4.2); they share one namespace
    /// with machines and devices.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<NodeName, AliasTarget>,
    /// The release the user approved the Hub's upgrade to (design/release.md section 7, ADR 0027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_upgrade_to: Option<Version>,
    /// The site's padding range for the obfuscated transport (design/obfuscation.md section 4), drawn
    /// when a relay first offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_padding: Option<ObfsPadding>,
    /// The paths the user chose for pairs of machines (design/mesh.md section 8.6), sorted by pair.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_choices: Vec<ChosenPath>,
}

/// What the user chose for the paths of one pair of machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChosenPath {
    /// Sorted, as [`crate::compose::Pair`] is.
    pub between: (NodeId, NodeId),
    pub choice: PathChoice,
}

/// A device that joins with one WireGuard credential (design/devices.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub device_id: DeviceId,
    /// The machine whose relay it uses, fixed when the credential is created.
    pub relay: NodeId,
    pub credential: Credential,
}

/// One WireGuard credential: the public key and addresses, and the signed `device_credential`. The
/// private key is only in the configuration exported when it was created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub id: CredentialId,
    pub public_key: X25519PublicKey,
    pub addresses: MeshAddresses,
    /// Signed once, when the device is added; a credential has no version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<SignedPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedCredential {
    pub name: NodeName,
    pub credential_id: CredentialId,
}

/// The site's relay key. `Debug` does not print it (hard rule 10).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RelayKey(#[serde(with = "nett_trust::encoding::b64_fixed")] pub [u8; 32]);

impl fmt::Debug for RelayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayKey(<redacted>)")
    }
}

/// A relay on a `public` machine (design/site.md section 4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRole {
    /// UDP relay port.
    pub port: u16,
    /// TCP port of the TLS transport; absent when the relay serves UDP only. Behind a reverse proxy
    /// it is the proxy's port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_port: Option<u16>,
    /// Certificate fingerprint given with `--fingerprint`; with a Hub it is learned instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<CertFingerprint>,
    /// The reverse proxy the relay's TLS entry sits behind, given with `--domain`; absent when
    /// nett-relay serves TLS itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<RelayProxy>,
    /// UDP port of the obfuscated transport (design/obfuscation.md section 2); absent when the relay
    /// does not offer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_port: Option<u16>,
    /// UDP port of the QUIC transport (ADR 0042); absent when the relay does not offer QUIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_port: Option<u16>,
}

/// A relay behind the machine's reverse proxy (design/mesh.md section 5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayProxy {
    /// The domain the proxy serves the relay under; members check the proxy's certificate against
    /// it.
    pub domain: DomainName,
    /// Where nett-relay listens for the proxy, given with `--listen`; the machine's mesh IPv4
    /// address and [`DEFAULT_RELAY_PROXIED_PORT`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub node_id: NodeId,
    pub reachability: Reachability,
    /// Public address of a `public` machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    /// WireGuard port of a `public` machine itself; the site default port when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The machine's public keys: without a Hub, given by `add --keys`; for a machine that joined
    /// through the Hub, taken from its admission proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<NodeKeys>,
    /// Waiting to join through the Hub (design/hub.md section 6): enrollment public key, token
    /// expiry time and the signed initial node policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<Enrollment>,
    /// Public address learned by the Hub (design/hub.md section 5): used when a `public` machine
    /// has no address given.
    #[serde(default, skip_serializing_if = "Learned::is_empty")]
    pub learned: Learned,
    /// Mesh addresses.
    pub mesh: MeshAddresses,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayRole>,
    /// UDP port of the machine's own obfuscated port, beside its WireGuard port
    /// (design/obfuscation.md section 2, ADR 0031); absent when it offers none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<Edge>,
    /// Advertised routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<IpPrefix>,
    /// Ports forwarded to the machine's services on `127.0.0.1` (ADR 0028), in increasing order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serve: Vec<ServedPort>,
    /// Signed node policy, with the admission proof when the policy does not hold the keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedPolicy>,
    /// Signed advertised routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_signed: Option<SignedVersion>,
    /// The release the user approved this machine's upgrade to (design/release.md section 7, ADR
    /// 0027); the Hub relays no higher one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_to: Option<Version>,
    /// Highest version of advertised routes ever signed. When all routes are removed, the signed
    /// artifact is removed with them, but the version stays here: advertising again continues to
    /// increase it, and the mesh only accepts higher versions (design/mesh.md section 4.2).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub routes_version: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl Machine {
    /// WireGuard port of a `public` machine.
    pub fn listen_port(&self, default: u16) -> Option<u16> {
        (self.reachability == Reachability::Public).then(|| self.port.unwrap_or(default))
    }

    /// `port` can carry its relay's obfuscated transport: it is none of the relay port, the WireGuard
    /// port, the machine's own obfuscated port and the ports nett itself uses on the host. `default`
    /// is the site's WireGuard port.
    pub fn relay_obfs_port_free(&self, default: u16, relay_port: u16, port: u16) -> bool {
        port != 0
            && port != relay_port
            && !is_reserved_port(port)
            && Some(port) != self.listen_port(default)
            && Some(port) != self.obfs_port
    }

    /// `port` can carry its relay's QUIC transport (ADR 0042): it is none of the relay port, the
    /// WireGuard port, the obfuscated ports, and the ports nett itself uses on the host.
    pub fn relay_quic_port_free(
        &self,
        default: u16,
        relay_port: u16,
        relay_obfs_port: Option<u16>,
        port: u16,
    ) -> bool {
        port != 0
            && port != relay_port
            && Some(port) != relay_obfs_port
            && !is_reserved_port(port)
            && Some(port) != self.listen_port(default)
            && Some(port) != self.obfs_port
    }

    /// `port` can be the machine's own obfuscated port: it is none of the WireGuard port, the relay's
    /// ports and the ports nett itself uses on the host.
    pub fn obfs_port_free(&self, default: u16, port: u16) -> bool {
        let mut relay = self.relay.iter().flat_map(|r| {
            std::iter::once(r.port)
                .chain(r.obfs_port)
                .chain(r.quic_port)
        });
        port != 0
            && !is_reserved_port(port)
            && Some(port) != self.listen_port(default)
            && !relay.any(|p| p == port)
    }

    /// Address other members use to connect to it: the one given takes precedence, otherwise the
    /// one learned by the Hub (taken per address family).
    pub fn public_ipv4(&self) -> Option<Ipv4Addr> {
        self.ipv4.or(self.learned.ipv4.map(|l| l.ip))
    }

    pub fn public_ipv6(&self) -> Option<Ipv6Addr> {
        self.ipv6.or(self.learned.ipv6.map(|l| l.ip))
    }

    /// How members check the relay's TLS certificate: against its domain behind a reverse proxy,
    /// otherwise by fingerprint, the one given taking precedence over the one learned by the Hub.
    pub fn relay_tls_check(&self) -> Option<TlsCheck> {
        let relay = self.relay.as_ref()?;
        match &relay.proxy {
            Some(proxy) => Some(TlsCheck::Domain(proxy.domain.clone())),
            None => relay
                .fingerprint
                .or(self.learned.relay_fingerprint)
                .map(TlsCheck::Fingerprint),
        }
    }

    /// Certificate fingerprint members verify the relay's QUIC entry against (ADR 0042): QUIC is
    /// always served directly by nett-relay, using the given fingerprint or the one learned by the
    /// Hub.
    pub fn relay_quic_fingerprint(&self) -> Option<CertFingerprint> {
        let relay = self.relay.as_ref()?;
        relay.fingerprint.or(self.learned.relay_fingerprint)
    }

    /// Where nett-relay listens for the reverse proxy in front of it, when there is one.
    pub fn relay_proxied(&self) -> Option<SocketAddr> {
        let proxy = self.relay.as_ref()?.proxy.as_ref()?;
        Some(
            proxy.listen.unwrap_or_else(|| {
                SocketAddr::new(self.mesh.ipv4.into(), DEFAULT_RELAY_PROXIED_PORT)
            }),
        )
    }

    /// `ip` is one of this machine's mesh addresses.
    fn is_own_mesh(&self, ip: IpAddr) -> bool {
        ip == IpAddr::V4(self.mesh.ipv4) || ip == IpAddr::V6(self.mesh.ipv6)
    }
}

/// A machine waiting to join (design/hub.md section 6). The enrollment private key appears only in
/// the printed token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub public_key: EnrollmentPublicKey,
    /// Expiry time of the token (Unix seconds); 0 once the list it names was handed over.
    pub expires_at: i64,
    /// The signed initial node policy: exists only after signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedVersion>,
}

/// What the Hub learned about a machine (design/hub.md section 5): its public addresses and their
/// source, and from its status its LAN addresses, WireGuard port and relay certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Learned {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<LearnedIp<Ipv4Addr>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<LearnedIp<Ipv6Addr>>,
    /// Fingerprint of the TLS certificate of the relay on this machine, from its status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_fingerprint: Option<CertFingerprint>,
    /// LAN addresses, from its status (design/mesh.md section 6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan: Vec<LanAddress>,
    /// The port WireGuard actually listens on, from its status: a `dial-only` machine's is assigned by
    /// the system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
}

impl Learned {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnedIp<T> {
    pub ip: T,
    pub from: AddressSource,
}

/// Where a learned address comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressSource {
    /// The global address this machine used when connecting to the Hub.
    Machine,
    /// The source address the Hub saw.
    Hub,
}

impl fmt::Display for AddressSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Machine => "reported by the machine",
            Self::Hub => "seen by the Hub",
        })
    }
}

/// The line printed by `nett keys` (or `sudo nett install`) on a machine: mesh public key and
/// identity public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeKeys {
    pub mesh: X25519PublicKey,
    pub identity: X25519PublicKey,
}

impl FromStr for NodeKeys {
    type Err = SiteError;

    fn from_str(s: &str) -> Result<Self, SiteError> {
        let mut parts = s.split_whitespace();
        let (Some(mesh), Some(identity), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(SiteError::invalid(
                "--keys takes the two public keys printed by `nett keys` or `sudo nett install`, \
                 separated by a space",
            ));
        };
        let key = |k: &str| {
            k.parse::<X25519PublicKey>()
                .map_err(|e| SiteError::invalid(format!("--keys: {e}")))
        };
        Ok(Self {
            mesh: key(mesh)?,
            identity: key(identity)?,
        })
    }
}

/// Edge on a machine: the address of the container Edge runs in, and the Edge address assigned to
/// it (ADR 0015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub containers: Vec<IpPrefix>,
    pub addresses: MeshAddresses,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    pub version: u64,
    /// Hash of the inputs that generate the node policy, and the admission proof beside it when it
    /// has one: when unchanged, the existing signature is reused.
    pub input: Sha256Digest,
    pub material: AdmissionMaterial,
}

/// A versioned signed artifact: version, hash of the inputs and the signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedVersion {
    pub version: u64,
    pub input: Sha256Digest,
    pub signed: SignedPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoked {
    pub name: NodeName,
    pub node_id: NodeId,
}

/// An access rule: allow only (design/site.md section 5.1). Both sides are recorded by machine ID
/// or device ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: Vec<Selector>,
    pub to: Vec<Selector>,
    /// All ports when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// The machine's mesh address.
    Mesh,
    /// The machine's Edge address.
    Edge,
    /// The routes the machine advertises.
    Routes,
}

/// One side of a rule: a part of a machine, or a device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Selector {
    Machine(MachineSelector),
    Device(DeviceSelector),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSelector {
    pub node: NodeId,
    pub part: Part,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSelector {
    pub device: DeviceId,
}

impl Selector {
    pub fn machine(node: NodeId, part: Part) -> Self {
        Self::Machine(MachineSelector { node, part })
    }

    /// The machine and part this selects, when it selects a machine.
    pub fn node(&self) -> Option<(&NodeId, Part)> {
        match self {
            Self::Machine(m) => Some((&m.node, m.part)),
            Self::Device(_) => None,
        }
    }

    pub fn device(&self) -> Option<&DeviceId> {
        match self {
            Self::Device(d) => Some(&d.device),
            Self::Machine(_) => None,
        }
    }
}

/// Rule number: `r1`, `r2`, ...
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(pub u32);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "r{}", self.0)
    }
}

impl FromStr for RuleId {
    type Err = SiteError;

    fn from_str(s: &str) -> Result<Self, SiteError> {
        s.strip_prefix('r')
            .and_then(|n| n.parse().ok())
            .map(Self)
            .ok_or_else(|| SiteError::invalid(format!("`{s}` is not a rule ID such as r3")))
    }
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RuleId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl State {
    pub fn new(trust_anchors: TrustAnchorsDoc, prefixes: MeshPrefixes) -> Self {
        Self {
            v: FORMAT_V1,
            trust_anchors,
            trust_update: None,
            trust_handovers: Vec::new(),
            prefixes,
            listen_port: DEFAULT_LISTEN_PORT,
            next_host: 1,
            next_rule: 1,
            machines: BTreeMap::new(),
            rules: BTreeMap::new(),
            revoked: Vec::new(),
            access_rules: None,
            relay_key: None,
            backup_key: None,
            devices: BTreeMap::new(),
            revoked_credentials: Vec::new(),
            aliases: BTreeMap::new(),
            hub_upgrade_to: None,
            obfs_padding: None,
            path_choices: Vec::new(),
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, SiteError> {
        let state: Self = serde_json::from_slice(bytes)
            .map_err(|e| SiteError::invalid(format!("state.json: {e}")))?;
        if state.v != FORMAT_V1 {
            return Err(SiteError::invalid(format!(
                "state.json: unsupported format version {}",
                state.v
            )));
        }
        state.check()?;
        Ok(state)
    }

    pub fn machine(&self, name: &NodeName) -> Result<&Machine, SiteError> {
        self.machines
            .get(name)
            .ok_or_else(|| SiteError::invalid(format!("there is no machine `{name}`")))
    }

    pub fn machine_mut(&mut self, name: &NodeName) -> Result<&mut Machine, SiteError> {
        self.machines
            .get_mut(name)
            .ok_or_else(|| SiteError::invalid(format!("there is no machine `{name}`")))
    }

    /// The machine name for a node ID.
    pub fn name_of(&self, node: &NodeId) -> Option<&NodeName> {
        self.machines
            .iter()
            .find(|(_, m)| m.node_id == *node)
            .map(|(name, _)| name)
    }

    /// What the user chose for the paths of a pair.
    pub fn path_choice(&self, between: &(NodeId, NodeId)) -> Option<&PathChoice> {
        self.path_choices
            .iter()
            .find(|c| c.between == *between)
            .map(|c| &c.choice)
    }

    /// The machine name for a node ID, or the ID itself for one the site does not have.
    pub fn node_label(&self, node: &NodeId) -> String {
        self.name_of(node)
            .map_or_else(|| node.to_string(), ToString::to_string)
    }

    pub fn by_id(&self, node: &NodeId) -> Option<&Machine> {
        self.machines.values().find(|m| m.node_id == *node)
    }

    /// A device that uses the relay on `node`, if any (design/devices.md section 3).
    pub fn device_through(&self, node: &NodeId) -> Option<&NodeName> {
        self.devices
            .iter()
            .find(|(_, d)| d.relay == *node)
            .map(|(name, _)| name)
    }

    /// A device and its name, by device ID.
    pub fn device_by_id(&self, device: &DeviceId) -> Option<(&NodeName, &Device)> {
        self.devices.iter().find(|(_, d)| d.device_id == *device)
    }

    /// Text form of a selector: `mac`, `edge-vps.edge`, `mac-app.routes`, `phone`.
    pub fn selector_text(&self, s: &Selector) -> String {
        match s {
            Selector::Machine(m) => {
                let name = self
                    .name_of(&m.node)
                    .map_or_else(|| m.node.to_string(), ToString::to_string);
                match m.part {
                    Part::Mesh => name,
                    Part::Edge => format!("{name}.edge"),
                    Part::Routes => format!("{name}.routes"),
                }
            }
            Selector::Device(d) => self
                .device_by_id(&d.device)
                .map_or_else(|| d.device.to_string(), |(name, _)| name.to_string()),
        }
    }

    /// A `public` machine whose public address is not known yet: without a Hub the command requires
    /// it to be given; with a Hub, the Hub learns it.
    pub fn unknown_public_addresses(&self) -> Vec<&NodeName> {
        self.machines
            .iter()
            .filter(|(_, m)| {
                m.reachability == Reachability::Public
                    && m.public_ipv4().is_none()
                    && m.public_ipv6().is_none()
            })
            .map(|(name, _)| name)
            .collect()
    }

    /// Internal consistency of the site: checked after every modifying command and after reading
    /// the site state (design/site.md section 7).
    pub fn check(&self) -> Result<(), SiteError> {
        let in_mesh = |ip| self.prefixes.ipv4.contains(ip) || self.prefixes.ipv6.contains(ip);
        if self.trust_handovers.len() > MAX_HANDOVERS {
            return Err(SiteError::invalid(format!(
                "a site keeps at most {MAX_HANDOVERS} handovers of its recovery key"
            )));
        }
        if self.machines.len() > MAX_MEMBERS {
            return Err(SiteError::invalid(format!(
                "a site holds at most {MAX_MEMBERS} machines"
            )));
        }
        for (name, m) in &self.machines {
            // A `public` machine may not know its address yet: with a Hub, the Hub learns it;
            // without a Hub, the command requires it to be given
            // (unknown_public_addresses)
            match m.reachability {
                Reachability::DialOnly
                    if m.ipv4.is_some() || m.ipv6.is_some() || m.port.is_some() =>
                {
                    return Err(SiteError::invalid(format!(
                        "dial-only machine `{name}` takes no public address or port: nobody dials it, \
                         and the system picks its WireGuard port; a machine others connect to is --public"
                    )));
                }
                _ => {}
            }
            if let Some(port) = m.listen_port(self.listen_port)
                && (port == 0 || is_reserved_port(port))
            {
                return Err(SiteError::invalid(format!(
                    "machine `{name}`: WireGuard port {port} is 0 or one nett itself uses on the host; \
                     pick another with --port"
                )));
            }
            if let Some(relay) = &m.relay {
                if m.reachability != Reachability::Public {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}` runs a relay, which needs a machine others connect to: \
                         keep it --public, or stop the relay with `nett site relay {name} --off`"
                    )));
                }
                if relay.port == 0
                    || is_reserved_port(relay.port)
                    || Some(relay.port) == m.listen_port(self.listen_port)
                {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: relay port {} is 0, the WireGuard port, or one nett \
                         itself uses on the host; pick another with --port",
                        relay.port
                    )));
                }
                if relay.tls_port == Some(0) {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: the relay's TLS port must not be 0"
                    )));
                }
                if relay.proxy.is_some() {
                    if relay.tls_port.is_none() {
                        return Err(SiteError::invalid(format!(
                            "machine `{name}`: a relay behind a reverse proxy serves TLS through \
                             it; give it a TLS port instead of --no-tls"
                        )));
                    }
                    if relay.fingerprint.is_some() && relay.quic_port.is_none() {
                        return Err(SiteError::invalid(format!(
                            "machine `{name}`: a relay behind a reverse proxy is checked by its \
                             domain, so it takes no fingerprint"
                        )));
                    }
                }
                // Where the mesh lets nett-relay listen, and in the mesh prefixes only on this
                // machine's own address
                if let Some(listen) = m.relay_proxied()
                    && (listen.port() == 0
                        || !is_local_listen(listen.ip(), &self.prefixes)
                        || in_mesh(listen.ip()) && !m.is_own_mesh(listen.ip()))
                {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: nett-relay listens for the reverse proxy on {listen}, \
                         which needs a port and a loopback, private-use or mesh address of the \
                         machine; never a public one"
                    )));
                }
                if let Some(obfs) = relay.obfs_port {
                    if !m.relay_obfs_port_free(self.listen_port, relay.port, obfs) {
                        return Err(SiteError::invalid(format!(
                            "machine `{name}`: the relay's obfuscated port {obfs} is 0, the relay \
                             port, the WireGuard port, the machine's own obfuscated port, or one nett \
                             itself uses on the host; pick another with --obfs-port"
                        )));
                    }
                    if !self.obfs_padding.is_some_and(|p| p.is_valid()) {
                        return Err(SiteError::invalid(
                            "the site has an obfuscated relay but no valid padding range"
                                .to_owned(),
                        ));
                    }
                }
                if let Some(quic) = relay.quic_port
                    && !m.relay_quic_port_free(self.listen_port, relay.port, relay.obfs_port, quic)
                {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: the relay's QUIC port {quic} is 0, the relay port, \
                         the WireGuard port, an obfuscated port, or one nett itself uses on the \
                         host; pick another with --quic-port"
                    )));
                }
                if self.relay_key.is_none() {
                    return Err(SiteError::invalid(
                        "the site has a relay but no relay key".to_owned(),
                    ));
                }
            }
            if let Some(obfs) = m.obfs_port {
                if m.reachability != Reachability::Public {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}` offers an obfuscated port, which needs a machine others \
                         connect to: keep it --public, or remove the port with `nett site set \
                         {name} --no-obfs`"
                    )));
                }
                if !m.obfs_port_free(self.listen_port, obfs) {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: obfuscated port {obfs} is 0, the WireGuard port, one of \
                         the relay's ports, or one nett itself uses on the host; pick another with \
                         --obfs-port"
                    )));
                }
                if !self.obfs_padding.is_some_and(|p| p.is_valid()) || self.relay_key.is_none() {
                    return Err(SiteError::invalid(
                        "the site has an obfuscated port but no valid padding range or relay key"
                            .to_owned(),
                    ));
                }
            }
            if m.serve.len() > MAX_SERVED_PORTS
                || m.serve.iter().any(|p| p.port == 0)
                || !m.serve.windows(2).all(|w| w[0] < w[1])
            {
                return Err(SiteError::invalid(format!(
                    "machine `{name}` serves at most {MAX_SERVED_PORTS} ports, each non-zero and once"
                )));
            }
            // nett-relay takes the TLS port on every address, or behind a proxy the port it
            // listens on; a served port on the mesh address would send members elsewhere
            let taken = match m.relay_proxied() {
                Some(listen) => m.is_own_mesh(listen.ip()).then_some(listen.port()),
                None => m.relay.as_ref().and_then(|r| r.tls_port),
            };
            if let Some(tcp) = taken
                && m.serve.contains(&ServedPort::tcp(tcp))
            {
                return Err(SiteError::invalid(format!(
                    "machine `{name}`: its relay takes TCP {tcp} for TLS, so it cannot also serve it"
                )));
            }
            if m.keys.is_some() && m.enrollment.is_some() {
                return Err(SiteError::invalid(format!(
                    "machine `{name}` has keys and is still waiting to join"
                )));
            }
            if let Some(keys) = m.keys
                && let Some((other, _)) = self.machines.iter().find(|(o, other)| {
                    *o != name && other.keys.is_some_and(|k| k.identity == keys.identity)
                })
            {
                return Err(SiteError::invalid(format!(
                    "`{name}` and `{other}` have the same identity key"
                )));
            }
            if let Some(edge) = &m.edge
                && edge.containers.is_empty()
            {
                return Err(SiteError::invalid(format!(
                    "machine `{name}`: an Edge needs the address of its container"
                )));
            }
            let overlaps = |a: &IpPrefix, b: &IpPrefix| a.covers(b) || b.covers(a);
            for route in &m.routes {
                if overlaps(route, &self.prefixes.ipv4) || overlaps(route, &self.prefixes.ipv6) {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: route {route} overlaps the mesh prefixes"
                    )));
                }
                if let Some((other, _)) = self.machines.iter().find(|(o, other)| {
                    *o != name && other.routes.iter().any(|r| overlaps(r, route))
                }) {
                    return Err(SiteError::invalid(format!(
                        "machine `{name}`: route {route} overlaps a route of `{other}`"
                    )));
                }
            }
        }
        // Public address plus port is where other members connect to it; two machines cannot have
        // the same one
        let mut endpoints = BTreeMap::new();
        for (name, m) in &self.machines {
            let Some(port) = m.listen_port(self.listen_port) else {
                continue;
            };
            for ip in [
                m.ipv4.map(std::net::IpAddr::V4),
                m.ipv6.map(std::net::IpAddr::V6),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(other) = endpoints.insert((ip, port), name) {
                    return Err(SiteError::invalid(format!(
                        "`{other}` and `{name}` both listen on {ip} port {port}; give one of them \
                         another --port"
                    )));
                }
            }
        }
        self.check_devices()?;
        self.check_aliases()?;
        for (id, rule) in &self.rules {
            if rule.from.is_empty() || rule.to.is_empty() {
                return Err(SiteError::invalid(format!("rule {id} has an empty side")));
            }
            for s in rule.from.iter().chain(&rule.to) {
                let (node, part) = match s {
                    Selector::Machine(m) => (&m.node, m.part),
                    Selector::Device(d) => {
                        if self.device_by_id(&d.device).is_none() {
                            return Err(SiteError::invalid(format!(
                                "rule {id} names device {}, which is not in the site",
                                d.device
                            )));
                        }
                        continue;
                    }
                };
                let Some(m) = self.by_id(node) else {
                    return Err(SiteError::invalid(format!(
                        "rule {id} names node {node}, which is not in the site"
                    )));
                };
                let ok = match part {
                    Part::Mesh => true,
                    Part::Edge => m.edge.is_some(),
                    Part::Routes => !m.routes.is_empty(),
                };
                if !ok {
                    return Err(SiteError::invalid(format!(
                        "rule {id} names {}, which does not exist",
                        self.selector_text(s)
                    )));
                }
            }
        }
        Ok(())
    }

    /// Aliases: their names are not machines' or devices' names, and each points at a machine in
    /// the site or at an address inside the routes a machine advertises (design/site.md section 4.2).
    fn check_aliases(&self) -> Result<(), SiteError> {
        if self.aliases.len() > MAX_ALIASES {
            return Err(SiteError::invalid(format!(
                "a site holds at most {MAX_ALIASES} aliases"
            )));
        }
        for (name, target) in &self.aliases {
            if self.machines.contains_key(name) || self.devices.contains_key(name) {
                return Err(SiteError::invalid(format!(
                    "`{name}` is both an alias and a machine or device"
                )));
            }
            match target {
                AliasTarget::Node(node) if self.by_id(node).is_none() => {
                    return Err(SiteError::invalid(format!(
                        "alias `{name}` points at node {node}, which is not in the site"
                    )));
                }
                AliasTarget::Address(ip) if self.routed_by(*ip).is_none() => {
                    return Err(SiteError::invalid(format!(
                        "alias `{name}` points at {ip}, which no machine's routes cover"
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The machine whose advertised routes cover `ip`.
    pub fn routed_by(&self, ip: std::net::IpAddr) -> Option<&NodeName> {
        self.machines
            .iter()
            .find(|(_, m)| m.routes.iter().any(|p| p.contains(ip)))
            .map(|(n, _)| n)
    }

    /// Devices: their names are not machines' names, the machine whose relay they use is `public`, and
    /// their addresses belong to nothing else (design/devices.md section 3).
    fn check_devices(&self) -> Result<(), SiteError> {
        if self.devices.len() > MAX_DEVICES {
            return Err(SiteError::invalid(format!(
                "a site holds at most {MAX_DEVICES} devices"
            )));
        }
        let mut taken: BTreeMap<std::net::IpAddr, String> = BTreeMap::new();
        for (name, m) in &self.machines {
            for a in std::iter::once(m.mesh).chain(m.edge.iter().map(|e| e.addresses)) {
                taken.insert(a.ipv4.into(), name.to_string());
                taken.insert(a.ipv6.into(), name.to_string());
            }
        }
        for (name, d) in &self.devices {
            if self.machines.contains_key(name) {
                return Err(SiteError::invalid(format!(
                    "`{name}` is both a machine and a device"
                )));
            }
            match self.by_id(&d.relay) {
                Some(r) if r.reachability == Reachability::Public => {}
                Some(_) => {
                    return Err(SiteError::invalid(format!(
                        "device `{name}` connects through the relay of this machine, so it stays \
                         --public"
                    )));
                }
                None => {
                    return Err(SiteError::invalid(format!(
                        "device `{name}`: the machine whose relay it uses is not in the site"
                    )));
                }
            }
            let a = d.credential.addresses;
            for ip in [std::net::IpAddr::V4(a.ipv4), std::net::IpAddr::V6(a.ipv6)] {
                if let Some(other) = taken.insert(ip, name.to_string()) {
                    return Err(SiteError::invalid(format!(
                        "device `{name}`: address {ip} already belongs to `{other}`"
                    )));
                }
            }
        }
        Ok(())
    }
}
