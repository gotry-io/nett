//! Signed payloads and the artifacts in them (design/auth.md sections 10.1, 10.5).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::anchors::TrustAnchorsDoc;
use crate::canonical::{CanonicalError, parse_canonical, to_canonical};
use crate::encoding::{Sha256Digest, Timestamp};
use crate::keys::{EnrollmentPublicKey, X25519PublicKey};
use nett_core::id::{ChangeId, CredentialId, DeviceId, NodeId};
use nett_core::prefix::IpPrefix;
use serde::{Deserialize, Serialize};

/// Version of the payload format.
pub const PAYLOAD_V1: u64 = 1;

/// The maximum number of rules in an access rule set, and the upper limits on prefixes and port
/// ranges in each rule (hard rule 14).
pub const MAX_ACCESS_RULES: usize = 1024;
pub const MAX_RULE_PREFIXES: usize = 256;
pub const MAX_RULE_PORTS: usize = 64;
/// Upper limit on the number of container prefixes where Edge runs.
pub const MAX_EDGE_CONTAINERS: usize = 16;
/// Upper limit on the number of prefixes a node advertises.
pub const MAX_ADVERTISED_ROUTES: usize = 64;
/// Upper limit on the number of ports a node serves (ADR 0028).
pub const MAX_SERVED_PORTS: usize = 16;

/// The document form of a signed payload. The console (and lab tools) generate it, and the verifier
/// parses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PayloadDoc {
    ChangeApproval {
        v: u64,
        change_id: ChangeId,
        plan_hash: Sha256Digest,
        artifacts: Vec<Artifact>,
        expires_at: Timestamp,
    },
    EnrollmentPolicy {
        v: u64,
        artifacts: Vec<Artifact>,
        expires_at: Timestamp,
    },
    /// The whole new trust anchor list, signed by the recovery key (design/auth.md section 11.2).
    TrustUpdate { v: u64, anchors: TrustAnchorsDoc },
    /// A site state pushed to the Hub: the revision it creates and the SHA-256 of its bytes
    /// (design/hub.md section 4). Only signing computers and the Hub verify it.
    SiteState {
        v: u64,
        revision: u64,
        state: Sha256Digest,
    },
}

/// Artifacts that need to be sent to nodes and verified independently by them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Artifact {
    NodePolicy(NodePolicy),
    AccessRuleSet(AccessRuleSet),
    AdvertisedRoutes(AdvertisedRoutes),
    DeviceCredential(DeviceCredential),
}

/// Node policy, with fields matching the `node-policies` resource (design/api-resources.md section
/// 5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePolicy {
    pub node_id: NodeId,
    pub policy_version: u64,
    pub modules: Vec<Module>,
    pub roles: Vec<Role>,
    /// With the `edge` role, how to identify traffic sent by Edge (ADR 0015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeSources>,
    pub addresses: NodeAddresses,
    /// Ports the mesh forwards from the mesh addresses to the same port on `127.0.0.1`
    /// (ADR 0028), in increasing order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serve: Vec<ServedPort>,
    /// The node's public keys, once a signing computer has signed them: the policy is then the
    /// whole admission material (ADR 0040).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<NodeKeys>,
    /// Without `keys`, what the admission proof that has them is verified with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_public_key: Option<EnrollmentPublicKey>,
}

/// A node's public keys: its mesh key (WireGuard) and its identity key (Noise).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeKeys {
    pub mesh_public_key: X25519PublicKey,
    pub identity_public_key: X25519PublicKey,
}

/// A port a node serves to its services on loopback (ADR 0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedPort {
    pub protocol: ServedProtocol,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServedProtocol {
    Tcp,
}

impl ServedPort {
    pub fn tcp(port: u16) -> Self {
        Self {
            protocol: ServedProtocol::Tcp,
            port,
        }
    }
}

impl std::fmt::Display for ServedPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.protocol {
            ServedProtocol::Tcp => write!(f, "{}/tcp", self.port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    Mesh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Relay,
    Edge,
    /// Smart gateway: advertises routes and forwards (design/mesh.md section 10).
    SubnetRouter,
}

/// Where Edge traffic comes from: the container prefixes where Edge runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeSources {
    pub containers: Vec<IpPrefix>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAddresses {
    pub mesh: MeshAddresses,
    /// Edge address, present only with the `edge` role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<MeshAddresses>,
}

/// The routes a smart gateway advertises (design/mesh.md section 10); the version number only
/// increases. Its advertisement is accepted only for a node whose node policy has the
/// `subnet_router` role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvertisedRoutes {
    pub node_id: NodeId,
    pub version: u64,
    pub routes: Vec<IpPrefix>,
}

/// One WireGuard credential of a device (design/devices.md section 4). It has no version: it is
/// created once and revoked for good by its ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCredential {
    pub device_id: DeviceId,
    pub credential_id: CredentialId,
    pub public_key: X25519PublicKey,
    pub addresses: MeshAddresses,
}

/// Access rule set (design/mesh.md section 12): the prefixes and ports after selector expansion,
/// matched in array order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRuleSet {
    pub version: u64,
    pub rules: Vec<AccessRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRule {
    pub action: RuleAction,
    pub from: Vec<IpPrefix>,
    pub to: Vec<IpPrefix>,
    /// Empty means all protocols and ports.
    pub ports: Vec<PortRange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub protocol: Protocol,
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl PortRange {
    fn valid(&self) -> bool {
        self.first != 0 && self.first <= self.last
    }

    pub fn contains(&self, protocol: Protocol, port: u16) -> bool {
        self.protocol == protocol && (self.first..=self.last).contains(&port)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PortRangeError {
    #[error("port `{0}` must be <port>[-<port>]/<tcp|udp>")]
    Format(String),
    #[error("port `{0}`: protocol must be tcp or udp")]
    Protocol(String),
    #[error("port `{0}`")]
    Number(String, #[source] std::num::ParseIntError),
    #[error("port `{0}`: need 1 <= first <= last")]
    Bounds(String),
}

/// The CLI and lab use the same notation. Signed rules use the structured fields.
impl std::str::FromStr for PortRange {
    type Err = PortRangeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (range, proto) = s
            .split_once('/')
            .ok_or_else(|| PortRangeError::Format(s.into()))?;
        let protocol = match proto {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return Err(PortRangeError::Protocol(s.into())),
        };
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let port = |n: &str| n.parse().map_err(|e| PortRangeError::Number(s.into(), e));
        let parsed = Self {
            protocol,
            first: port(first)?,
            last: port(last)?,
        };
        if !parsed.valid() {
            return Err(PortRangeError::Bounds(s.into()));
        }
        Ok(parsed)
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.first)?;
        if self.first != self.last {
            write!(f, "-{}", self.last)?;
        }
        f.write_str(match self.protocol {
            Protocol::Tcp => "/tcp",
            Protocol::Udp => "/udp",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshAddresses {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error("payload: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("payload: invalid document: {0}")]
    Document(String),
    #[error("payload: unsupported format version {0}")]
    Format(u64),
    #[error("payload: fields are not in their single canonical text form")]
    NonCanonicalFields,
    #[error("payload: node policy for {0} lists a module or role twice")]
    DuplicateEntry(NodeId),
    #[error("payload: node policy for {0} has a mesh address that is not a unicast address")]
    Address(NodeId),
    #[error("payload: carries more than one node policy for {0}")]
    DuplicatePolicy(NodeId),
    #[error(
        "payload: node policy for {0} must have the edge role, the edge sources and the edge \
         addresses together, with unicast edge addresses that differ from the mesh addresses"
    )]
    Edge(NodeId),
    #[error(
        "payload: node policy for {0} must serve between 1 and 16 ports, each non-zero, once and \
         in increasing order"
    )]
    Serve(NodeId),
    #[error(
        "payload: node policy for {0} must have either the node's keys or its enrollment public key"
    )]
    Keys(NodeId),
    #[error("payload: access rule set: {0}")]
    AccessRules(&'static str),
    #[error("payload: carries more than one access rule set")]
    DuplicateRuleSet,
    #[error("payload: advertised routes of {0}: {1}")]
    Routes(NodeId, &'static str),
    #[error("payload: carries more than one set of advertised routes for {0}")]
    DuplicateRoutes(NodeId),
    #[error("payload: device credential {0} has an address that is not a unicast address")]
    CredentialAddress(CredentialId),
    #[error("payload: carries device credential {0} more than once")]
    DuplicateCredential(CredentialId),
}

/// A parsed payload with a validated format (the signature is verified by [`crate::signed`]).
#[derive(Debug, Clone)]
pub struct Payload {
    doc: PayloadDoc,
    hash: Sha256Digest,
    artifact_hashes: Vec<Sha256Digest>,
}

impl Payload {
    /// Parses from the bytes covered by the signature. The bytes must be in canonical form; unknown
    /// fields, kinds and artifacts are rejected as a whole.
    pub fn parse(bytes: &[u8]) -> Result<Self, PayloadError> {
        let value = parse_canonical(bytes)?;
        let doc =
            PayloadDoc::deserialize(&value).map_err(|e| PayloadError::Document(e.to_string()))?;
        // Serializing back must yield the same document: so fields such as addresses and keys have
        // only one text form
        let round_trip =
            serde_json::to_value(&doc).map_err(|e| PayloadError::Document(e.to_string()))?;
        if round_trip != value {
            return Err(PayloadError::NonCanonicalFields);
        }
        let artifacts = doc.artifacts();
        let version = match &doc {
            PayloadDoc::ChangeApproval { v, .. }
            | PayloadDoc::EnrollmentPolicy { v, .. }
            | PayloadDoc::TrustUpdate { v, .. }
            | PayloadDoc::SiteState { v, .. } => *v,
        };
        if version != PAYLOAD_V1 {
            return Err(PayloadError::Format(version));
        }
        let mut artifact_hashes = Vec::with_capacity(artifacts.len());
        for (i, artifact) in artifacts.iter().enumerate() {
            match artifact {
                Artifact::NodePolicy(policy) => {
                    policy.validate()?;
                    let duplicate = artifacts[..i].iter().any(|other| {
                        matches!(other, Artifact::NodePolicy(o) if o.node_id == policy.node_id)
                    });
                    if duplicate {
                        return Err(PayloadError::DuplicatePolicy(policy.node_id.clone()));
                    }
                }
                Artifact::AccessRuleSet(rules) => {
                    rules.validate()?;
                    if artifacts[..i]
                        .iter()
                        .any(|other| matches!(other, Artifact::AccessRuleSet(_)))
                    {
                        return Err(PayloadError::DuplicateRuleSet);
                    }
                }
                Artifact::AdvertisedRoutes(routes) => {
                    routes.validate()?;
                    let duplicate = artifacts[..i].iter().any(|other| {
                        matches!(other, Artifact::AdvertisedRoutes(o) if o.node_id == routes.node_id)
                    });
                    if duplicate {
                        return Err(PayloadError::DuplicateRoutes(routes.node_id.clone()));
                    }
                }
                Artifact::DeviceCredential(credential) => {
                    if !credential.addresses.is_unicast() {
                        return Err(PayloadError::CredentialAddress(
                            credential.credential_id.clone(),
                        ));
                    }
                    let duplicate = artifacts[..i].iter().any(|other| {
                        matches!(other, Artifact::DeviceCredential(o) if o.credential_id == credential.credential_id)
                    });
                    if duplicate {
                        return Err(PayloadError::DuplicateCredential(
                            credential.credential_id.clone(),
                        ));
                    }
                }
            }
            artifact_hashes.push(artifact_hash(artifact)?);
        }
        Ok(Self {
            doc,
            hash: Sha256Digest::of(bytes),
            artifact_hashes,
        })
    }

    pub fn doc(&self) -> &PayloadDoc {
        &self.doc
    }

    /// SHA-256 of the payload bytes, which is the WebAuthn challenge.
    pub fn hash(&self) -> &Sha256Digest {
        &self.hash
    }

    /// When the approval expires; a trust anchor update and a site state do not.
    pub fn expires_at(&self) -> Option<Timestamp> {
        match &self.doc {
            PayloadDoc::ChangeApproval { expires_at, .. }
            | PayloadDoc::EnrollmentPolicy { expires_at, .. } => Some(*expires_at),
            PayloadDoc::TrustUpdate { .. } | PayloadDoc::SiteState { .. } => None,
        }
    }

    /// The artifacts in the payload and their hashes (the SHA-256 of the artifact object's
    /// canonical form).
    pub fn artifacts(&self) -> impl Iterator<Item = (&Sha256Digest, &Artifact)> {
        self.artifact_hashes.iter().zip(self.doc.artifacts())
    }

    pub fn node_policy(&self, node_id: &NodeId) -> Option<(&Sha256Digest, &NodePolicy)> {
        self.artifacts()
            .find_map(|(hash, artifact)| match artifact {
                Artifact::NodePolicy(policy) if policy.node_id == *node_id => Some((hash, policy)),
                _ => None,
            })
    }

    /// The payload's node policy when it has exactly one.
    pub fn only_node_policy(&self) -> Option<(&Sha256Digest, &NodePolicy)> {
        let mut policies = self
            .artifacts()
            .filter_map(|(hash, artifact)| match artifact {
                Artifact::NodePolicy(policy) => Some((hash, policy)),
                _ => None,
            });
        policies.next().filter(|_| policies.next().is_none())
    }

    pub fn access_rule_set(&self) -> Option<(&Sha256Digest, &AccessRuleSet)> {
        self.artifacts()
            .find_map(|(hash, artifact)| match artifact {
                Artifact::AccessRuleSet(rules) => Some((hash, rules)),
                _ => None,
            })
    }

    /// All advertised-route artifacts in the payload.
    pub fn advertised_routes(&self) -> impl Iterator<Item = (&Sha256Digest, &AdvertisedRoutes)> {
        self.artifacts()
            .filter_map(|(hash, artifact)| match artifact {
                Artifact::AdvertisedRoutes(routes) => Some((hash, routes)),
                _ => None,
            })
    }

    /// All device credentials in the payload.
    pub fn device_credentials(&self) -> impl Iterator<Item = (&Sha256Digest, &DeviceCredential)> {
        self.artifacts()
            .filter_map(|(hash, artifact)| match artifact {
                Artifact::DeviceCredential(credential) => Some((hash, credential)),
                _ => None,
            })
    }
}

impl PayloadDoc {
    pub fn artifacts(&self) -> &[Artifact] {
        match self {
            PayloadDoc::ChangeApproval { artifacts, .. }
            | PayloadDoc::EnrollmentPolicy { artifacts, .. } => artifacts,
            PayloadDoc::TrustUpdate { .. } | PayloadDoc::SiteState { .. } => &[],
        }
    }

    /// The canonical-form bytes, i.e. what is to be signed.
    pub fn to_canonical(&self) -> Result<Vec<u8>, PayloadError> {
        let value =
            serde_json::to_value(self).map_err(|e| PayloadError::Document(e.to_string()))?;
        Ok(to_canonical(&value)?)
    }
}

impl NodePolicy {
    fn validate(&self) -> Result<(), PayloadError> {
        if has_duplicates(&self.modules) || has_duplicates(&self.roles) {
            return Err(PayloadError::DuplicateEntry(self.node_id.clone()));
        }
        if !self.addresses.mesh.is_unicast() {
            return Err(PayloadError::Address(self.node_id.clone()));
        }
        if self.keys.is_some() == self.enrollment_public_key.is_some() {
            return Err(PayloadError::Keys(self.node_id.clone()));
        }
        // An empty list is written as no field at all, which the round trip already enforces
        let serve_ok = self.serve.len() <= MAX_SERVED_PORTS
            && self.serve.iter().all(|p| p.port != 0)
            && self.serve.windows(2).all(|w| w[0] < w[1]);
        if !serve_ok {
            return Err(PayloadError::Serve(self.node_id.clone()));
        }
        let edge_ok = match (self.has_role(Role::Edge), &self.edge, &self.addresses.edge) {
            (false, None, None) => true,
            (true, Some(sources), Some(edge)) => {
                !sources.containers.is_empty()
                    && sources.containers.len() <= MAX_EDGE_CONTAINERS
                    && edge.is_unicast()
                    && edge.ipv4 != self.addresses.mesh.ipv4
                    && edge.ipv6 != self.addresses.mesh.ipv6
            }
            _ => false,
        };
        if edge_ok {
            Ok(())
        } else {
            Err(PayloadError::Edge(self.node_id.clone()))
        }
    }

    pub fn has_module(&self, module: Module) -> bool {
        self.modules.contains(&module)
    }

    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

impl MeshAddresses {
    fn is_unicast(&self) -> bool {
        let Self { ipv4, ipv6 } = *self;
        let ipv4_ok = !(ipv4.is_unspecified()
            || ipv4.is_loopback()
            || ipv4.is_multicast()
            || ipv4.is_broadcast());
        let ipv6_ok = !(ipv6.is_unspecified() || ipv6.is_loopback() || ipv6.is_multicast());
        ipv4_ok && ipv6_ok
    }
}

impl AdvertisedRoutes {
    fn validate(&self) -> Result<(), PayloadError> {
        let err = |why| Err(PayloadError::Routes(self.node_id.clone(), why));
        if self.version == 0 {
            return err("the version starts at 1");
        }
        if self.routes.is_empty() || self.routes.len() > MAX_ADVERTISED_ROUTES {
            return err("needs between 1 and 64 prefixes");
        }
        for route in &self.routes {
            // A default route would pull all of a peer's traffic into the mesh; loopback, multicast
            // and link-local addresses are not advertisable prefixes
            let special = match route.addr() {
                std::net::IpAddr::V4(a) => {
                    a.is_loopback() || a.is_multicast() || a.is_link_local() || a.is_unspecified()
                }
                std::net::IpAddr::V6(a) => {
                    a.is_loopback()
                        || a.is_multicast()
                        || a.is_unspecified()
                        || (a.segments()[0] & 0xffc0) == 0xfe80
                }
            };
            if route.prefix_len() == 0 || special {
                return err(
                    "a default route, loopback, multicast or link-local prefix cannot be advertised",
                );
            }
        }
        Ok(())
    }
}

impl AccessRuleSet {
    fn validate(&self) -> Result<(), PayloadError> {
        let err = PayloadError::AccessRules;
        if self.version == 0 {
            return Err(err("the version starts at 1"));
        }
        if self.rules.len() > MAX_ACCESS_RULES {
            return Err(err("too many rules"));
        }
        for rule in &self.rules {
            if rule.from.is_empty() || rule.to.is_empty() {
                return Err(err("a rule needs at least one source and one destination"));
            }
            if rule.from.len() > MAX_RULE_PREFIXES || rule.to.len() > MAX_RULE_PREFIXES {
                return Err(err("a rule lists too many prefixes"));
            }
            if rule.ports.len() > MAX_RULE_PORTS {
                return Err(err("a rule lists too many port ranges"));
            }
            if rule.ports.iter().any(|p| !p.valid()) {
                return Err(err("a port range must satisfy 1 <= first <= last"));
            }
        }
        Ok(())
    }
}

fn has_duplicates<T: Ord + Copy>(items: &[T]) -> bool {
    let mut sorted = items.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|w| w[0] == w[1])
}

/// Artifact hash: the SHA-256 of the artifact object's canonical form (design/auth.md section
/// 10.5).
pub fn artifact_hash(artifact: &Artifact) -> Result<Sha256Digest, PayloadError> {
    let value =
        serde_json::to_value(artifact).map_err(|e| PayloadError::Document(e.to_string()))?;
    Ok(Sha256Digest::of(&to_canonical(&value)?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};

    pub(crate) const NODE_A: &str = "node_01J9Z3K8Q2T7V4X6Y8A0B2C4D6";

    pub(crate) fn policy_value() -> Value {
        json!({
            "kind": "node_policy",
            "node_id": NODE_A,
            "policy_version": 1,
            "modules": ["mesh"],
            "roles": ["relay"],
            "addresses": { "mesh": { "ipv4": "100.88.0.2", "ipv6": "fd00:88::2" } },
            "enrollment_public_key": crate::encoding::encode_b64(&[9u8; 32]),
        })
    }

    fn payload_value(artifacts: Vec<Value>) -> Value {
        json!({ "v": 1, "kind": "enrollment_policy", "artifacts": artifacts, "expires_at": "2026-11-06T10:00:00Z" })
    }

    fn bytes(v: &Value) -> Vec<u8> {
        to_canonical(v).expect("canonical")
    }

    #[test]
    fn parses_an_enrollment_policy() {
        let p = Payload::parse(&bytes(&payload_value(vec![policy_value()]))).expect("valid");
        let node: NodeId = NODE_A.parse().expect("id");
        let (hash, policy) = p.node_policy(&node).expect("policy present");
        assert_eq!(*hash, Sha256Digest::of(&bytes(&policy_value())));
        assert!(policy.has_module(Module::Mesh));
        assert_eq!(policy.addresses.mesh.ipv4, Ipv4Addr::new(100, 88, 0, 2));
    }

    #[test]
    fn rejects_unknown_fields_kinds_and_artifacts() {
        let mut extra = payload_value(vec![policy_value()]);
        extra["note"] = json!("x");
        let mut extra_in_policy = policy_value();
        extra_in_policy["note"] = json!("x");
        let mut unknown_role = policy_value();
        unknown_role["roles"] = json!(["router"]);
        let mut unknown_kind = payload_value(vec![policy_value()]);
        unknown_kind["kind"] = json!("group_update");
        for v in [
            extra,
            payload_value(vec![extra_in_policy]),
            payload_value(vec![unknown_role]),
            payload_value(vec![json!({"kind": "device_group", "version": 1})]),
            unknown_kind,
        ] {
            assert!(Payload::parse(&bytes(&v)).is_err(), "{v}");
        }
    }

    #[test]
    fn rejects_non_canonical_addresses() {
        let mut v = policy_value();
        v["addresses"]["mesh"]["ipv6"] = json!("fd00:88:0::2");
        assert_eq!(
            Payload::parse(&bytes(&payload_value(vec![v]))).err(),
            Some(PayloadError::NonCanonicalFields)
        );
    }

    #[test]
    fn rejects_duplicates_and_bad_addresses() {
        let mut dup_module = policy_value();
        dup_module["modules"] = json!(["mesh", "mesh"]);
        let mut loopback = policy_value();
        loopback["addresses"]["mesh"]["ipv4"] = json!("127.0.0.1");
        for (v, want) in [
            (payload_value(vec![dup_module]), "DuplicateEntry"),
            (payload_value(vec![loopback]), "Address"),
            (
                payload_value(vec![policy_value(), policy_value()]),
                "DuplicatePolicy",
            ),
        ] {
            let err = Payload::parse(&bytes(&v)).expect_err(want);
            assert!(format!("{err:?}").starts_with(want), "{err:?}");
        }
    }

    fn keys_value() -> Value {
        json!({
            "mesh_public_key": crate::encoding::encode_b64(&[2u8; 32]),
            "identity_public_key": crate::encoding::encode_b64(&[1u8; 32]),
        })
    }

    #[test]
    fn a_policy_has_the_nodes_keys_or_its_enrollment_key() {
        let mut with_keys = policy_value();
        let fields = with_keys.as_object_mut().expect("object");
        fields.remove("enrollment_public_key");
        fields.insert("keys".into(), keys_value());
        let p = Payload::parse(&bytes(&payload_value(vec![with_keys.clone()]))).expect("valid");
        let (_, policy) = p.only_node_policy().expect("policy");
        assert_eq!(
            policy.keys,
            Some(NodeKeys {
                mesh_public_key: X25519PublicKey::from_bytes([2; 32]),
                identity_public_key: X25519PublicKey::from_bytes([1; 32]),
            })
        );

        let mut both = policy_value();
        both["keys"] = keys_value();
        let mut neither = policy_value();
        let fields = neither.as_object_mut().expect("object");
        fields.remove("enrollment_public_key");
        for bad in [both, neither] {
            assert!(matches!(
                Payload::parse(&bytes(&payload_value(vec![bad]))),
                Err(PayloadError::Keys(_))
            ));
        }
        let mut null = with_keys;
        null["enrollment_public_key"] = Value::Null;
        assert!(matches!(
            Payload::parse(&bytes(&payload_value(vec![null]))),
            Err(PayloadError::NonCanonicalFields)
        ));
    }

    #[test]
    fn an_enrollment_key_has_one_or_two_halves() {
        for (len, ok) in [
            (32, true),
            (64, true),
            (31, false),
            (33, false),
            (96, false),
        ] {
            let mut v = policy_value();
            v["enrollment_public_key"] = json!(crate::encoding::encode_b64(&vec![9u8; len]));
            let parsed = Payload::parse(&bytes(&payload_value(vec![v])));
            assert_eq!(parsed.is_ok(), ok, "{len} bytes");
        }
    }

    #[test]
    fn rejects_other_format_versions() {
        let mut v = payload_value(vec![policy_value()]);
        v["v"] = json!(2);
        assert_eq!(
            Payload::parse(&bytes(&v)).err(),
            Some(PayloadError::Format(2))
        );
    }

    fn edge_policy_value() -> Value {
        let mut v = policy_value();
        v["roles"] = json!(["relay", "edge"]);
        v["edge"] = json!({ "containers": ["172.17.0.0/16"] });
        v["addresses"]["edge"] = json!({ "ipv4": "100.88.1.2", "ipv6": "fd00:88::1:2" });
        v
    }

    pub(crate) fn rule_set_value() -> Value {
        json!({
            "kind": "access_rule_set",
            "version": 3,
            "rules": [
                { "action": "allow", "from": ["100.88.1.2/32", "fd00:88::1:2/128"],
                  "to": ["100.88.0.9/32"], "ports": [{ "protocol": "tcp", "first": 8686, "last": 8686 }] },
                { "action": "deny", "from": ["100.88.0.0/16"], "to": ["100.88.0.9/32"], "ports": [] },
            ],
        })
    }

    #[test]
    fn parses_an_edge_policy() {
        let p = Payload::parse(&bytes(&payload_value(vec![edge_policy_value()]))).expect("valid");
        let node: NodeId = NODE_A.parse().expect("id");
        let (_, policy) = p.node_policy(&node).expect("policy present");
        assert!(policy.has_role(Role::Edge));
        assert_eq!(
            policy.edge.as_ref().map(|e| e.containers.clone()),
            Some(vec!["172.17.0.0/16".parse().expect("prefix")])
        );
        assert_eq!(
            policy.addresses.edge.map(|a| a.ipv4),
            Some(Ipv4Addr::new(100, 88, 1, 2))
        );
    }

    #[test]
    fn rejects_inconsistent_edge_policies() {
        let mut role_only = policy_value();
        role_only["roles"] = json!(["edge"]);
        let mut sources_only = edge_policy_value();
        sources_only["roles"] = json!(["relay"]);
        let mut no_addresses = edge_policy_value();
        no_addresses["addresses"] =
            json!({ "mesh": { "ipv4": "100.88.0.2", "ipv6": "fd00:88::2" } });
        let mut same_as_mesh = edge_policy_value();
        same_as_mesh["addresses"]["edge"]["ipv4"] = json!("100.88.0.2");
        let mut no_containers = edge_policy_value();
        no_containers["edge"]["containers"] = json!([]);
        let mut loopback = edge_policy_value();
        loopback["addresses"]["edge"]["ipv6"] = json!("::1");
        for v in [
            role_only,
            sources_only,
            no_addresses,
            same_as_mesh,
            no_containers,
            loopback,
        ] {
            let err = Payload::parse(&bytes(&payload_value(vec![v.clone()]))).expect_err("edge");
            assert!(matches!(err, PayloadError::Edge(_)), "{v}: {err:?}");
        }
    }

    #[test]
    fn a_port_range_includes_both_ends_only_on_its_protocol() {
        let range: PortRange = "1000-2000/udp".parse().expect("range");
        assert_eq!(range.to_string(), "1000-2000/udp");
        for port in [999, 1000, 1500, 2000, 2001] {
            assert_eq!(
                range.contains(Protocol::Udp, port),
                (1000..=2000).contains(&port)
            );
            assert!(!range.contains(Protocol::Tcp, port));
        }
    }

    #[test]
    fn parses_served_ports() {
        let mut v = policy_value();
        v["serve"] = json!([
            { "protocol": "tcp", "port": 3000 },
            { "protocol": "tcp", "port": 8080 },
        ]);
        let payload = payload_value(vec![v]);
        let p = Payload::parse(&bytes(&payload)).expect("valid");
        let node: NodeId = NODE_A.parse().expect("id");
        let (_, policy) = p.node_policy(&node).expect("policy present");
        assert_eq!(
            policy.serve,
            vec![ServedPort::tcp(3000), ServedPort::tcp(8080)]
        );
        assert_eq!(policy.serve[1].to_string(), "8080/tcp");
        assert_eq!(p.doc().to_canonical().expect("canonical"), bytes(&payload));
    }

    #[test]
    fn rejects_bad_served_ports() {
        let with = |ports: Value| {
            let mut v = policy_value();
            v["serve"] = ports;
            Payload::parse(&bytes(&payload_value(vec![v])))
        };
        let tcp = |port: u32| json!({ "protocol": "tcp", "port": port });
        let many: Vec<Value> = (1..=17).map(tcp).collect();
        for ports in [
            json!([tcp(0)]),
            json!([tcp(8080), tcp(8080)]),
            json!([tcp(8080), tcp(3000)]),
            json!(many),
        ] {
            let err = with(ports.clone()).expect_err("bad ports");
            assert!(matches!(err, PayloadError::Serve(_)), "{ports}: {err:?}");
        }
        // No ports is written as no field, and only TCP is served
        assert_eq!(
            with(json!([])).err(),
            Some(PayloadError::NonCanonicalFields)
        );
        for ports in [
            json!([{ "protocol": "udp", "port": 53 }]),
            json!([{ "protocol": "tcp", "port": 70000 }]),
            json!([{ "protocol": "tcp", "port": 22, "to": "127.0.0.1" }]),
        ] {
            assert!(
                matches!(with(ports.clone()), Err(PayloadError::Document(_))),
                "{ports}"
            );
        }
    }

    #[test]
    fn parses_an_access_rule_set() {
        let v = payload_value(vec![policy_value(), rule_set_value()]);
        let p = Payload::parse(&bytes(&v)).expect("valid");
        let (hash, rules) = p.access_rule_set().expect("rule set present");
        assert_eq!(*hash, Sha256Digest::of(&bytes(&rule_set_value())));
        assert_eq!(rules.version, 3);
        assert_eq!(rules.rules[0].action, RuleAction::Allow);
        assert_eq!(
            rules.rules[0].ports,
            vec![PortRange {
                protocol: Protocol::Tcp,
                first: 8686,
                last: 8686
            }]
        );
        assert!(rules.rules[1].ports.is_empty());
        assert_eq!(p.doc().to_canonical().expect("canonical"), bytes(&v));
    }

    #[test]
    fn rejects_bad_access_rule_sets() {
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = rule_set_value();
            f(&mut v);
            payload_value(vec![v])
        };
        for (v, want) in [
            (with(&|v| v["version"] = json!(0)), "AccessRules"),
            (with(&|v| v["rules"][0]["from"] = json!([])), "AccessRules"),
            (
                with(&|v| v["rules"][0]["ports"][0]["first"] = json!(0)),
                "AccessRules",
            ),
            (
                with(&|v| v["rules"][0]["ports"][0]["last"] = json!(80)),
                "AccessRules",
            ),
            (
                with(&|v| v["rules"][0]["ports"][0]["protocol"] = json!("icmp")),
                "Document",
            ),
            (
                with(&|v| v["rules"][0]["to"] = json!(["100.88.0.9/16"])),
                "Document",
            ),
            (
                with(&|v| v["rules"][0]["action"] = json!("reject")),
                "Document",
            ),
            (
                payload_value(vec![rule_set_value(), rule_set_value()]),
                "DuplicateRuleSet",
            ),
        ] {
            let err = Payload::parse(&bytes(&v)).expect_err(want);
            assert!(format!("{err:?}").starts_with(want), "{v}: {err:?}");
        }
    }

    #[test]
    fn parses_and_validates_advertised_routes() {
        let routes = json!({ "kind": "advertised_routes", "node_id": NODE_A, "version": 2, "routes": ["192.0.2.10/32", "198.51.100.0/24"] });
        let p = Payload::parse(&bytes(&payload_value(vec![routes.clone()]))).expect("valid");
        let (_, r) = p.advertised_routes().next().expect("routes");
        assert_eq!(r.version, 2);
        assert_eq!(r.routes.len(), 2);
        let mut role = policy_value();
        role["roles"] = json!(["subnet_router"]);
        assert!(Payload::parse(&bytes(&payload_value(vec![role]))).is_ok());
        let with = |f: &dyn Fn(&mut Value)| {
            let mut v = routes.clone();
            f(&mut v);
            payload_value(vec![v])
        };
        for (v, want) in [
            (with(&|v| v["version"] = json!(0)), "Routes"),
            (with(&|v| v["routes"] = json!([])), "Routes"),
            (with(&|v| v["routes"] = json!(["0.0.0.0/0"])), "Routes"),
            (with(&|v| v["routes"] = json!(["127.0.0.0/8"])), "Routes"),
            (with(&|v| v["routes"] = json!(["fe80::/64"])), "Routes"),
            (with(&|v| v["routes"] = json!(["224.0.0.0/4"])), "Routes"),
            (
                payload_value(vec![routes.clone(), routes.clone()]),
                "DuplicateRoutes",
            ),
        ] {
            let err = Payload::parse(&bytes(&v)).expect_err(want);
            assert!(format!("{err:?}").starts_with(want), "{v}: {err:?}");
        }
    }

    pub(crate) const DEVICE: &str = "dev_01J9Z3K8Q2T7V4X6Y8A0B2C4D7";
    pub(crate) const CREDENTIAL: &str = "dcr_01J9Z3K8Q2T7V4X6Y8A0B2C4D8";

    pub(crate) fn credential_value() -> Value {
        json!({
            "kind": "device_credential",
            "device_id": DEVICE,
            "credential_id": CREDENTIAL,
            "public_key": crate::encoding::encode_b64(&[7u8; 32]),
            "addresses": { "ipv4": "100.88.0.9", "ipv6": "fd00:88::9" },
        })
    }

    #[test]
    fn parses_a_device_credential() {
        let p = Payload::parse(&bytes(&payload_value(vec![
            policy_value(),
            credential_value(),
        ])))
        .expect("valid");
        let (hash, credential) = p.device_credentials().next().expect("credential");
        assert_eq!(*hash, Sha256Digest::of(&bytes(&credential_value())));
        assert_eq!(credential.credential_id.as_str(), CREDENTIAL);
        assert_eq!(credential.addresses.ipv4, Ipv4Addr::new(100, 88, 0, 9));
    }

    #[test]
    fn rejects_bad_device_credentials() {
        let mut loopback = credential_value();
        loopback["addresses"]["ipv4"] = json!("127.0.0.1");
        let mut versioned = credential_value();
        versioned["version"] = json!(1);
        let mut node_id = credential_value();
        node_id["device_id"] = json!(NODE_A);
        for (v, want) in [
            (payload_value(vec![loopback]), "CredentialAddress"),
            (payload_value(vec![versioned]), "Document"),
            (payload_value(vec![node_id]), "Document"),
            (
                payload_value(vec![credential_value(), credential_value()]),
                "DuplicateCredential",
            ),
        ] {
            let err = Payload::parse(&bytes(&v)).expect_err(want);
            assert!(format!("{err:?}").starts_with(want), "{v}: {err:?}");
        }
    }

    #[test]
    fn doc_round_trips_through_canonical_bytes() {
        let p = Payload::parse(&bytes(&payload_value(vec![policy_value()]))).expect("valid");
        let again = p.doc().to_canonical().expect("canonical");
        assert_eq!(again, bytes(&payload_value(vec![policy_value()])));
    }
}
