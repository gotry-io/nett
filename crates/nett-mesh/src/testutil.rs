//! Desired state and stand-in data plane for tests.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use nett_core::id::{CredentialId, DeviceId, NodeId};
use nett_trust::admission::{AdmissionMaterial, AdmissionProofDoc, AdmissionProofKind};
use nett_trust::anchors::TrustAnchorsDoc;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::{KeyKind, X25519PublicKey};
use nett_trust::payload::{
    AccessRule, AccessRuleSet, Artifact, EdgeSources, MeshAddresses, Module, NodeAddresses,
    NodeKeys, NodePolicy, PayloadDoc, Role, RuleAction,
};
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{EnrollmentKeyPair, RecoveryKeyPair};

use crate::access::{EdgeSpec, FilterSpec, IngressSpec};
use crate::config::{
    Candidate, DesiredMesh, DesiredMeshDoc, DeviceDoc, MeshPrefixes, PathDoc, Reachability,
};
use crate::dataplane::{
    DataPlane, DataPlaneError, InterfaceSpec, InterfaceState, PeerSpec, PeerStat, WgPortProbes,
};
use crate::key::{PresharedKey, PrivateKey};
use nett_core::prefix::IpPrefix;

pub fn node_id(n: u8) -> NodeId {
    format!("node_01J9Z3K8Q2T7V4X6Y8A0B2C4{n:02}")
        .parse()
        .expect("valid node id")
}

/// Expiry time of test material: 2100-01-01.
pub const FAR_FUTURE: Timestamp = Timestamp::from_unix_seconds(4_102_444_800);

pub fn mesh_key(n: u8) -> X25519PublicKey {
    X25519PublicKey::from_bytes([n; 32])
}

/// Signed material for a set of nodes. The mesh address of node `n` is `100.88.0.n` and `fd00:88::n`.
pub struct Mesh {
    pub recovery: RecoveryKeyPair,
    pub enrollment: BTreeMap<u8, EnrollmentKeyPair>,
}

impl Mesh {
    /// A site with keys of the earlier kind, whose signatures take no time: what a member does with
    /// verified material does not depend on the kind, which nett-trust's own tests cover.
    pub fn new(nodes: &[u8]) -> Self {
        Self::of_kind(
            nodes,
            RecoveryKeyPair::generate_earlier().expect("recovery key"),
        )
    }

    /// A site with hybrid keys, whose node policies hold the nodes' keys.
    pub fn hybrid(nodes: &[u8]) -> Self {
        Self::of_kind(nodes, RecoveryKeyPair::generate().expect("recovery key"))
    }

    fn of_kind(nodes: &[u8], recovery: RecoveryKeyPair) -> Self {
        let kind = recovery.kind();
        let key = |_| EnrollmentKeyPair::generate(kind).expect("enrollment key");
        Self {
            recovery,
            enrollment: nodes.iter().map(|n| (*n, key(n))).collect(),
        }
    }

    pub fn policy(&self, n: u8, version: u64) -> NodePolicy {
        NodePolicy {
            node_id: node_id(n),
            policy_version: version,
            modules: vec![Module::Mesh],
            roles: vec![Role::Relay],
            edge: None,
            addresses: NodeAddresses {
                mesh: MeshAddresses {
                    ipv4: format!("100.88.0.{n}").parse().expect("ipv4"),
                    ipv6: format!("fd00:88::{n:x}").parse().expect("ipv6"),
                },
                edge: None,
            },
            serve: Vec::new(),
            keys: None,
            enrollment_public_key: Some(self.enrollment[&n].public_key()),
        }
    }

    pub fn material_for(&self, policy: NodePolicy, mesh: X25519PublicKey) -> AdmissionMaterial {
        self.material_expiring(policy, mesh, FAR_FUTURE)
    }

    /// Admission material whose node policy payload expires at `expires_at`.
    pub fn material_expiring(
        &self,
        mut policy: NodePolicy,
        mesh: X25519PublicKey,
        expires_at: Timestamp,
    ) -> AdmissionMaterial {
        let identity = X25519PublicKey::from_bytes([0xee; 32]);
        let signed = self.recovery.kind() == KeyKind::Hybrid;
        if signed {
            policy.enrollment_public_key = None;
            policy.keys = Some(NodeKeys {
                mesh_public_key: mesh,
                identity_public_key: identity,
            });
        }
        let n = self
            .enrollment
            .iter()
            .find(|(n, _)| node_id(**n) == policy.node_id)
            .map(|(n, _)| *n)
            .expect("known node");
        let payload = PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::NodePolicy(policy.clone())],
            expires_at,
        }
        .to_canonical()
        .expect("canonical");
        AdmissionMaterial {
            policy: self.recovery.sign(payload).expect("sign"),
            proof: (!signed).then(|| {
                self.enrollment[&n]
                    .sign_proof(&AdmissionProofDoc {
                        v: 1,
                        kind: AdmissionProofKind::AdmissionProof,
                        node_id: policy.node_id,
                        identity_public_key: identity,
                        mesh_public_key: mesh,
                    })
                    .expect("proof")
            }),
        }
    }

    pub fn material(&self, n: u8, version: u64) -> AdmissionMaterial {
        self.material_for(self.policy(n, version), mesh_key(n))
    }

    /// A node with the `edge` role: the Edge address is `100.88.1.n` and `fd00:88::1:n`, and the Edge
    /// containers are in `172.17.0.0/16`.
    pub fn edge_policy(&self, n: u8, version: u64) -> NodePolicy {
        let mut policy = self.policy(n, version);
        policy.roles.push(Role::Edge);
        policy.edge = Some(EdgeSources {
            containers: vec!["172.17.0.0/16".parse().expect("prefix")],
        });
        policy.addresses.edge = Some(MeshAddresses {
            ipv4: format!("100.88.1.{n}").parse().expect("ipv4"),
            ipv6: format!("fd00:88::1:{n:x}").parse().expect("ipv6"),
        });
        policy
    }

    pub fn edge_material(&self, n: u8, version: u64) -> AdmissionMaterial {
        self.material_for(self.edge_policy(n, version), mesh_key(n))
    }

    /// A node with the `subnet_router` role (smart gateway).
    pub fn router_material(&self, n: u8, version: u64) -> AdmissionMaterial {
        let mut policy = self.policy(n, version);
        policy.roles.push(Role::SubnetRouter);
        self.material_for(policy, mesh_key(n))
    }

    /// The credential of device `n`, which uses the relay on node `relay`: its address is
    /// `100.88.0.n` and `fd00:88::n`, and its key `[0x40 + n; 32]`.
    pub fn device(&self, n: u8, relay: u8) -> DeviceDoc {
        self.device_at(n, relay, device_addresses(n))
    }

    /// [`Self::device`], a WireGuard peer of the machine the desired state is for.
    pub fn linked_device(&self, n: u8, relay: u8) -> DeviceDoc {
        DeviceDoc {
            preshared_key: Some(PresharedKey::from_bytes([0x40 + n; 32])),
            ..self.device(n, relay)
        }
    }

    pub fn device_at(&self, n: u8, relay: u8, addresses: MeshAddresses) -> DeviceDoc {
        DeviceDoc {
            credential: self.sign(&device_doc(n, addresses)),
            relay: node_id(relay),
            preshared_key: None,
            name: Some(format!("device-{n}").parse().expect("name")),
        }
    }

    /// Device `n` signed with a key that is not this site's recovery key.
    pub fn forged_device(&self, n: u8, relay: u8) -> DeviceDoc {
        let other = RecoveryKeyPair::generate_earlier().expect("recovery key");
        DeviceDoc {
            credential: other
                .sign(
                    device_doc(n, device_addresses(n))
                        .to_canonical()
                        .expect("canonical"),
                )
                .expect("sign"),
            relay: node_id(relay),
            preshared_key: None,
            name: None,
        }
    }

    /// The payload of the prefixes advertised by node `n`.
    pub fn routes_doc(&self, n: u8, version: u64, routes: &[&str]) -> PayloadDoc {
        PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::AdvertisedRoutes(
                nett_trust::payload::AdvertisedRoutes {
                    node_id: node_id(n),
                    version,
                    routes: routes.iter().map(|r| r.parse().expect("prefix")).collect(),
                },
            )],
            expires_at: Timestamp::from_unix_seconds(0),
        }
    }

    /// The payload of an access rule set.
    pub fn rules_doc(&self, version: u64, rules: Vec<AccessRule>) -> PayloadDoc {
        PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::AccessRuleSet(AccessRuleSet { version, rules })],
            expires_at: Timestamp::from_unix_seconds(0),
        }
    }

    /// Signs a payload with this set of nodes' recovery key.
    pub fn sign(&self, doc: &PayloadDoc) -> SignedPayload {
        self.recovery
            .sign(doc.to_canonical().expect("canonical"))
            .expect("sign")
    }

    pub fn desired(&self, me: u8, members: Vec<AdmissionMaterial>) -> DesiredMeshDoc {
        DesiredMeshDoc {
            node_id: node_id(me),
            reachability: Reachability::DialOnly,
            listen_port: Some(41820),
            prefixes: MeshPrefixes {
                ipv4: "100.88.0.0/16".parse().expect("prefix"),
                ipv6: "fd00:88::/48".parse().expect("prefix"),
            },
            trust_anchors: TrustAnchorsDoc {
                v: 1,
                version: 1,
                rp_id: "hub.example.com".into(),
                origin: "https://hub.example.com".into(),
                passkeys: vec![],
                signers: vec![],
                recovery_key: self.recovery.doc(),
            },
            trust_update: None,
            trust_handovers: vec![],
            members,
            revocations: vec![],
            paths: self
                .enrollment
                .keys()
                .filter(|n| **n != me)
                .map(|n| PathDoc {
                    peer: node_id(*n),
                    peer_reachability: Reachability::Public,
                    candidates: vec![Candidate::Direct {
                        endpoint: format!("192.0.2.{n}:41820").parse().expect("endpoint"),
                    }],
                    choice: None,
                })
                .collect(),
            access_rules: None,
            advertised_routes: vec![],
            devices: vec![],
            device_relays: vec![],
            names: self
                .enrollment
                .keys()
                .map(|n| (node_id(*n), format!("node-{n}").parse().expect("name")))
                .collect(),
            aliases: BTreeMap::new(),
            relay: None,
            obfs: None,
        }
    }
}

/// A rule allowing `from` to reach `to` on every port.
pub fn allow(from: &str, to: &str) -> AccessRule {
    AccessRule {
        action: RuleAction::Allow,
        from: vec![from.parse().expect("prefix")],
        to: vec![to.parse().expect("prefix")],
        ports: Vec::new(),
    }
}

pub fn credential_id(n: u8) -> CredentialId {
    format!("dcr_01J9Z3K8Q2T7V4X6Y8A0B2C4{n:02}")
        .parse()
        .expect("valid credential id")
}

pub fn device_key(n: u8) -> X25519PublicKey {
    X25519PublicKey::from_bytes([0x40 + n; 32])
}

pub fn device_addresses(n: u8) -> MeshAddresses {
    MeshAddresses {
        ipv4: format!("100.88.0.{n}").parse().expect("ipv4"),
        ipv6: format!("fd00:88::{n:x}").parse().expect("ipv6"),
    }
}

fn device_doc(n: u8, addresses: MeshAddresses) -> PayloadDoc {
    PayloadDoc::EnrollmentPolicy {
        v: 1,
        artifacts: vec![Artifact::DeviceCredential(
            nett_trust::payload::DeviceCredential {
                device_id: format!("dev_01J9Z3K8Q2T7V4X6Y8A0B2C4{n:02}")
                    .parse::<DeviceId>()
                    .expect("valid device id"),
                credential_id: credential_id(n),
                public_key: device_key(n),
                addresses,
            },
        )],
        expires_at: FAR_FUTURE,
    }
}

pub fn validated(doc: DesiredMeshDoc) -> DesiredMesh {
    DesiredMesh::from_doc(doc).expect("valid desired state")
}

/// When applying members, the expiry of this machine's node policy is not checked (equivalent to a newly
/// created trust store).
pub fn no_expiry(desired: &DesiredMesh) -> crate::members::OwnPolicy<'_> {
    crate::members::OwnPolicy {
        node_id: &desired.node_id,
        now: None,
    }
}

/// The port the stand-in data plane "assigns" when the desired state carries no port.
pub const FAKE_AUTO_PORT: u16 = 50_000;

/// Stand-in data plane: records calls, and `ensure_interface` returns a preset public key (equivalent to
/// the public key the kernel derives from the private key).
pub struct FakeDataPlane {
    pub public_key: X25519PublicKey,
    pub interfaces: Vec<InterfaceSpec>,
    /// The interface's current WireGuard port: kept when no port is given, and [`FAKE_AUTO_PORT`] the first
    /// time.
    pub listen_port: Option<u16>,
    pub peers: Option<Vec<PeerSpec>>,
    pub fail_peers: bool,
    /// Installing the forwarding rules fails, as when forwarding is off.
    pub fail_ingress: bool,
    /// How many more interface creations fail, as when the TUN device appears only after the mesh
    /// process started.
    pub fail_interface: u32,
    pub rehandshakes: Vec<PeerSpec>,
    /// Peers whose handshake was started at once.
    pub handshakes_started: Vec<PeerSpec>,
    /// The preshared keys the interface still has from before this process, for every member of the
    /// tests: their pairs then need no exchange.
    pub kept_keys: Vec<(X25519PublicKey, PresharedKey)>,
    /// The idle TLS ports set on each call.
    pub tls_guards: Vec<Vec<u16>>,
    /// The filter rules and Edge settings currently installed.
    pub filter: Option<FilterSpec>,
    pub edge: Option<EdgeSpec>,
    pub ingress: Option<IngressSpec>,
    pub routes: Vec<IpPrefix>,
    /// Routes the system already has: a prefix among them is left to it and reported held.
    pub system_routes: Vec<IpPrefix>,
    /// The networks of this machine's interfaces.
    pub local_networks: Vec<IpPrefix>,
    /// Installing filter rules fails: `Some(true)` makes all installs fail, `Some(false)` lets only the
    /// deny-all rules install.
    pub fail_filter: Option<bool>,
    /// Data plane calls recorded in order, used to check "install filter rules first, then add peers".
    pub calls: Vec<&'static str>,
    /// Byte counts and most recent handshake of each peer, which `peer_stats` reports (0 and empty when
    /// absent).
    pub traffic: std::collections::HashMap<X25519PublicKey, (u64, u64)>,
    pub handshakes: std::collections::HashMap<X25519PublicKey, std::time::SystemTime>,
    /// Peers whose endpoint came in on this machine's obfuscated port, which `peer_stats` reports.
    pub obfs_endpoints: std::collections::HashSet<X25519PublicKey>,
    /// The interface the underlay sockets are bound to.
    pub underlay_interface: Option<u32>,
}

impl FakeDataPlane {
    pub fn new(public_key: X25519PublicKey) -> Self {
        Self {
            public_key,
            interfaces: vec![],
            listen_port: None,
            peers: None,
            fail_peers: false,
            fail_ingress: false,
            fail_interface: 0,
            rehandshakes: Vec::new(),
            tls_guards: Vec::new(),
            filter: None,
            edge: None,
            ingress: None,
            routes: Vec::new(),
            system_routes: Vec::new(),
            local_networks: Vec::new(),
            obfs_endpoints: std::collections::HashSet::new(),
            underlay_interface: None,
            fail_filter: None,
            calls: Vec::new(),
            traffic: std::collections::HashMap::new(),
            handshakes: std::collections::HashMap::new(),
            handshakes_started: Vec::new(),
            kept_keys: (1..=99)
                .map(|n| (mesh_key(n), PresharedKey::from_bytes([n; 32])))
                .collect(),
        }
    }
}

impl DataPlane for FakeDataPlane {
    fn kind(&self) -> crate::dataplane::DataPlaneKind {
        crate::dataplane::DataPlaneKind::Kernel
    }

    fn ensure_interface(
        &mut self,
        spec: &InterfaceSpec,
        _private_key: &PrivateKey,
    ) -> Result<InterfaceState, DataPlaneError> {
        if self.fail_interface > 0 {
            self.fail_interface -= 1;
            return Err(DataPlaneError::Os {
                op: "open /dev/net/tun",
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        self.interfaces.push(spec.clone());
        let listen_port = spec
            .listen_port
            .or(self.listen_port)
            .unwrap_or(FAKE_AUTO_PORT);
        self.listen_port = Some(listen_port);
        Ok(InterfaceState {
            public_key: self.public_key,
            listen_port,
            preshared_keys: self.kept_keys.clone(),
        })
    }

    fn sync_peers(&mut self, peers: &[PeerSpec]) -> Result<(), DataPlaneError> {
        if self.fail_peers {
            return Err(DataPlaneError::Protocol {
                op: "sync peers",
                detail: "injected failure".into(),
            });
        }
        self.calls.push("sync_peers");
        self.peers = Some(peers.to_vec());
        Ok(())
    }

    fn peer_stats(&mut self) -> Result<Vec<PeerStat>, DataPlaneError> {
        Ok(self
            .peers
            .iter()
            .flatten()
            .map(|p| {
                let (rx_bytes, tx_bytes) =
                    self.traffic.get(&p.public_key).copied().unwrap_or((0, 0));
                PeerStat {
                    public_key: p.public_key,
                    endpoint: p.endpoint,
                    port: if self.obfs_endpoints.contains(&p.public_key) {
                        crate::dataplane::UdpPort::Obfs
                    } else {
                        crate::dataplane::UdpPort::WireGuard
                    },
                    rx_bytes,
                    tx_bytes,
                    last_handshake: self.handshakes.get(&p.public_key).copied(),
                }
            })
            .collect())
    }

    fn set_endpoint(
        &mut self,
        public_key: &X25519PublicKey,
        endpoint: std::net::SocketAddr,
    ) -> Result<(), DataPlaneError> {
        for p in self.peers.iter_mut().flatten() {
            if p.public_key == *public_key {
                p.endpoint = Some(endpoint);
            }
        }
        Ok(())
    }

    fn rehandshake(&mut self, peer: &PeerSpec) -> Result<(), DataPlaneError> {
        self.rehandshakes.push(peer.clone());
        self.set_endpoint(
            &peer.public_key,
            peer.endpoint.unwrap_or(crate::probe::UNSPECIFIED),
        )
    }

    fn handshake_now(&mut self, peer: &PeerSpec) -> Result<(), DataPlaneError> {
        if self.fail_peers {
            return Err(DataPlaneError::Protocol {
                op: "handshake",
                detail: "injected failure".into(),
            });
        }
        self.handshakes_started.push(peer.clone());
        let peers = self.peers.get_or_insert_default();
        match peers.iter_mut().find(|p| p.public_key == peer.public_key) {
            Some(p) => *p = peer.clone(),
            None => peers.push(peer.clone()),
        }
        Ok(())
    }

    fn guard_tls_ports(&mut self, _wg_port: u16, idle: &[u16]) -> Result<(), DataPlaneError> {
        self.tls_guards.push(idle.to_vec());
        Ok(())
    }

    fn apply_filter(&mut self, filter: &FilterSpec) -> Result<(), DataPlaneError> {
        self.calls.push("apply_filter");
        let fails = match self.fail_filter {
            Some(all) => all || !filter.rules.is_empty(),
            None => false,
        };
        if fails {
            return Err(DataPlaneError::Protocol {
                op: "apply filter",
                detail: "injected failure".into(),
            });
        }
        self.filter = Some(filter.clone());
        Ok(())
    }

    fn apply_edge(&mut self, edge: Option<&EdgeSpec>) -> Result<(), DataPlaneError> {
        self.calls.push("apply_edge");
        self.edge = edge.cloned();
        Ok(())
    }

    fn apply_ingress(&mut self, ingress: Option<&IngressSpec>) -> Result<(), DataPlaneError> {
        self.calls.push("apply_ingress");
        self.ingress = ingress.cloned();
        if self.fail_ingress && ingress.is_some() {
            return Err(DataPlaneError::Protocol {
                op: "forward traffic",
                detail: "forwarding is off".into(),
            });
        }
        Ok(())
    }

    fn sync_routes(&mut self, routes: &[IpPrefix]) -> Result<Vec<IpPrefix>, DataPlaneError> {
        self.calls.push("sync_routes");
        let (held, added): (Vec<IpPrefix>, Vec<IpPrefix>) =
            routes.iter().partition(|r| self.system_routes.contains(r));
        self.routes = added;
        Ok(held)
    }

    fn local_networks(&self, _mesh: &[IpPrefix]) -> Vec<IpPrefix> {
        self.local_networks.clone()
    }

    fn wg_port_probes(&mut self, _listen_port: u16) -> Result<WgPortProbes, DataPlaneError> {
        Err(DataPlaneError::Unsupported(
            "direct probes in the fake data plane",
        ))
    }

    fn bind_tunnel(&self, _addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        Err(std::io::Error::other(
            "no tunnel sockets in the fake data plane",
        ))
    }

    fn listen_tunnel(&self, _addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
        Err(std::io::Error::other(
            "no tunnel sockets in the fake data plane",
        ))
    }

    fn underlay_interface(&self) -> Option<u32> {
        self.underlay_interface
    }

    fn bind_underlay(&self, _port: u16) -> std::io::Result<std::net::UdpSocket> {
        Err(std::io::Error::other(
            "no underlay sockets in the fake data plane",
        ))
    }
}
