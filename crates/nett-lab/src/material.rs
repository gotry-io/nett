//! Generates lab material: keys, signed node policies, admission proofs, and each node's desired
//! state (design/prototype.md section 4).
//!
//! In lab runs these keys are generated centrally by `nett-lab` and used only for lab runs. The
//! mesh verifies every item as usual and does not skip checks because the source is a local
//! file.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_core::transport::{CertFingerprint, DomainName};
use nett_mesh::config::{
    AliasTarget, Candidate, DesiredMeshDoc, MeshPrefixes, ObfsPadding, ObfsPortDoc, ObfsSecret,
    PathDoc, ProbeToken, Reachability, RelayDoc, RelayMemberDoc,
};
use nett_site::state::DEFAULT_RELAY_PROXIED_PORT;
use nett_trust::admission::{AdmissionMaterial, AdmissionProofDoc, AdmissionProofKind};
use nett_trust::anchors::TrustAnchorsDoc;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::{KeyKind, X25519PublicKey};
use nett_trust::payload::{
    AccessRule, AccessRuleSet, AdvertisedRoutes, Artifact, EdgeSources, MeshAddresses, Module,
    NodeAddresses, NodeKeys, NodePolicy, PayloadDoc, Role, RuleAction, ServedPort,
};
use nett_trust::revocation::Revocation;
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{EnrollmentKeyPair, RecoveryKeyPair};
use serde::Serialize;

use crate::cmd;
use crate::net::Underlay;
use crate::topology::{Over, Topology, relay_of};

/// Addresses used when generating the configuration: lab A takes them from this machine's network
/// plan ([`Underlay`]), lab B from the real addresses written in the topology ([`Topology`],
/// design/prototype.md section 5.2).
pub trait Addresses {
    /// The node's public IPv4 address; `dial-only` nodes have none.
    fn public_ipv4(&self, name: &str) -> Option<Ipv4Addr>;
    /// The node's global IPv6 address.
    fn ipv6(&self, name: &str) -> Option<Ipv6Addr>;
}

impl Addresses for Underlay {
    fn public_ipv4(&self, name: &str) -> Option<Ipv4Addr> {
        Underlay::public_ipv4(self, name)
    }

    fn ipv6(&self, name: &str) -> Option<Ipv6Addr> {
        self.node(name)?.ipv6
    }
}

impl Addresses for Topology {
    fn public_ipv4(&self, name: &str) -> Option<Ipv4Addr> {
        let node = self.node(name)?;
        (node.reachability == nett_mesh::config::Reachability::Public)
            .then_some(node.ipv4)
            .flatten()
    }

    fn ipv6(&self, name: &str) -> Option<Ipv6Addr> {
        self.node(name)?.ipv6
    }
}

/// WireGuard port of `public` nodes (the default in design/mesh.md section 5.4).
pub const LISTEN_PORT: u16 = 41820;
/// Relay port of nett-relay in lab runs.
pub const RELAY_PORT: u16 = 41900;
/// TLS entry of nett-relay (design/mesh.md section 5.3).
pub const RELAY_TLS_PORT: u16 = 443;
/// QUIC entry of nett-relay (ADR 0042).
pub const RELAY_QUIC_PORT: u16 = 443;

/// Obfuscated port of nett-relay in lab runs (design/obfuscation.md section 2).
pub const RELAY_OBFS_PORT: u16 = 41910;
/// A machine's own obfuscated port in lab runs (ADR 0031).
pub const MACHINE_OBFS_PORT: u16 = 41920;
/// The lab site's padding range for obfuscated UDP (design/obfuscation.md section 4).
const OBFS_PADDING: ObfsPadding = ObfsPadding { min: 16, max: 200 };

/// Node information recorded in the lab material, for scenario checks.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct LabNode {
    pub name: String,
    pub node_id: NodeId,
    pub mesh_public_key: X25519PublicKey,
    pub mesh_ipv4: Ipv4Addr,
    pub mesh_ipv6: Ipv6Addr,
    /// Edge address (IPv4) of a node running Edge.
    #[serde(default)]
    pub edge_ipv4: Option<Ipv4Addr>,
    pub dir: PathBuf,
    /// Has a candidate through TLS: needs the TLS transport.
    #[serde(default)]
    pub tls: bool,
    /// Userspace data plane: there is no kernel WireGuard interface, so `wg show` cannot read it.
    #[serde(default)]
    pub userspace: bool,
}

/// Negative case of scenario 14 (design/prototype.md section 4, item 5), added to the first node's
/// desired state.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Negative {
    pub case: String,
    /// The node expected to be rejected.
    pub node_id: NodeId,
}

pub struct Generated {
    pub nodes: Vec<LabNode>,
    pub negatives: Vec<Negative>,
    /// The first node's desired state (the negative cases are all added here); rewritten in the
    /// scenario and reloaded with `SIGHUP`.
    pub first_desired: DesiredMeshDoc,
    pub materials: BTreeMap<String, AdmissionMaterial>,
    pub lower_version_of_second: Option<AdmissionMaterial>,
}

fn lab_node_id(index: u32) -> NodeId {
    // Lab IDs are fixed and reproducible: an all-digit ULID is also a valid canonical form
    format!("node_{index:026}")
        .parse()
        .expect("digits are valid Crockford base32")
}

/// Mesh address of node `i`: the `i`-th address in the mesh prefixes.
fn mesh_addresses(topo: &Topology, index: u8) -> anyhow::Result<MeshAddresses> {
    let (std::net::IpAddr::V4(v4), std::net::IpAddr::V6(v6)) =
        (topo.mesh.ipv4.addr(), topo.mesh.ipv6.addr())
    else {
        anyhow::bail!("mesh ranges must be one IPv4 and one IPv6 prefix");
    };
    Ok(MeshAddresses {
        ipv4: Ipv4Addr::from(u32::from(v4) + u32::from(index)),
        ipv6: Ipv6Addr::from(u128::from(v6) + u128::from(index)),
    })
}

/// Edge address of a node running Edge: the 256th (IPv4) or 65536th (IPv6) after the mesh address,
/// for example `100.88.1.<index>`, `fd00:88::1:<index>`.
fn edge_addresses(topo: &Topology, index: u8) -> anyhow::Result<MeshAddresses> {
    let mesh = mesh_addresses(topo, index)?;
    let edge = MeshAddresses {
        ipv4: Ipv4Addr::from(u32::from(mesh.ipv4) + 256),
        ipv6: Ipv6Addr::from(u128::from(mesh.ipv6) + 0x1_0000),
    };
    ensure!(
        topo.mesh.ipv4.contains(edge.ipv4.into()) && topo.mesh.ipv6.contains(edge.ipv6.into()),
        "the mesh ranges are too small for edge addresses"
    );
    Ok(edge)
}

fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod {}", path.display()))
}

fn write_json(path: &Path, value: &impl Serialize) -> anyhow::Result<()> {
    let text = serde_json::to_vec_pretty(value).context("serializing")?;
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

/// WireGuard key pair: `wg genkey` / `wg pubkey`.
fn wireguard_keypair() -> anyhow::Result<(String, X25519PublicKey)> {
    let private = cmd::run("wg", ["genkey"])?;
    let public = cmd::run_with_input(
        "wg",
        ["pubkey"],
        Some(private.as_bytes()),
        cmd::COMMAND_TIMEOUT,
    )?;
    let public = public.trim();
    let bytes: [u8; 32] = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(public)
            .ok()
            .and_then(|b| b.try_into().ok())
            .context("wg pubkey output")?
    };
    Ok((private, X25519PublicKey::from_bytes(bytes)))
}

struct Signer<'a> {
    recovery: &'a RecoveryKeyPair,
}

/// Where a member's public keys are (design/auth.md section 10.5).
#[derive(Clone, Copy)]
enum Keys<'a> {
    /// In its node policy, as the site signs them.
    InPolicy(X25519PublicKey),
    /// In an admission proof the enrollment key in the node policy signs, as when a machine has
    /// joined through the Hub.
    InProof(X25519PublicKey, &'a EnrollmentKeyPair),
}

impl Signer<'_> {
    fn material(&self, policy: &NodePolicy, keys: Keys<'_>) -> anyhow::Result<AdmissionMaterial> {
        let payload = PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::NodePolicy(policy.clone())],
            // Admission verification does not check the expiry time; approvals in lab runs are all
            // treated as long expired, which covers exactly this
            expires_at: Timestamp::from_unix_seconds(0),
        }
        .to_canonical()?;
        let proof = match keys {
            Keys::InPolicy(_) => None,
            Keys::InProof(mesh_key, enrollment) => {
                Some(enrollment.sign_proof(&AdmissionProofDoc {
                    v: 1,
                    kind: AdmissionProofKind::AdmissionProof,
                    node_id: policy.node_id.clone(),
                    identity_public_key: mesh_key,
                    mesh_public_key: mesh_key,
                })?)
            }
        };
        Ok(AdmissionMaterial {
            policy: self.recovery.sign(payload)?,
            proof,
        })
    }

    /// The routes a node advertises (auth.md section 10.5).
    fn routes(&self, node_id: &NodeId, routes: &[IpPrefix]) -> anyhow::Result<SignedPayload> {
        let payload = PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::AdvertisedRoutes(AdvertisedRoutes {
                node_id: node_id.clone(),
                version: 1,
                routes: routes.to_vec(),
            })],
            expires_at: Timestamp::from_unix_seconds(0),
        }
        .to_canonical()?;
        Ok(self.recovery.sign(payload)?)
    }

    /// The `[[allow]]` entries in the topology expand into one signed access rule set
    /// (design/mesh.md section 12); empty when there are no rules.
    fn access_rules(
        &self,
        topo: &Topology,
        nodes: &[LabNode],
        edges: &BTreeMap<String, MeshAddresses>,
    ) -> anyhow::Result<Option<SignedPayload>> {
        if topo.allows.is_empty() {
            return Ok(None);
        }
        let prefixes = |selector: &str| -> anyhow::Result<Vec<IpPrefix>> {
            if let Some(name) = selector.strip_suffix(".routes") {
                return Ok(topo.node(name).context("node")?.routes.clone());
            }
            let addrs = match selector.strip_suffix(".edge") {
                Some(name) => *edges.get(name).context("edge node")?,
                None => {
                    let n = nodes.iter().find(|n| n.name == selector).context("node")?;
                    MeshAddresses {
                        ipv4: n.mesh_ipv4,
                        ipv6: n.mesh_ipv6,
                    }
                }
            };
            Ok([addrs.ipv4.into(), addrs.ipv6.into()]
                .into_iter()
                .map(IpPrefix::host)
                .collect())
        };
        let mut rules = Vec::new();
        for allow in &topo.allows {
            let mut from = Vec::new();
            for s in &allow.from {
                from.extend(prefixes(s)?);
            }
            let mut to = Vec::new();
            for s in &allow.to {
                to.extend(prefixes(s)?);
            }
            rules.push(AccessRule {
                action: RuleAction::Allow,
                from,
                to,
                ports: allow.ports.clone(),
            });
        }
        let payload = PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::AccessRuleSet(AccessRuleSet { version: 1, rules })],
            expires_at: Timestamp::from_unix_seconds(0),
        }
        .to_canonical()?;
        Ok(Some(self.recovery.sign(payload)?))
    }
}

/// Node policy; `edge` is the Edge address and the prefix of the container Edge runs in, and when
/// present the `edge` role is added; `serve` are the TCP ports it serves to loopback.
fn policy(
    node_id: NodeId,
    version: u64,
    addresses: MeshAddresses,
    roles: &[String],
    edge: Option<(MeshAddresses, &[IpPrefix])>,
    serve: &[u16],
    keys: Keys<'_>,
) -> NodePolicy {
    let mut serve: Vec<ServedPort> = serve.iter().copied().map(ServedPort::tcp).collect();
    serve.sort_unstable();
    serve.dedup();
    let mut roles: Vec<Role> = roles
        .iter()
        .filter_map(|r| match r.as_str() {
            "relay" => Some(Role::Relay),
            "subnet_router" => Some(Role::SubnetRouter),
            _ => None,
        })
        .collect();
    if edge.is_some() {
        roles.push(Role::Edge);
    }
    NodePolicy {
        node_id,
        policy_version: version,
        modules: vec![Module::Mesh],
        roles,
        edge: edge.map(|(_, containers)| EdgeSources {
            containers: containers.to_vec(),
        }),
        addresses: NodeAddresses {
            mesh: addresses,
            edge: edge.map(|(a, _)| a),
        },
        serve,
        keys: match keys {
            // There is no nett-node in lab runs; the identity public key only needs to be a valid
            // X25519 public key
            Keys::InPolicy(mesh_key) => Some(NodeKeys {
                mesh_public_key: mesh_key,
                identity_public_key: mesh_key,
            }),
            Keys::InProof(..) => None,
        },
        enrollment_public_key: match keys {
            Keys::InPolicy(_) => None,
            Keys::InProof(_, enrollment) => Some(enrollment.public_key()),
        },
    }
}

pub fn generate(
    topo: &Topology,
    addresses: &dyn Addresses,
    out: &Path,
    negatives: bool,
) -> anyhow::Result<Generated> {
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let recovery = RecoveryKeyPair::generate()?;
    write_private(
        &out.join(nett_site::dir::RECOVERY_FILE),
        &recovery.to_file(),
    )?;
    let signer = Signer {
        recovery: &recovery,
    };
    let anchors = TrustAnchorsDoc {
        v: 1,
        version: 1,
        rp_id: "hub.example.com".into(),
        origin: "https://hub.example.com".into(),
        passkeys: vec![],
        signers: vec![],
        recovery_key: recovery.doc(),
    };

    let mut nodes = Vec::new();
    let mut materials = BTreeMap::new();
    let mut edges = BTreeMap::new();
    let mut routes = Vec::new();
    let mut lower_version_of_second = None;
    for (i, node) in topo.nodes.iter().enumerate() {
        let index = u8::try_from(i + 1).context("too many nodes")?;
        let dir = out.join(&node.name);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let (private, public) = wireguard_keypair()?;
        write_private(&dir.join(nett_mesh::key::MESH_KEY_FILE), private.as_bytes())?;
        let addresses = mesh_addresses(topo, index)?;
        let edge = node
            .edge
            .as_ref()
            .map(|_| edge_addresses(topo, index))
            .transpose()?;
        if let Some(edge) = edge {
            edges.insert(node.name.clone(), edge);
        }
        let node_id = lab_node_id(u32::from(index));
        // With negative cases, the second node uses version 2, and a version 1 material is attached
        // as the "below the version in effect" negative case
        let version = if negatives && i == 1 { 2 } else { 1 };
        let edge_policy = edge.zip(node.edge.as_ref().map(|e| e.containers.as_slice()));
        // A node advertising routes carries the subnet_router role (design/mesh.md section 10)
        let mut roles = node.roles.clone();
        if !node.routes.is_empty() {
            roles.push("subnet_router".to_owned());
            routes.push(signer.routes(&node_id, &node.routes)?);
        }
        let p = policy(
            node_id.clone(),
            version,
            addresses,
            &roles,
            edge_policy,
            &node.serve,
            Keys::InPolicy(public),
        );
        materials.insert(
            node.name.clone(),
            signer.material(&p, Keys::InPolicy(public))?,
        );
        if negatives && i == 1 {
            let older = policy(
                node_id.clone(),
                1,
                addresses,
                &roles,
                edge_policy,
                &node.serve,
                Keys::InPolicy(public),
            );
            lower_version_of_second = Some(signer.material(&older, Keys::InPolicy(public))?);
        }
        // Only dial-only members use the TLS transport (design/mesh.md section 5.3)
        let tls = node.reachability == nett_mesh::config::Reachability::DialOnly
            && topo.links.iter().any(|l| {
                l.peers.contains(&node.name)
                    && l.candidates
                        .iter()
                        .any(|c| relay_of(c).is_some_and(|(_, over)| over.tls()))
            });
        nodes.push(LabNode {
            name: node.name.clone(),
            node_id,
            mesh_public_key: public,
            mesh_ipv4: addresses.ipv4,
            mesh_ipv6: addresses.ipv6,
            edge_ipv4: edge.map(|e| e.ipv4),
            dir,
            tls,
            userspace: node.userspace,
        });
    }

    let (extra_members, revocations, negative_list) = if negatives {
        ensure!(
            nodes.len() >= 2,
            "admission negatives need at least two nodes"
        );
        let (members, revocations, mut list) = negative_examples(topo, &signer)?;
        list.push(Negative {
            case: "lower-version".into(),
            node_id: nodes[1].node_id.clone(),
        });
        let mut members = members;
        members.extend(lower_version_of_second.clone());
        (members, revocations, list)
    } else {
        (vec![], vec![], vec![])
    };

    // One probe token per (member, relay) (design/mesh.md section 5.2)
    let mut tokens: BTreeMap<(String, String), [u8; 32]> = BTreeMap::new();
    for link in &topo.links {
        for (relay, _) in link.candidates.iter().filter_map(|c| relay_of(c)) {
            for member in &link.peers {
                tokens
                    .entry((member.clone(), relay.to_owned()))
                    .or_insert_with(random_token);
            }
        }
    }
    // Relays with a TLS entry: self-signed certificate, with the fingerprint delivered along with
    // the candidate; behind a reverse proxy, the relay's domain instead. nett-relay has a
    // certificate either way, as the nett service creates one (design/mesh.md section 5.3)
    let mut fingerprints: BTreeMap<String, CertFingerprint> = BTreeMap::new();
    let mut proxied: BTreeSet<String> = BTreeSet::new();
    let mut tls_relays: BTreeSet<String> = BTreeSet::new();
    let mut quic_entries: BTreeSet<String> = BTreeSet::new();
    for (relay, over) in topo
        .links
        .iter()
        .flat_map(|l| &l.candidates)
        .filter_map(|c| relay_of(c))
        .filter(|(_, over)| over.needs_cert())
    {
        if over.tls() {
            tls_relays.insert(relay.to_owned());
        }
        if over == Over::Proxy {
            proxied.insert(relay.to_owned());
        }
        if over == Over::Quic {
            quic_entries.insert(relay.to_owned());
        }
        if fingerprints.contains_key(relay) {
            continue;
        }
        let node = nodes
            .iter()
            .find(|n| n.name == relay)
            .context("relay node")?;
        let cert = nett_relay::cert::RelayCert::load_or_create(&relay_cert_dir(node))
            .context("the relay's certificate")?;
        fingerprints.insert(relay.to_owned(), cert.fingerprint());
    }
    // A relay is either behind the reverse proxy or serves TLS itself (ADR 0011)
    for (relay, over) in topo
        .links
        .iter()
        .flat_map(|l| &l.candidates)
        .filter_map(|c| relay_of(c))
    {
        ensure!(
            over != Over::Tls || !proxied.contains(relay),
            "relay `{relay}` has both `relay-tls:` and `relay-proxy:` candidates"
        );
    }
    // Relays with an obfuscated port: one key each, shared by its members (design/obfuscation.md
    // section 4)
    let obfs_keys: BTreeMap<String, [u8; 32]> = topo
        .links
        .iter()
        .flat_map(|l| &l.candidates)
        .filter_map(|c| relay_of(c))
        .filter(|(_, over)| *over == Over::Obfs)
        .map(|(relay, _)| (relay.to_owned(), random_token()))
        .collect();
    // Nodes that offer their own obfuscated port: one key each (design/obfuscation.md section 4)
    let machine_keys: BTreeMap<String, [u8; 32]> = topo
        .nodes
        .iter()
        .filter(|n| n.obfs)
        .map(|n| (n.name.clone(), random_token()))
        .collect();
    let machine_port = |name: &str| {
        machine_keys.get(name).map(|key| ObfsPortDoc {
            port: MACHINE_OBFS_PORT,
            key: ObfsSecret(*key),
            padding: OBFS_PADDING,
        })
    };
    let entries = RelayEntries {
        tls: tls_relays
            .iter()
            .map(|relay| (relay.clone(), proxied.contains(relay)))
            .collect(),
        quic: quic_entries,
    };
    let relays = relay_docs(
        topo,
        addresses,
        &nodes,
        &tokens,
        &entries,
        &obfs_keys,
        &machine_port,
    )?;

    let access_rules = signer.access_rules(topo, &nodes, &edges)?;
    let names: BTreeMap<NodeId, NodeName> = nodes
        .iter()
        .map(|n| Ok((n.node_id.clone(), n.name.parse()?)))
        .collect::<anyhow::Result<_>>()?;
    // Aliases (design/site.md section 4.2): `<node>-host` for every node; for a node's service,
    // `<node>-svc`, and `<node>-hidden` for the address after it, which no route covers, as a Hub
    // could deliver: no member resolves that one
    let mut aliases = BTreeMap::new();
    for (node, generated) in topo.nodes.iter().zip(&nodes) {
        aliases.insert(
            format!("{}-host", node.name).parse()?,
            AliasTarget::Node(generated.node_id.clone()),
        );
        if let Some(s) = &node.service {
            aliases.insert(
                format!("{}-svc", node.name).parse()?,
                AliasTarget::Address(s.address.into()),
            );
            let beside = Ipv4Addr::from(u32::from(s.address) + 1);
            aliases.insert(
                format!("{}-hidden", node.name).parse()?,
                AliasTarget::Address(beside.into()),
            );
        }
    }
    let mut first_desired = None;
    for (i, node) in topo.nodes.iter().enumerate() {
        let mut members: Vec<AdmissionMaterial> = materials.values().cloned().collect();
        let mut node_revocations = vec![];
        if i == 0 {
            members.extend(extra_members.iter().cloned());
            node_revocations = revocations.clone();
        }
        let mut paths: Vec<PathDoc> = topo
            .links
            .iter()
            .filter_map(|link| {
                let other = if link.peers[0] == node.name {
                    &link.peers[1]
                } else if link.peers[1] == node.name {
                    &link.peers[0]
                } else {
                    return None;
                };
                let peer = nodes.iter().find(|n| &n.name == other)?;
                let candidates = link
                    .candidates
                    .iter()
                    .filter_map(|c| match relay_of(c) {
                        // Via relay: the relay port is on the relay node's public address
                        Some((relay, Over::Udp)) => Some(Candidate::Relay {
                            relay: nodes.iter().find(|n| n.name == relay)?.node_id.clone(),
                            endpoint: SocketAddr::new(
                                addresses.public_ipv4(relay)?.into(),
                                RELAY_PORT,
                            ),
                            token: ProbeToken(tokens[&(node.name.clone(), relay.to_owned())]),
                        }),
                        // TLS transport via relay: TLS entry and certificate fingerprint; the token
                        // is the same as for the UDP relay
                        // Obfuscated UDP via relay: its port, key and the site's padding
                        Some((relay, Over::Obfs)) => Some(Candidate::RelayObfs {
                            relay: nodes.iter().find(|n| n.name == relay)?.node_id.clone(),
                            address: SocketAddr::new(
                                addresses.public_ipv4(relay)?.into(),
                                RELAY_OBFS_PORT,
                            ),
                            key: ObfsSecret(*obfs_keys.get(relay)?),
                            padding: OBFS_PADDING,
                            token: ProbeToken(tokens[&(node.name.clone(), relay.to_owned())]),
                        }),
                        Some((relay, Over::Quic)) => Some(Candidate::RelayQuic {
                            relay: nodes.iter().find(|n| n.name == relay)?.node_id.clone(),
                            address: SocketAddr::new(
                                addresses.public_ipv4(relay)?.into(),
                                RELAY_QUIC_PORT,
                            ),
                            fingerprint: *fingerprints.get(relay)?,
                            token: ProbeToken(tokens[&(node.name.clone(), relay.to_owned())]),
                        }),
                        Some((relay, Over::Tls)) => Some(Candidate::RelayTls {
                            relay: nodes.iter().find(|n| n.name == relay)?.node_id.clone(),
                            address: SocketAddr::new(
                                addresses.public_ipv4(relay)?.into(),
                                RELAY_TLS_PORT,
                            ),
                            fingerprint: Some(*fingerprints.get(relay)?),
                            domain: None,
                            token: ProbeToken(tokens[&(node.name.clone(), relay.to_owned())]),
                        }),
                        // TLS transport through the reverse proxy on the relay's machine: the same
                        // port, checked by the relay's domain
                        Some((relay, Over::Proxy)) => Some(Candidate::RelayTls {
                            relay: nodes.iter().find(|n| n.name == relay)?.node_id.clone(),
                            address: SocketAddr::new(
                                addresses.public_ipv4(relay)?.into(),
                                RELAY_TLS_PORT,
                            ),
                            fingerprint: None,
                            domain: Some(relay_domain(relay).ok()?),
                            token: ProbeToken(tokens[&(node.name.clone(), relay.to_owned())]),
                        }),
                        None if c == "punch" => Some(Candidate::Punch),
                        // The peer's own obfuscated port, at its public address
                        None if c == "direct-obfs" => {
                            let port = machine_port(other)?;
                            Some(Candidate::DirectObfs {
                                endpoint: SocketAddr::new(
                                    addresses.public_ipv4(other)?.into(),
                                    port.port,
                                ),
                                key: port.key,
                                padding: port.padding,
                            })
                        }
                        // Direct candidate: when the peer is on the "public network" it is its
                        // public address; `direct6` is its IPv6 address. Only points to public
                        // nodes: the port of a dial-only node is assigned by the system, and it
                        // connects in by itself
                        None if c == "direct6" => {
                            let public = topo.node(other)?.reachability == Reachability::Public;
                            public.then_some(Candidate::Direct {
                                endpoint: SocketAddr::new(
                                    addresses.ipv6(other)?.into(),
                                    LISTEN_PORT,
                                ),
                            })
                        }
                        None => Some(Candidate::Direct {
                            endpoint: SocketAddr::new(
                                addresses.public_ipv4(other)?.into(),
                                LISTEN_PORT,
                            ),
                        }),
                    })
                    .collect();
                Some(PathDoc {
                    peer: peer.node_id.clone(),
                    peer_reachability: topo.node(other)?.reachability,
                    candidates,
                    choice: None,
                })
            })
            .collect();
        if i == 0 {
            // A member is a peer only with a connection: each negative gets one, so only admission
            // verification keeps it off the data plane. Its address is unused
            // (documentation-reserved, outside the lab's networks)
            for id in negative_list.iter().map(|n| n.node_id.clone()) {
                if !paths.iter().any(|p| p.peer == id) {
                    paths.push(PathDoc {
                        peer: id,
                        peer_reachability: Reachability::Public,
                        candidates: vec![Candidate::Direct {
                            endpoint: SocketAddr::new(
                                Ipv4Addr::new(203, 0, 113, 1).into(),
                                LISTEN_PORT,
                            ),
                        }],
                        choice: None,
                    });
                }
            }
        }
        let doc = DesiredMeshDoc {
            node_id: nodes[i].node_id.clone(),
            reachability: node.reachability,
            // Same as the site tool: public nodes use a fixed port, dial-only nodes are assigned by
            // the system (design/mesh.md section 5.4)
            listen_port: (node.reachability == Reachability::Public).then_some(LISTEN_PORT),
            prefixes: MeshPrefixes {
                ipv4: topo.mesh.ipv4,
                ipv6: topo.mesh.ipv6,
            },
            trust_anchors: anchors.clone(),
            trust_update: None,
            trust_handovers: vec![],
            members,
            revocations: node_revocations,
            paths,
            access_rules: access_rules.clone(),
            advertised_routes: routes.clone(),
            devices: vec![],
            device_relays: vec![],
            names: names.clone(),
            aliases: aliases.clone(),
            relay: relays.get(&node.name).cloned(),
            obfs: machine_port(&node.name),
        };
        write_json(&nodes[i].dir.join(nett_mesh::config::DESIRED_FILE), &doc)?;
        if i == 0 {
            first_desired = Some(doc);
        }
    }
    write_json(&out.join("nodes.json"), &nodes)?;
    write_json(&out.join("negatives.json"), &negative_list)?;
    Ok(Generated {
        nodes,
        negatives: negative_list,
        first_desired: first_desired.context("topology has no nodes")?,
        materials,
        lower_version_of_second,
    })
}

/// Negative cases: one half of the signature wrong, the other half wrong, unknown trust anchor,
/// missing admission proof, admission proof that does not match the mesh public key, node ID that has
/// been revoked. Each negative case is a
/// member that exists only in the desired state, using a later address in the mesh prefixes.
fn negative_examples(
    topo: &Topology,
    signer: &Signer<'_>,
) -> anyhow::Result<(Vec<AdmissionMaterial>, Vec<Revocation>, Vec<Negative>)> {
    let mut members = Vec::new();
    let mut list = Vec::new();
    let mut revocations = Vec::new();
    let cases = [
        "bad-ecdsa-half",
        "bad-slh-dsa-half",
        "unknown-anchor",
        "missing-proof",
        "proof-mismatch",
        "revoked",
    ];
    for (k, case) in cases.iter().enumerate() {
        let index = 200 + u8::try_from(k).context("case index")?;
        let node_id = lab_node_id(u32::from(index));
        let enrollment = EnrollmentKeyPair::generate(KeyKind::Hybrid)?;
        let mesh_key = X25519PublicKey::from_bytes([index; 32]);
        let keys = Keys::InProof(mesh_key, &enrollment);
        let p = policy(
            node_id.clone(),
            1,
            mesh_addresses(topo, index)?,
            &[],
            None,
            &[],
            keys,
        );
        let mut material = signer.material(&p, keys)?;
        match *case {
            half @ ("bad-ecdsa-half" | "bad-slh-dsa-half") => {
                if let nett_trust::signed::PayloadSignature::Recovery { signature } =
                    &mut material.policy.signature
                {
                    // The P-384 signature comes first, 96 bytes (design/auth.md section 10.5)
                    signature[if half == "bad-ecdsa-half" { 10 } else { 1000 }] ^= 0x01;
                }
            }
            "unknown-anchor" => {
                let stranger = RecoveryKeyPair::generate()?;
                material.policy = stranger.sign(material.policy.payload.clone())?;
            }
            "missing-proof" => material.proof = None,
            "proof-mismatch" => {
                // After the admission proof is signed, swap the mesh public key in it
                let original = mesh_key.to_string();
                let replaced = X25519PublicKey::from_bytes([index ^ 0xff; 32]).to_string();
                let proof = material.proof.as_mut().context("a proof")?;
                let text = String::from_utf8(proof.payload.clone()).context("proof utf-8")?;
                proof.payload = text.replace(&original, &replaced).into_bytes();
            }
            "revoked" => revocations.push(Revocation::Node {
                node_id: node_id.clone(),
            }),
            _ => unreachable!("listed above"),
        }
        members.push(material);
        list.push(Negative {
            case: (*case).to_owned(),
            node_id,
        });
    }
    Ok((members, revocations, list))
}

fn random_token() -> [u8; 32] {
    let mut token = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut token)
        .expect("the system random source works");
    token
}

/// Relays with a TLS and/or QUIC entry in `nett-relay`.
struct RelayEntries {
    /// Relays with a TLS entry, and whether each sits behind a reverse proxy.
    tls: BTreeMap<String, bool>,
    /// Relays with a QUIC entry.
    quic: BTreeSet<String>,
}

/// The relay section of each relay node's desired state (design/mesh.md section 5.2), as the site
/// composes it: the connections through it, the address of the `public` end, and each member's
/// token; the TLS port when it serves TLS, and behind a reverse proxy the address nett-relay listens
/// on for it; the QUIC port when it serves QUIC; the obfuscated port when it offers one. The relay
/// runs in the node's nett daemon (ADR 0032).
fn relay_docs(
    topo: &Topology,
    addresses: &dyn Addresses,
    nodes: &[LabNode],
    tokens: &BTreeMap<(String, String), [u8; 32]>,
    entries: &RelayEntries,
    obfs_keys: &BTreeMap<String, [u8; 32]>,
    machine_port: &dyn Fn(&str) -> Option<ObfsPortDoc>,
) -> anyhow::Result<BTreeMap<String, RelayDoc>> {
    let id_of = |name: &str| {
        nodes
            .iter()
            .find(|n| n.name == name)
            .map(|n| n.node_id.clone())
            .with_context(|| format!("node {name}"))
    };
    let mut docs = BTreeMap::new();
    for relay in topo
        .nodes
        .iter()
        .filter(|n| n.roles.iter().any(|r| r == "relay"))
    {
        let mut members: Vec<RelayMemberDoc> = Vec::new();
        let mut links = Vec::new();
        for link in topo.links.iter().filter(|l| {
            l.candidates
                .iter()
                .any(|c| relay_of(c).is_some_and(|(r, _)| r == relay.name))
        }) {
            for member in &link.peers {
                let node = id_of(member)?;
                if members.iter().any(|m| m.node == node) {
                    continue;
                }
                members.push(RelayMemberDoc {
                    node,
                    address: addresses
                        .public_ipv4(member)
                        .map(|ip| SocketAddr::new(ip.into(), LISTEN_PORT)),
                    token: ProbeToken(tokens[&(member.clone(), relay.name.clone())]),
                    // A relay with an obfuscated port reaches a member's own one
                    obfs: machine_port(member).filter(|_| obfs_keys.contains_key(&relay.name)),
                });
            }
            links.push([id_of(&link.peers[0])?, id_of(&link.peers[1])?]);
        }
        docs.insert(
            relay.name.clone(),
            RelayDoc {
                port: RELAY_PORT,
                tls_port: entries
                    .tls
                    .contains_key(&relay.name)
                    .then_some(RELAY_TLS_PORT),
                proxied: (entries.tls.get(&relay.name) == Some(&true))
                    .then(|| nodes.iter().find(|n| n.name == relay.name))
                    .flatten()
                    .map(|n| SocketAddr::new(n.mesh_ipv4.into(), DEFAULT_RELAY_PROXIED_PORT)),
                quic_port: entries
                    .quic
                    .contains(&relay.name)
                    .then_some(RELAY_QUIC_PORT),
                members,
                links,
                devices: vec![],
                obfs: obfs_keys.get(&relay.name).map(|key| ObfsPortDoc {
                    port: RELAY_OBFS_PORT,
                    key: ObfsSecret(*key),
                    padding: OBFS_PADDING,
                }),
            },
        );
    }
    Ok(docs)
}

/// The directory of a relay node's TLS certificate, as the nett service creates it in
/// `/etc/nett/relay` (design/mesh.md section 5.3).
pub fn relay_cert_dir(node: &LabNode) -> PathBuf {
    node.dir.join("relay")
}

/// The domain a relay behind a reverse proxy is reached by: a name under `example.com`, which the
/// members dial by the relay's address and check against the lab's test CA.
pub fn relay_domain(relay: &str) -> anyhow::Result<DomainName> {
    format!("{relay}.example.com")
        .parse()
        .with_context(|| format!("a domain for relay `{relay}`"))
}

const TLS_CERT: &str = "tls-cert.pem";
const TLS_KEY: &str = "tls-key.pem";

/// Lifetime of certificates generated for one lab run, including proxy CAs and leaves.
pub(crate) const CERT_DAYS: &str = "7";

/// Generate an IP certificate for an isolated lab service.
pub(crate) fn ip_certificate(
    ip: Ipv4Addr,
    name: &str,
    cert: &Path,
    key: &Path,
) -> anyhow::Result<()> {
    cmd::run(
        "openssl",
        [
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            CERT_DAYS,
            "-subj",
            &format!("/CN={name}"),
            "-addext",
            &format!("subjectAltName=IP:{ip}"),
            "-keyout",
            &key.to_string_lossy(),
            "-out",
            &cert.to_string_lossy(),
        ],
    )?;
    Ok(())
}

/// A self-signed certificate for the Hub in lab runs, for `ip`. Returns the SHA-256 of the DER of
/// the leaf certificate.
pub(crate) fn self_signed(ip: Ipv4Addr, dir: &Path) -> anyhow::Result<CertFingerprint> {
    let (cert, key) = (dir.join(TLS_CERT), dir.join(TLS_KEY));
    ip_certificate(ip, "nett-lab-relay", &cert, &key)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting {}", key.display()))?;
    let pem =
        std::fs::read_to_string(&cert).with_context(|| format!("reading {}", cert.display()))?;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()
        .context("certificate PEM is not base64")?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &der);
    let mut fp = [0u8; 32];
    fp.copy_from_slice(digest.as_ref());
    Ok(CertFingerprint(fp))
}

/// Public key text used by the WireGuard tools (standard base64).
pub fn wg_text(key: &X25519PublicKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(key.as_bytes())
}

/// Reads a WireGuard public key text back from a file (to check the output of `wg show`).
pub fn key_from_wg_text(text: &str) -> anyhow::Result<X25519PublicKey> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .context("not a base64 WireGuard key")?;
    let bytes: [u8; 32] = bytes.try_into().ok().context("key length")?;
    Ok(X25519PublicKey::from_bytes(bytes))
}

/// Lab B (design/prototype.md section 5.2): generates each node's configuration from the real
/// addresses written in the topology and distributes it to the respective machines to run. Every
/// node needs an SSH host name, and `public` nodes need a public address; the relay's TLS entry is
/// not generated here (the certificate path in the configuration is a path on the local machine).
pub fn generate_remote(topo: &Topology, out: &Path) -> anyhow::Result<Generated> {
    for node in &topo.nodes {
        ensure!(
            node.ssh.is_some() && node.behind.is_none(),
            "node `{}` needs `ssh` and no `behind` in a real-machine topology",
            node.name
        );
        ensure!(
            node.reachability != nett_mesh::config::Reachability::Public
                || node.ipv4.is_some()
                || node.ipv6.is_some(),
            "public node `{}` needs `ipv4` or `ipv6`",
            node.name
        );
    }
    ensure!(
        topo.links
            .iter()
            .flat_map(|l| &l.candidates)
            .all(|c| !relay_of(c).is_some_and(|(_, over)| over.needs_cert())),
        "real-machine topologies do not support `relay-tls:`, `relay-quic:` or `relay-proxy:` candidates yet"
    );
    generate(topo, topo, out, false)
}
