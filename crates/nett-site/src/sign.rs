//! Signing (design/site.md section 7): an artifact whose content changed gets its version
//! incremented and is re-signed; an unchanged one keeps its signature; a modifying command also
//! re-signs, with a new version, a member's signed node policy less than 7 days from expiry.
//! Narrowing is also signed with a higher version: nodes reject older versions because versions
//! only increase (design/mesh.md section 4.2), so replaying an old signed artifact cannot restore
//! a narrowed permission.

use nett_core::id::NodeId;
use nett_core::prefix::IpPrefix;
use nett_trust::admission::{AdmissionMaterial, AdmissionProofDoc, AdmissionProofKind};
use nett_trust::anchors::TrustAnchors;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::{EnrollmentPublicKey, KeyKind};
use nett_trust::payload::{
    AccessRule, AccessRuleSet, AdvertisedRoutes, Artifact, DeviceCredential, EdgeSources,
    MeshAddresses, Module, NodeAddresses, NodeKeys, NodePolicy, Payload, PayloadDoc, Role,
    RuleAction, ServedPort,
};
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{EnrollmentKeyPair, PayloadSigner};
use serde::Serialize;

use crate::SiteError;
use crate::policy::{PolicyInput, hash_of};
use crate::state::{Machine, Part, Selector, SignedPolicy, SignedVersion, State};

/// Expiry time of a signed payload: 30 days after generation (design/local-signing.md section 5).
pub const PAYLOAD_VALIDITY_SECS: i64 = 30 * 24 * 3600;
/// A member's signed node policy closer to expiry than this is re-signed with a new version.
pub const RESIGN_BEFORE_SECS: i64 = 7 * 24 * 3600;

/// Node policy inputs of a machine waiting to join through the Hub (design/hub.md section 6): the
/// public key is handed over by the machine when it joins, and the policy carries the enrollment
/// public key.
#[derive(Serialize)]
struct PendingInput {
    enrollment_key: EnrollmentPublicKey,
    roles: Vec<Role>,
    edge_sources: Option<EdgeSources>,
    mesh: MeshAddresses,
    edge: Option<MeshAddresses>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    serve: Vec<ServedPort>,
}

/// Signs for a modifying command, which lists what is signed and asks first: the artifacts in the
/// site that changed, and a new version of every member's node policy close to expiry. Machines in
/// `force` get a new version of the node policy even if nothing changed and expiry is not near
/// (`nett site invite`: the copy that had already expired before it was copied over).
pub fn sign(
    state: &mut State,
    key: &(impl PayloadSigner + ?Sized),
    now: Timestamp,
    force: &[NodeId],
) -> Result<(), SiteError> {
    sign_with(state, key, now, force, Some(RESIGN_BEFORE_SECS), &|_| false)
}

/// Signs again, with `key` and a higher version, every artifact that no key in the site's trust
/// anchors signed, as a new list without a signer or with another recovery key needs
/// (design/auth.md section 11.2), together with what a modifying command signs.
pub fn sign_again(
    state: &mut State,
    key: &(impl PayloadSigner + ?Sized),
    now: Timestamp,
) -> Result<(), SiteError> {
    let anchors = TrustAnchors::from_doc(&state.trust_anchors)
        .map_err(|e| SiteError::invalid(format!("the site's trust anchors: {e}")))?;
    let no_longer = |s: &SignedPayload| s.verify(&anchors).is_err();
    sign_with(state, key, now, &[], Some(RESIGN_BEFORE_SECS), &no_longer)
}

/// Signs only the artifacts in the site that changed: what recording the Hub's events needs
/// (design/hub.md section 4), in commands that ask nothing. A node policy close to expiry keeps its
/// signature here: the machine that runs on it checked the expiry when it accepted it, and a new
/// version is for a modifying command to list.
pub fn sign_changed(
    state: &mut State,
    key: &(impl PayloadSigner + ?Sized),
    now: Timestamp,
) -> Result<(), SiteError> {
    sign_with(state, key, now, &[], None, &|_| false)
}

/// `renew_within`: a member's unchanged node policy closer to expiry than this many seconds gets a
/// new version; `None` keeps every unchanged one. `again`: an unchanged artifact whose signature
/// it picks is signed again with a new version.
fn sign_with(
    state: &mut State,
    key: &(impl PayloadSigner + ?Sized),
    now: Timestamp,
    force: &[NodeId],
    renew_within: Option<i64>,
    again: &dyn Fn(&SignedPayload) -> bool,
) -> Result<(), SiteError> {
    if !key.named_in(&state.trust_anchors) {
        return Err(SiteError::invalid(
            "this computer's key is not in the trust anchors of this site",
        ));
    }
    let expires_at = Timestamp::from_unix_seconds(now.unix_seconds() + PAYLOAD_VALIDITY_SECS);
    let kind = state.trust_anchors.kind();
    for m in state.machines.values_mut() {
        if let Some(input) = policy_input(m) {
            let hash = hash_of(&input)?;
            let keep = m.policy.as_ref().is_some_and(|p| {
                p.input == hash
                    // A machine that joined through the Hub brought a proof: with hybrid keys its
                    // policy is signed again to hold the keys itself, and is all the others need
                    && (kind == KeyKind::Earlier || p.material.proof.is_none())
                    && !force.contains(&m.node_id)
                    && !renew_within.is_some_and(|within| expiring(&p.material, now, within))
                    && !again(&p.material.policy)
            });
            if !keep {
                let version = m.policy.as_ref().map_or(1, |p| p.version + 1);
                m.policy = Some(SignedPolicy {
                    version,
                    input: hash,
                    material: sign_node(key, kind, &m.node_id, version, input, expires_at)?,
                });
            }
        } else if let Some(e) = &m.enrollment {
            // Waiting to join: the policy carries the enrollment public key, and the admission
            // proof is signed by the machine when it joins (design/hub.md section 6). It is signed
            // again only when it changes: the token it was signed for lasts 30 minutes, and a new
            // token changes the enrollment key
            let input = PendingInput {
                enrollment_key: e.public_key,
                roles: roles(m),
                edge_sources: m.edge.as_ref().map(|e| EdgeSources {
                    containers: e.containers.clone(),
                }),
                mesh: m.mesh,
                edge: m.edge.as_ref().map(|e| e.addresses),
                serve: m.serve.clone(),
            };
            let hash = hash_of(&input)?;
            let keep = e
                .policy
                .as_ref()
                .is_some_and(|p| p.input == hash && !again(&p.signed));
            if !keep {
                let version = e.policy.as_ref().map_or(1, |p| p.version + 1);
                let signed = key
                    .sign_payload(node_policy_payload(
                        &m.node_id,
                        version,
                        input.roles,
                        input.edge_sources,
                        input.mesh,
                        input.edge,
                        input.serve,
                        None,
                        Some(input.enrollment_key),
                        expires_at,
                    )?)
                    .map_err(SiteError::sign)?;
                if let Some(e) = &mut m.enrollment {
                    e.policy = Some(SignedVersion {
                        version,
                        input: hash,
                        signed,
                    });
                }
            }
        }
        m.routes_signed = sign_routes(
            key,
            &m.node_id,
            &m.routes,
            m.routes_signed.take().filter(|o| !again(&o.signed)),
            &mut m.routes_version,
            expires_at,
        )?;
    }

    // A credential is signed once, when the device is added (design/devices.md section 4), and
    // again only when the key that signed it leaves the trust anchors
    for d in state.devices.values_mut() {
        if d.credential.signed.as_ref().is_none_or(again) {
            let payload = PayloadDoc::EnrollmentPolicy {
                v: 1,
                artifacts: vec![Artifact::DeviceCredential(DeviceCredential {
                    device_id: d.device_id.clone(),
                    credential_id: d.credential.id.clone(),
                    public_key: d.credential.public_key,
                    addresses: d.credential.addresses,
                })],
                expires_at,
            }
            .to_canonical()
            .map_err(SiteError::sign)?;
            d.credential.signed = Some(key.sign_payload(payload).map_err(SiteError::sign)?);
        }
    }

    let rules = expand_rules(state)?;
    let input = hash_of(&rules)?;
    let changed = state
        .access_rules
        .as_ref()
        .is_none_or(|r| r.input != input || again(&r.signed));
    if changed && !(rules.is_empty() && state.access_rules.is_none()) {
        let version = state.access_rules.as_ref().map_or(1, |r| r.version + 1);
        let payload = PayloadDoc::EnrollmentPolicy {
            v: 1,
            artifacts: vec![Artifact::AccessRuleSet(AccessRuleSet { version, rules })],
            expires_at,
        }
        .to_canonical()
        .map_err(SiteError::sign)?;
        state.access_rules = Some(SignedVersion {
            version,
            input,
            signed: key.sign_payload(payload).map_err(SiteError::sign)?,
        });
    }
    Ok(())
}

fn policy_input(m: &Machine) -> Option<PolicyInput> {
    let keys = m.keys?;
    Some(PolicyInput {
        mesh_key: keys.mesh,
        identity_key: keys.identity,
        roles: roles(m),
        edge_sources: m.edge.as_ref().map(|e| EdgeSources {
            containers: e.containers.clone(),
        }),
        mesh: m.mesh,
        edge: m.edge.as_ref().map(|e| e.addresses),
        serve: m.serve.clone(),
    })
}

/// Roles in the node policy: `edge` when there is an Edge, `subnet_router` when there are
/// advertised routes.
fn roles(m: &Machine) -> Vec<Role> {
    m.edge
        .iter()
        .map(|_| Role::Edge)
        .chain((!m.routes.is_empty()).then_some(Role::SubnetRouter))
        .collect()
}

/// Payload of the node policy.
#[allow(clippy::too_many_arguments)]
fn node_policy_payload(
    node_id: &NodeId,
    version: u64,
    roles: Vec<Role>,
    edge_sources: Option<EdgeSources>,
    mesh: MeshAddresses,
    edge: Option<MeshAddresses>,
    serve: Vec<ServedPort>,
    keys: Option<NodeKeys>,
    enrollment_public_key: Option<EnrollmentPublicKey>,
    expires_at: Timestamp,
) -> Result<Vec<u8>, SiteError> {
    PayloadDoc::EnrollmentPolicy {
        v: 1,
        artifacts: vec![Artifact::NodePolicy(NodePolicy {
            node_id: node_id.clone(),
            policy_version: version,
            modules: vec![Module::Mesh],
            roles,
            edge: edge_sources,
            addresses: NodeAddresses { mesh, edge },
            serve,
            keys,
            enrollment_public_key,
        })],
        expires_at,
    }
    .to_canonical()
    .map_err(SiteError::sign)
}

/// Signs the node policy of a machine whose keys the site has. With hybrid keys the policy holds them
/// (ADR 0040); with keys of the earlier kind, which machines of any release read, an enrollment key
/// used only once signs an admission proof of them (design/local-signing.md section 3).
fn sign_node(
    key: &(impl PayloadSigner + ?Sized),
    kind: KeyKind,
    node_id: &NodeId,
    version: u64,
    input: PolicyInput,
    expires_at: Timestamp,
) -> Result<AdmissionMaterial, SiteError> {
    let keys = NodeKeys {
        mesh_public_key: input.mesh_key,
        identity_public_key: input.identity_key,
    };
    let enrollment = match kind {
        KeyKind::Earlier => Some(EnrollmentKeyPair::generate(kind).map_err(SiteError::sign)?),
        KeyKind::Hybrid => None,
    };
    let payload = node_policy_payload(
        node_id,
        version,
        input.roles,
        input.edge_sources,
        input.mesh,
        input.edge,
        input.serve,
        enrollment.is_none().then_some(keys),
        enrollment.as_ref().map(EnrollmentKeyPair::public_key),
        expires_at,
    )?;
    Ok(AdmissionMaterial {
        policy: key.sign_payload(payload).map_err(SiteError::sign)?,
        proof: enrollment
            .map(|enrollment| {
                enrollment.sign_proof(&AdmissionProofDoc {
                    v: 1,
                    kind: AdmissionProofKind::AdmissionProof,
                    node_id: node_id.clone(),
                    identity_public_key: keys.identity_public_key,
                    mesh_public_key: keys.mesh_public_key,
                })
            })
            .transpose()
            .map_err(SiteError::sign)?,
    })
}

/// The signed node policy expires within `within` seconds (or its expiry time cannot be read).
fn expiring(material: &AdmissionMaterial, now: Timestamp, within: i64) -> bool {
    Payload::parse(&material.policy.payload).map_or(true, |p| {
        p.expires_at()
            .is_none_or(|at| at.unix_seconds() < now.unix_seconds() + within)
    })
}

/// Advertised routes: re-signed with a new version when changed; not signed when there are no
/// routes (the node policy drops the `subnet_router` role at the same time, and members invalidate
/// the advertisement that had taken effect).
fn sign_routes(
    key: &(impl PayloadSigner + ?Sized),
    node_id: &NodeId,
    routes: &[IpPrefix],
    old: Option<SignedVersion>,
    last_version: &mut u64,
    expires_at: Timestamp,
) -> Result<Option<SignedVersion>, SiteError> {
    *last_version = (*last_version).max(old.as_ref().map_or(0, |o| o.version));
    if routes.is_empty() {
        return Ok(None);
    }
    let input = hash_of(&routes)?;
    if let Some(old) = old.as_ref().filter(|o| o.input == input) {
        return Ok(Some(old.clone()));
    }
    let version = *last_version + 1;
    *last_version = version;
    let payload = PayloadDoc::EnrollmentPolicy {
        v: 1,
        artifacts: vec![Artifact::AdvertisedRoutes(AdvertisedRoutes {
            node_id: node_id.clone(),
            version,
            routes: routes.to_vec(),
        })],
        expires_at,
    }
    .to_canonical()
    .map_err(SiteError::sign)?;
    Ok(Some(SignedVersion {
        version,
        input,
        signed: key.sign_payload(payload).map_err(SiteError::sign)?,
    }))
}

/// Access rules expanded into prefixes (design/mesh.md section 12), ordered by number: a machine is
/// its mesh address, `<machine>.edge` is its Edge address, `<machine>.routes` is the routes it
/// advertises, and a device is its credential's addresses.
pub fn expand_rules(state: &State) -> Result<Vec<AccessRule>, SiteError> {
    let host =
        |a: MeshAddresses| vec![IpPrefix::host(a.ipv4.into()), IpPrefix::host(a.ipv6.into())];
    let mut rules = Vec::new();
    let prefixes = |s: &Selector| -> Result<Vec<IpPrefix>, SiteError> {
        let (node, part) = match s {
            Selector::Machine(m) => (&m.node, m.part),
            Selector::Device(d) => {
                let (_, device) = state.device_by_id(&d.device).ok_or_else(|| {
                    SiteError::invalid(format!(
                        "a rule names device {}, which is not in the site",
                        d.device
                    ))
                })?;
                return Ok(host(device.credential.addresses));
            }
        };
        let m = state.by_id(node).ok_or_else(|| {
            SiteError::invalid(format!(
                "a rule names node {node}, which is not in the site"
            ))
        })?;
        Ok(match part {
            Part::Mesh => host(m.mesh),
            Part::Edge => host(
                m.edge
                    .as_ref()
                    .ok_or_else(|| SiteError::invalid("a rule names an Edge that does not exist"))?
                    .addresses,
            ),
            Part::Routes => m.routes.clone(),
        })
    };
    for rule in state.rules.values() {
        let mut from = Vec::new();
        for s in &rule.from {
            from.extend(prefixes(s)?);
        }
        let mut to = Vec::new();
        for s in &rule.to {
            to.extend(prefixes(s)?);
        }
        rules.push(AccessRule {
            action: RuleAction::Allow,
            from,
            to,
            ports: rule.ports.clone(),
        });
    }
    Ok(rules)
}
