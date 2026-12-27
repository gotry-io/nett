//! Inputs shared by the local signer and the Hub's enrollment verifier.
//! Field order and the omission of an empty serve list are part of the stored digest.

use nett_trust::admission::Member;
use nett_trust::encoding::Sha256Digest;
use nett_trust::keys::X25519PublicKey;
use nett_trust::payload::{EdgeSources, MeshAddresses, Role, ServedPort};
use serde::Serialize;

use crate::SiteError;

/// Inputs that generate the node policy, and the admission proof beside it when it has one; when
/// their hash is unchanged, the existing signature is reused.
#[derive(Serialize)]
pub(super) struct PolicyInput {
    pub(super) mesh_key: X25519PublicKey,
    pub(super) identity_key: X25519PublicKey,
    pub(super) roles: Vec<Role>,
    pub(super) edge_sources: Option<EdgeSources>,
    pub(super) mesh: MeshAddresses,
    pub(super) edge: Option<MeshAddresses>,
    /// Left out when empty: a machine that serves nothing hashes the same inputs as a site signed
    /// without the field, and keeps its signature
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) serve: Vec<ServedPort>,
}

pub(super) fn hash_of(value: &impl Serialize) -> Result<Sha256Digest, SiteError> {
    let json = serde_json::to_string(value).map_err(|e| SiteError::invalid(e.to_string()))?;
    Ok(Sha256Digest::of(json.as_bytes()))
}

/// Hash of the node policy inputs after a machine that joined through the Hub delivers its
/// admission proof: uses the same kind of inputs as machines signed by the signing tool itself,
/// with content taken from the verified admission material. Afterwards, when the site has no
/// changes, this material is reused.
pub(super) fn enrolled_input(member: &Member) -> Result<Sha256Digest, SiteError> {
    hash_of(&PolicyInput {
        mesh_key: member.mesh_public_key,
        identity_key: member.identity_public_key,
        roles: member.roles.clone(),
        edge_sources: member.edge.as_ref().map(|e| EdgeSources {
            containers: e.containers.clone(),
        }),
        mesh: member.addresses,
        edge: member.edge.as_ref().map(|e| e.addresses),
        serve: member.serve.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_without_served_ports_keeps_its_stored_input_digest() {
        let input = PolicyInput {
            mesh_key: X25519PublicKey::from_bytes([1; 32]),
            identity_key: X25519PublicKey::from_bytes([2; 32]),
            roles: vec![],
            edge_sources: None,
            mesh: MeshAddresses {
                ipv4: "10.0.0.1".parse().expect("IPv4"),
                ipv6: "fd00::1".parse().expect("IPv6"),
            },
            edge: None,
            serve: vec![],
        };
        assert_eq!(
            hash_of(&input).expect("digest").to_string(),
            "sha256:fb3e4a721dd7195f54c501478edb67211d0c67b91772a4a987b186c1b1f58ae3"
        );
    }
}
