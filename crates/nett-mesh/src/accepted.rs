//! What this machine has accepted (design/auth.md section 2), read from its trust store alone: the
//! signed artifacts are verified again by the code that applies them, against the trust anchors the
//! machine holds, so the answer depends on neither the Hub nor the running daemon.

use std::collections::BTreeMap;
use std::path::Path;

use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_trust::anchors::TrustAnchorsDoc;

use crate::access::AccessRules;
use crate::config::DesiredMesh;
use crate::devices::Devices;
use crate::event::{Event, VecSink};
use crate::members::{MemberSet, OwnPolicy};
use crate::routes::Routes;

/// The signed artifacts this machine would apply from its trust store on its own.
#[derive(Debug)]
pub struct Accepted {
    pub node_id: NodeId,
    pub anchors: TrustAnchorsDoc,
    /// The admitted members and the revocations.
    pub members: MemberSet,
    pub access: AccessRules,
    pub routes: Routes,
    pub devices: Devices,
    /// Not signed: what the Hub calls the members.
    pub names: BTreeMap<NodeId, NodeName>,
    /// What the saved state holds and this machine does not accept, and why.
    pub rejected: Vec<String>,
}

/// Reads the trust store in `dir` without changing it; `None` when this machine has accepted nothing
/// yet.
pub fn read(dir: &Path) -> Result<Option<Accepted>, String> {
    let Some((saved, doc)) = crate::store::read(dir)? else {
        return Ok(None);
    };
    if doc.node_id != saved.node_id {
        return Err(format!(
            "the saved state is for {}, this node is {}",
            doc.node_id, saved.node_id
        ));
    }
    if doc.trust_anchors != saved.trust_anchors {
        return Err(format!(
            "the saved state names trust anchors version {}, this node holds version {}",
            doc.trust_anchors.version, saved.trust_anchors.version
        ));
    }
    let desired = DesiredMesh::from_doc(doc).map_err(|e| format!("the saved state: {e}"))?;
    let mut events = VecSink::default();
    let mut members = MemberSet::default();
    members.restore(&saved.revoked, &saved.revoked_credentials, &saved.members);
    // Accepted already: the expiry of an approval counts only when it is first accepted
    let own = OwnPolicy {
        node_id: &saved.node_id,
        now: None,
    };
    members.apply(&desired, &own, &mut events);
    let mut routes = Routes::default();
    routes.restore(&saved.routes);
    routes.apply(&desired, members.members(), &mut events);
    let mut devices = Devices::default();
    devices.apply(
        &desired,
        members.members(),
        members.revocations(),
        &mut events,
    );
    let mut access = AccessRules::default();
    access.restore(saved.access_rules);
    access.apply(&desired, &mut events);
    let rejected = events.0.iter().filter_map(refusal).collect();
    Ok(Some(Accepted {
        node_id: saved.node_id,
        anchors: saved.trust_anchors,
        members,
        access,
        routes,
        devices,
        names: desired.names,
        rejected,
    }))
}

fn refusal(event: &Event) -> Option<String> {
    let of = |what: &str, id: Option<String>, reason: &str| match id {
        Some(id) => format!("{what} {id}: {reason}"),
        None => format!("{what}: {reason}"),
    };
    match event {
        Event::MemberRejected { node_id, reason } => Some(of(
            "member",
            node_id.as_ref().map(NodeId::to_string),
            reason,
        )),
        Event::RoutesRejected { node_id, reason } => Some(of(
            "advertised routes of",
            node_id.as_ref().map(NodeId::to_string),
            reason,
        )),
        Event::DeviceRejected {
            credential_id,
            reason,
        } => Some(of(
            "device credential",
            credential_id.as_ref().map(ToString::to_string),
            reason,
        )),
        // The reason names the rule set
        Event::AccessRulesRejected { reason } => Some(reason.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DesiredMeshDoc;
    use crate::engine::Engine;
    use crate::key::PrivateKey;
    use crate::store::{ACCEPTED_FILE, DirBackend, TrustStore};
    use crate::testutil::{FakeDataPlane, Mesh, allow, mesh_key, node_id, validated};
    use nett_trust::revocation::Revocation;
    use nett_trust::signed::Signer;

    /// Lets a daemon accept `docs` one after another, with its trust store in `dir`.
    fn accept(dir: &Path, docs: Vec<DesiredMeshDoc>) {
        let store = TrustStore::open(Box::new(DirBackend::new(dir.to_path_buf())));
        let mut engine = Engine::new(
            node_id(1),
            PrivateKey::generate().expect("key"),
            FakeDataPlane::new(mesh_key(1)),
        )
        .with_trust_store(store);
        for doc in docs {
            engine
                .apply(&validated(doc), &mut VecSink::default())
                .expect("accepted");
        }
    }

    fn state(mesh: &Mesh, rules: u64) -> DesiredMeshDoc {
        let mut doc = mesh.desired(
            1,
            vec![
                mesh.material(1, 1),
                mesh.router_material(2, 1),
                mesh.material(3, 1),
            ],
        );
        doc.access_rules =
            Some(mesh.sign(&mesh.rules_doc(rules, vec![allow("100.80.0.2/32", "100.80.0.1/32")])));
        doc.advertised_routes = vec![mesh.sign(&mesh.routes_doc(2, 4, &["192.0.2.10/32"]))];
        doc.devices = vec![mesh.linked_device(9, 2)];
        doc
    }

    #[test]
    fn lists_what_the_daemon_accepted() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().join("state");
        assert!(read(&dir).expect("readable").is_none());
        let mesh = Mesh::new(&[1, 2, 3]);
        let mut doc = state(&mesh, 7);
        doc.revocations = vec![Revocation::Node {
            node_id: node_id(3),
        }];
        accept(&dir, vec![doc]);

        let a = read(&dir).expect("readable").expect("accepted something");
        assert_eq!(a.node_id, node_id(1));
        let members: Vec<_> = a.members.members().keys().cloned().collect();
        assert_eq!(members, [node_id(1), node_id(2)]);
        assert!(a.members.revoked().contains(&node_id(3)));
        let (rules, signer) = a.access.in_effect().expect("rules");
        assert_eq!((rules.version, rules.rules.len()), (7, 1));
        assert_eq!(signer, a.routes.signer(&node_id(2)).expect("routes"));
        assert!(matches!(
            signer,
            Signer::Passkey(_) | Signer::RecoveryKey(_)
        ));
        assert_eq!(a.routes.version(&node_id(2)), Some(4));
        assert_eq!(a.devices.all().count(), 1);
        // The removed machine is still in the state this machine was given
        assert!(
            a.rejected.iter().any(|r| r.contains("revoked")),
            "{:?}",
            a.rejected
        );
    }

    /// The listing verifies for itself: a saved state someone rewrote does not show as accepted what
    /// this machine would refuse
    #[test]
    fn a_rewritten_state_is_not_shown_as_accepted() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().join("state");
        let mesh = Mesh::new(&[1, 2, 3]);
        accept(&dir, vec![state(&mesh, 6), state(&mesh, 7)]);

        // An older rule set, signed once
        let older = serde_json::to_vec(&state(&mesh, 6)).expect("json");
        std::fs::write(dir.join(ACCEPTED_FILE), older).expect("write");
        let a = read(&dir).expect("readable").expect("accepted something");
        assert!(a.access.in_effect().is_none());
        assert!(
            a.rejected.iter().any(|r| r.contains("older")),
            "{:?}",
            a.rejected
        );

        // A rule set nobody signed
        let mut forged = state(&mesh, 8);
        let rules = forged.access_rules.as_mut().expect("rules");
        rules.payload = state(&mesh, 9).access_rules.expect("rules").payload;
        std::fs::write(
            dir.join(ACCEPTED_FILE),
            serde_json::to_vec(&forged).expect("json"),
        )
        .expect("write");
        let a = read(&dir).expect("readable").expect("accepted something");
        assert!(a.access.in_effect().is_none());
        assert!(
            a.rejected.iter().any(|r| r.contains("signature")),
            "{:?}",
            a.rejected
        );
    }

    /// Reading changes nothing, also when the store is damaged
    #[test]
    fn reading_leaves_a_damaged_store_in_place() {
        let tmp = tempfile::tempdir().expect("temp dir");
        std::fs::write(tmp.path().join(crate::store::TRUST_FILE), b"{not json").expect("write");
        assert!(read(tmp.path()).is_err());
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, [crate::store::TRUST_FILE]);
    }
}
