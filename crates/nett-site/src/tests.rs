use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use nett_core::name::NodeName;
use nett_mesh::config::{Candidate, DesiredMesh, MAX_DESIRED_BYTES, Reachability};
use nett_mesh::event::VecSink;
use nett_mesh::members::{MemberSet, OwnPolicy};
use nett_trust::encoding::Timestamp;
use nett_trust::keys::X25519PublicKey;
use nett_trust::payload::{PortRange, Protocol};
use nett_trust::signing::RecoveryKeyPair;

use crate::changes::describe;
use crate::compose::{connections, desired};
use crate::dir::{SiteDir, new_device_ids, new_node_id};
use crate::ops::{AliasTo, MachineChange, MachineOptions, NewDevice};
use crate::sign::{PAYLOAD_VALIDITY_SECS, RESIGN_BEFORE_SECS, expand_rules, sign};
use crate::state::{NodeKeys, Part, RuleId, State};

/// A directory removed with everything in it when the returned guard is dropped; keep the
/// guard for as long as the path is used.
/// The padding range the tests give a site whose relay offers obfuscated UDP.
const PADDING: nett_mesh::config::ObfsPadding =
    nett_mesh::config::ObfsPadding { min: 16, max: 200 };

fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("nett-site-lib-{name}-"))
        .tempdir()
        .expect("temp dir");
    let dir = tmp.path().join("site");
    (tmp, dir)
}

fn name(s: &str) -> NodeName {
    s.parse().expect("valid name")
}

fn keys(n: u8) -> NodeKeys {
    NodeKeys {
        mesh: X25519PublicKey::from_bytes([n; 32]),
        identity: X25519PublicKey::from_bytes([n ^ 0xff; 32]),
    }
}

fn tcp(port: u16) -> PortRange {
    PortRange {
        protocol: Protocol::Tcp,
        first: port,
        last: port,
    }
}

/// A site: public edge-vps, dial-only mac and nas.
fn site(dir: &Path) -> (SiteDir, State) {
    let recovery = RecoveryKeyPair::generate().expect("recovery key");
    site_of(dir, &recovery)
}

/// The same with a recovery key of the earlier kind, as a release before 0.20 made it.
fn earlier_site(dir: &Path) -> (SiteDir, State) {
    let recovery = RecoveryKeyPair::generate_earlier().expect("recovery key");
    site_of(dir, &recovery)
}

fn site_of(dir: &Path, recovery: &RecoveryKeyPair) -> (SiteDir, State) {
    SiteDir::init_with(dir, "https://nett.invalid", recovery).expect("init");
    let site = SiteDir::open(dir).expect("open");
    let mut state = site.load().expect("load");
    state
        .add(
            name("edge-vps"),
            MachineOptions {
                public: true,
                ipv4: Some("203.0.113.10".parse().expect("ip")),
                keys: Some(keys(1)),
                ..MachineOptions::default()
            },
            new_node_id().expect("id"),
        )
        .expect("add edge-vps");
    for (n, k) in [("mac", 2), ("nas", 3)] {
        state
            .add(
                name(n),
                MachineOptions {
                    keys: Some(keys(k)),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add");
    }
    (site, state)
}

fn recovery(site: &SiteDir, state: &State) -> RecoveryKeyPair {
    site.recovery(&state.trust_anchors)
        .expect("read")
        .expect("the site's recovery key")
}

fn signed(site: &SiteDir, state: &mut State) {
    sign(state, &recovery(site, state), Timestamp::now(), &[]).expect("signed");
}

/// A machine's desired state is accepted by the mesh, and all its members can be verified.
fn admitted(state: &State, n: &str) -> MemberSet {
    let doc = desired(state, &name(n)).expect("composed").expect("signed");
    let desired = DesiredMesh::from_doc(doc).expect("valid");
    let mut members = MemberSet::default();
    let own = OwnPolicy {
        node_id: &desired.node_id,
        now: None,
    };
    let mut events = VecSink::default();
    members.apply(&desired, &own, &mut events);
    assert!(
        !events
            .0
            .iter()
            .any(|e| matches!(e, nett_mesh::event::Event::MemberRejected { .. })),
        "{:?}",
        events.0
    );
    members
}

#[test]
fn the_site_relay_key_stays_out_of_debug_output() {
    let key = crate::state::RelayKey([7; 32]);
    assert_eq!(format!("{key:?}"), "RelayKey(<redacted>)");
}

#[test]
fn initializing_a_site_leaves_existing_directory_entries_alone() {
    for existing in ["recovery.key", "recovery.pk8", "state.json"] {
        let (_tmp, dir) = temp_dir("collision");
        std::fs::create_dir(&dir).expect("site");
        let path = dir.join(existing);
        std::os::unix::fs::symlink("offline", &path).expect("dangling link");
        assert!(SiteDir::init(&dir, "https://nett.invalid").is_err());
        assert_eq!(
            std::fs::read_link(&path).expect("kept"),
            Path::new("offline")
        );
        assert_eq!(std::fs::read_dir(&dir).expect("contents").count(), 1);
    }
}

#[test]
fn a_new_site_is_private() {
    let (_dir_tmp, dir) = temp_dir("init");
    SiteDir::init(&dir, "https://nett.invalid").expect("init");
    let mode = |p: PathBuf| std::fs::metadata(p).expect("exists").permissions().mode() & 0o777;
    assert_eq!(mode(dir.clone()), 0o700);
    assert_eq!(mode(dir.join("recovery.key")), 0o600);
    assert_eq!(mode(dir.join("state.json")), 0o600);
    assert!(SiteDir::init(&dir, "https://nett.invalid").is_err());
    let site = SiteDir::open(&dir).expect("open");
    assert!(
        SiteDir::open(&dir).is_err(),
        "a second command waits for the lock"
    );
    drop(site);
    assert!(SiteDir::open(&dir).is_ok());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn machines_get_admissible_desired_states() {
    let (_dir_tmp, dir) = temp_dir("add");
    let (site, mut state) = site(&dir);
    signed(&site, &mut state);
    site.save(&state).expect("saved");
    assert_eq!(site.load().expect("load"), state);
    for n in ["edge-vps", "mac", "nas"] {
        assert_eq!(admitted(&state, n).members().len(), 3);
    }
    let edge = desired(&state, &name("edge-vps"))
        .expect("ok")
        .expect("signed");
    assert_eq!(edge.listen_port, Some(41820));
    // The public end has no candidate; the dial-only machine connects in
    assert!(edge.paths.iter().all(|p| p.candidates.is_empty()));
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert_eq!(mac.listen_port, None);
    let to_edge = mac
        .paths
        .iter()
        .find(|p| p.peer_reachability == Reachability::Public)
        .expect("mac connects to edge-vps");
    assert_eq!(
        to_edge.candidates,
        [Candidate::Direct {
            endpoint: "203.0.113.10:41820".parse().expect("endpoint")
        }]
    );
    // No rule involves mac and nas: there is no connection between two dial-only machines
    assert_eq!(mac.paths.len(), 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn signatures_stay_until_their_inputs_change() {
    let (_dir_tmp, dir) = temp_dir("keep");
    let (site, mut state) = site(&dir);
    signed(&site, &mut state);
    let before = state.clone();
    signed(&site, &mut state);
    assert_eq!(state, before, "nothing changed, nothing signed again");
    state
        .set_edge(
            &name("edge-vps"),
            Some(vec!["172.17.0.2/32".parse().expect("prefix")]),
        )
        .expect("edge");
    signed(&site, &mut state);
    let version = |s: &State, n: &str| s.machines[&name(n)].policy.as_ref().map(|p| p.version);
    assert_eq!(version(&state, "edge-vps"), Some(2));
    assert_eq!(version(&state, "mac"), Some(1));
    let lines = describe(&before, &state);
    assert!(
        lines.iter().any(|l| l.starts_with("+ edge-vps.edge")),
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rules_expand_to_addresses_and_bring_connections() {
    let (_dir_tmp, dir) = temp_dir("rules");
    let (site, mut state) = site(&dir);
    signed(&site, &mut state);
    let before = state.clone();
    let id = state
        .allow(
            &["mac".into()],
            &["nas".into()],
            vec![tcp(22)],
            Some("ssh".into()),
        )
        .expect("allowed");
    assert_eq!(id, RuleId(1));
    signed(&site, &mut state);
    let rules = expand_rules(&state).expect("expanded");
    assert_eq!(rules.len(), 1);
    assert!(
        rules[0]
            .from
            .iter()
            .any(|p| p.to_string() == "100.88.0.2/32")
    );
    assert!(rules[0].to.iter().any(|p| p.to_string() == "100.88.0.3/32"));
    let (mac, nas) = (&state.machines[&name("mac")], &state.machines[&name("nas")]);
    let pair = if mac.node_id < nas.node_id {
        (mac.node_id.clone(), nas.node_id.clone())
    } else {
        (nas.node_id.clone(), mac.node_id.clone())
    };
    assert!(connections(&state).contains(&pair));
    let doc = desired(&state, &name("mac")).expect("ok").expect("signed");
    let to_nas = doc
        .paths
        .iter()
        .find(|p| p.peer == nas.node_id)
        .expect("path");
    assert_eq!(to_nas.candidates, [Candidate::Punch]);
    let lines = describe(&before, &state);
    assert!(lines.contains(&"Access rules v1:".to_owned()), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("+ r1  mac (100.88.0.2) -> nas (100.88.0.3)  22/tcp  ssh"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("mac - nas  punch only; connects over a LAN, or once a relay is added: nett site relay <machine>"))
    );
    // The same rule is not added a second time; numbers are not reused
    assert!(
        state
            .allow(
                &["mac".into()],
                &["nas".into()],
                vec![tcp(22)],
                Some("ssh".into())
            )
            .is_err()
    );
    state.remove_rule(RuleId(1)).expect("removed");
    let next = state
        .allow(&["mac".into()], &["nas".into()], vec![], None)
        .expect("allowed");
    assert_eq!(next, RuleId(2));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn removing_a_machine_revokes_it_and_cleans_up_its_rules() {
    let (_dir_tmp, dir) = temp_dir("remove");
    let (site, mut state) = site(&dir);
    state
        .allow(
            &["mac".into()],
            &["nas".into(), "edge-vps".into()],
            vec![],
            None,
        )
        .expect("r1");
    state
        .allow(&["edge-vps".into()], &["nas".into()], vec![tcp(80)], None)
        .expect("r2");
    signed(&site, &mut state);
    let nas = state.machines[&name("nas")].node_id.clone();
    let before = state.clone();
    state.remove(&name("nas")).expect("removed");
    signed(&site, &mut state);
    assert_eq!(state.revoked.len(), 1);
    assert_eq!(state.revoked[0].node_id, nas);
    // r1 is left with only mac -> edge-vps; r2 is deleted entirely
    assert_eq!(state.rules.len(), 1);
    assert_eq!(state.rules[&RuleId(1)].to.len(), 1);
    let lines = describe(&before, &state);
    assert!(lines.iter().any(|l| l.starts_with("- nas (")), "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("  ~ r1")), "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("  - r2")), "{lines:?}");
    let doc = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert_eq!(doc.revocations.len(), 1);

    // Adding the same name again: a new node ID and address, without the old rules
    state
        .add(
            name("nas"),
            MachineOptions {
                keys: Some(keys(9)),
                ..MachineOptions::default()
            },
            new_node_id().expect("id"),
        )
        .expect("added again");
    let again = &state.machines[&name("nas")];
    assert_ne!(again.node_id, nas);
    assert_eq!(again.mesh.ipv4.to_string(), "100.88.0.4");
    assert!(state.rules.values().all(|r| {
        r.to.iter()
            .all(|s| s.node().is_some_and(|(n, _)| *n != again.node_id))
    }));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn edge_and_routes_selectors_need_their_part_and_go_with_it() {
    let (_dir_tmp, dir) = temp_dir("parts");
    let (site, mut state) = site(&dir);
    assert!(
        state
            .allow(&["edge-vps.edge".into()], &["mac".into()], vec![], None)
            .is_err()
    );
    assert!(
        state
            .allow(&["edge-vps".into()], &["mac.routes".into()], vec![], None)
            .is_err()
    );
    state
        .set_edge(
            &name("edge-vps"),
            Some(vec!["172.17.0.2/32".parse().expect("prefix")]),
        )
        .expect("edge");
    state
        .set_routes(
            &name("mac"),
            vec!["172.30.0.10/32".parse().expect("prefix")],
        )
        .expect("routes");
    state
        .allow(
            &["edge-vps.edge".into()],
            &["mac.routes".into()],
            vec![tcp(8686)],
            None,
        )
        .expect("allowed");
    signed(&site, &mut state);
    assert_eq!(admitted(&state, "mac").members().len(), 3);
    let doc = desired(&state, &name("nas")).expect("ok").expect("signed");
    assert_eq!(doc.advertised_routes.len(), 1);
    let rules = expand_rules(&state).expect("expanded");
    assert_eq!(rules[0].to[0].to_string(), "172.30.0.10/32");
    // Advertised routes cannot overlap the mesh prefixes or other machines' routes
    assert!(
        state
            .set_routes(&name("nas"), vec!["172.30.0.0/24".parse().expect("prefix")])
            .is_err()
    );
    assert!(
        state
            .set_routes(&name("nas"), vec!["100.88.1.0/24".parse().expect("prefix")])
            .is_err()
    );
    // Remove Edge: the rules referencing it are deleted with it
    let mut s = state.clone();
    s.set_edge(&name("edge-vps"), None).expect("removed");
    assert!(s.rules.is_empty());
    // Remove routes: the same
    let mut s = state.clone();
    s.set_routes(&name("mac"), vec![]).expect("removed");
    assert!(s.rules.is_empty());
    assert!(state.rules.values().all(|r| {
        r.from
            .iter()
            .all(|s| s.node().is_some_and(|(_, p)| p == Part::Edge))
    }));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn policies_close_to_expiry_are_signed_again() {
    let (_dir_tmp, dir) = temp_dir("expiry");
    let (site, mut state) = site(&dir);
    let recovery = recovery(&site, &state);
    let now = Timestamp::now();
    sign(&mut state, &recovery, now, &[]).expect("signed");
    let later =
        Timestamp::from_unix_seconds(now.unix_seconds() + 30 * 24 * 3600 - RESIGN_BEFORE_SECS + 60);
    sign(&mut state, &recovery, later, &[]).expect("signed");
    assert!(
        state
            .machines
            .values()
            .all(|m| m.policy.as_ref().map(|p| p.version) == Some(2))
    );
    // invite: this machine is re-signed even if the time has not come
    let mac = state.machines[&name("mac")].node_id.clone();
    sign(&mut state, &recovery, later, &[mac]).expect("signed");
    assert_eq!(
        state.machines[&name("mac")]
            .policy
            .as_ref()
            .map(|p| p.version),
        Some(3)
    );
    assert_eq!(
        state.machines[&name("nas")]
            .policy
            .as_ref()
            .map(|p| p.version),
        Some(2)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn inconsistent_machines_are_refused() {
    let (_dir_tmp, dir) = temp_dir("check");
    let (_site, mut state) = site(&dir);
    let add = |state: &mut State, n: &str, opts: MachineOptions| {
        state.add(name(n), opts, new_node_id().expect("id"))
    };
    assert!(
        add(&mut state, "mac", MachineOptions::default()).is_err(),
        "duplicate name"
    );
    // A `public` machine may not know its address yet: with a Hub, the Hub learns it; without a
    // Hub, the command requires it to be given
    add(
        &mut state,
        "pub",
        MachineOptions {
            public: true,
            ..MachineOptions::default()
        },
    )
    .expect("a public machine without an address yet");
    assert_eq!(state.unknown_public_addresses(), vec![&name("pub")]);
    assert!(
        add(
            &mut state,
            "dial",
            MachineOptions {
                port: Some(41900),
                ..MachineOptions::default()
            }
        )
        .is_err()
    );
    // Port 41821 is the probe port on the mesh address
    assert!(
        add(
            &mut state,
            "probe",
            MachineOptions {
                public: true,
                ipv4: Some("203.0.113.20".parse().expect("ip")),
                port: Some(41821),
                ..MachineOptions::default()
            }
        )
        .is_err()
    );
    // Two public machines on the same address and port
    assert!(
        add(
            &mut state,
            "twin",
            MachineOptions {
                public: true,
                ipv4: Some("203.0.113.10".parse().expect("ip")),
                ..MachineOptions::default()
            }
        )
        .is_err()
    );
    assert!(
        add(
            &mut state,
            "twin",
            MachineOptions {
                public: true,
                ipv4: Some("203.0.113.10".parse().expect("ip")),
                port: Some(41822),
                ..MachineOptions::default()
            }
        )
        .is_ok()
    );
    // Changed to dial-only: the public address and port are removed together
    state
        .set(
            &name("twin"),
            MachineChange {
                reachability: Some(Reachability::DialOnly),
                ..MachineChange::default()
            },
        )
        .expect("changed");
    assert!(state.machines[&name("twin")].ipv4.is_none());
    assert!("not a key".parse::<NodeKeys>().is_err());
    assert!("r0x".parse::<RuleId>().is_err());
    assert_eq!("r12".parse::<RuleId>().expect("id"), RuleId(12));
    std::fs::remove_dir_all(&dir).ok();
}

/// Advertising again after all advertised routes were removed: the version keeps increasing. The
/// mesh remembers the highest version it has seen and only accepts higher ones
/// (design/mesh.md section 4.2).
#[test]
fn advertised_routes_keep_counting_after_they_are_removed() {
    let (_dir_tmp, dir) = temp_dir("routes-version");
    let (site, mut state) = site(&dir);
    let nas = name("nas");
    let version = |s: &State| {
        s.machine(&nas)
            .expect("nas")
            .routes_signed
            .as_ref()
            .map(|r| r.version)
    };
    state
        .set_routes(&nas, vec!["192.168.1.0/24".parse().expect("prefix")])
        .expect("routes");
    signed(&site, &mut state);
    assert_eq!(version(&state), Some(1));
    state.set_routes(&nas, vec![]).expect("no routes");
    signed(&site, &mut state);
    assert_eq!(version(&state), None);
    state
        .set_routes(&nas, vec!["192.168.2.0/24".parse().expect("prefix")])
        .expect("routes again");
    signed(&site, &mut state);
    assert_eq!(version(&state), Some(2));
}

/// Makes `name` wait to join and returns the enrollment key.
fn awaiting(state: &mut State, n: &str) -> nett_trust::signing::EnrollmentKeyPair {
    let key = nett_trust::signing::EnrollmentKeyPair::generate(state.trust_anchors.kind())
        .expect("enrollment key");
    state
        .await_enrollment(&name(n), key.public_key(), 1_900_000_000)
        .expect("await");
    key
}

/// Admission material signed by a new machine with the enrollment private key from the token
/// (design/hub.md section 6).
fn joined(
    state: &State,
    n: &str,
    key: &nett_trust::signing::EnrollmentKeyPair,
    k: NodeKeys,
) -> nett_trust::admission::AdmissionMaterial {
    let m = state.machine(&name(n)).expect("machine");
    let policy = m
        .enrollment
        .as_ref()
        .and_then(|e| e.policy.as_ref())
        .expect("signed policy");
    nett_trust::admission::AdmissionMaterial {
        policy: policy.signed.clone(),
        proof: Some(
            key.sign_proof(&nett_trust::admission::AdmissionProofDoc {
                v: nett_trust::admission::PROOF_V1,
                kind: nett_trust::admission::AdmissionProofKind::AdmissionProof,
                node_id: m.node_id.clone(),
                identity_public_key: k.identity,
                mesh_public_key: k.mesh,
            })
            .expect("proof"),
        ),
    }
}

/// What a modifying command signs is what it lists (design/site.md section 7). Close to expiry
/// each member's node policy gets a new version and a line; the policy of a machine waiting to
/// join is signed when it changes, since the token it was signed for ended 30 minutes after it was
/// made and a new token brings a new policy
#[test]
fn every_policy_signed_again_before_it_expires_is_listed() {
    let (_dir_tmp, dir) = temp_dir("renewal-listed");
    let (site, mut state) = site(&dir);
    let recovery = recovery(&site, &state);
    state
        .add(
            name("box"),
            MachineOptions::default(),
            new_node_id().expect("id"),
        )
        .expect("add");
    awaiting(&mut state, "box");
    let now = Timestamp::now();
    sign(&mut state, &recovery, now, &[]).expect("signed");
    let before = state.clone();
    let later = Timestamp::from_unix_seconds(
        now.unix_seconds() + PAYLOAD_VALIDITY_SECS - RESIGN_BEFORE_SECS + 60,
    );
    sign(&mut state, &recovery, later, &[]).expect("signed");
    let members = ["edge-vps", "mac", "nas"];
    assert_eq!(
        describe(&before, &state),
        members.map(|m| format!("~ {m}: node policy v1 -> v2, signed again before it expires"))
    );
    // Apart from the policies listed, the site is as it was: nothing is signed without a line
    let mut listed = before.clone();
    for m in members {
        listed.machine_mut(&name(m)).expect("member").policy =
            state.machine(&name(m)).expect("member").policy.clone();
    }
    assert!(state == listed, "something not listed was signed");
}

#[test]
fn a_machine_waiting_to_join_gets_a_policy_with_its_enrollment_key() {
    let (_dir_tmp, dir) = temp_dir("pending");
    let (site, mut state) = site(&dir);
    let recovery = recovery(&site, &state);
    state
        .add(
            name("box"),
            MachineOptions::default(),
            new_node_id().expect("id"),
        )
        .expect("add");
    let first = awaiting(&mut state, "box");
    sign(&mut state, &recovery, Timestamp::now(), &[]).expect("sign");
    let version = |s: &State| {
        s.machine(&name("box"))
            .expect("box")
            .enrollment
            .as_ref()
            .and_then(|e| e.policy.as_ref())
            .map(|p| p.version)
    };
    assert_eq!(version(&state), Some(1));
    // Before joining it is not a member: it has no desired state of its own, and other members do
    // not configure it either
    assert!(desired(&state, &name("box")).expect("compose").is_none());
    let mac = desired(&state, &name("mac"))
        .expect("compose")
        .expect("mac");
    assert_eq!(mac.members.len(), 3);
    // Reused when nothing changed; when Edge changed, re-signed with the same enrollment public
    // key; when the token is replaced, a new key is used
    let unchanged = state.clone();
    sign(&mut state, &recovery, Timestamp::now(), &[]).expect("sign");
    assert_eq!(state, unchanged);
    state
        .set_edge(
            &name("box"),
            Some(vec!["172.30.0.2/32".parse().expect("prefix")]),
        )
        .expect("edge");
    sign(&mut state, &recovery, Timestamp::now(), &[]).expect("sign");
    assert_eq!(version(&state), Some(2));
    let old = state.clone();
    let second = awaiting(&mut state, "box");
    sign(&mut state, &recovery, Timestamp::now(), &[]).expect("sign");
    assert_eq!(version(&state), Some(3));
    assert!(
        describe(&old, &state)
            .iter()
            .any(|l| l.contains("a new token to join"))
    );
    // After the replacement, a proof signed by the old enrollment key is not accepted, and the new
    // one is
    assert!(
        crate::updates::record_enrollment(
            &mut state.clone(),
            &joined(&state, "box", &first, keys(7))
        )
        .is_err()
    );
    let material = joined(&state, "box", &second, keys(7));
    assert_eq!(
        crate::updates::record_enrollment(&mut state, &material).expect("recorded"),
        Some(name("box"))
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_recorded_enrollment_makes_the_machine_a_member_without_signing_again() {
    let (_dir_tmp, dir) = temp_dir("enrolled");
    let (site, mut state) = earlier_site(&dir);
    let recovery = recovery(&site, &state);
    state
        .add(
            name("box"),
            MachineOptions::default(),
            new_node_id().expect("id"),
        )
        .expect("add");
    state
        .allow(&["mac".into()], &["box".into()], vec![tcp(22)], None)
        .expect("allow");
    let key = awaiting(&mut state, "box");
    sign(&mut state, &recovery, Timestamp::now(), &[]).expect("sign");
    let material = joined(&state, "box", &key, keys(7));

    let updates = crate::updates::Updates {
        enrolled: vec![material.clone()],
        ..Default::default()
    };
    // The Hub and the site use the same logic: same result, and nothing changes the second time
    let (mut on_hub, mut on_site) = (state.clone(), state.clone());
    assert_eq!(
        updates.apply(&mut on_hub).expect("hub").joined,
        vec![name("box")]
    );
    updates.apply(&mut on_site).expect("site");
    assert_eq!(on_hub, on_site);
    assert_eq!(
        updates.apply(&mut on_site).expect("again"),
        crate::updates::Applied::default()
    );
    let m = on_site.machine(&name("box")).expect("box").clone();
    assert_eq!(m.keys, Some(keys(7)));
    assert!(m.enrollment.is_none());
    // The signing tool does not need to re-sign: the admission material is the one in the token
    let before = on_site.clone();
    sign(&mut on_site, &recovery, Timestamp::now(), &[]).expect("sign");
    assert_eq!(on_site, before);
    // Members accept it
    let mac = desired(&on_site, &name("mac"))
        .expect("compose")
        .expect("mac");
    let mac = DesiredMesh::from_doc(mac).expect("valid");
    let mut members = MemberSet::default();
    let own = OwnPolicy {
        node_id: &mac.node_id,
        now: None,
    };
    members.apply(&mac, &own, &mut VecSink::default());
    assert!(members.get(&m.node_id).is_some());

    // Material signed by another site, or meant for another node, is not accepted
    let (_other_dir_tmp, other_dir) = temp_dir("enrolled-other");
    let (other_site, mut other) = earlier_site(&other_dir);
    other
        .add(name("box"), MachineOptions::default(), m.node_id.clone())
        .expect("add");
    let other_key = awaiting(&mut other, "box");
    signed(&other_site, &mut other);
    let forged = joined(&other, "box", &other_key, keys(8));
    assert!(crate::updates::record_enrollment(&mut state.clone(), &forged).is_err());
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&other_dir).ok();
}

/// With hybrid keys the policy of a machine that joined takes the keys its proof showed, in the step
/// that records it, which asks nothing: the one policy that step signs (design/site.md section 7)
#[test]
fn recording_an_enrollment_signs_the_machines_keys_and_nothing_else() {
    let (_dir_tmp, dir) = temp_dir("enrolled-hybrid");
    let (site, mut state) = site(&dir);
    state
        .add(
            name("box"),
            MachineOptions::default(),
            new_node_id().expect("id"),
        )
        .expect("add");
    let key = awaiting(&mut state, "box");
    signed(&site, &mut state);
    crate::updates::Updates {
        enrolled: vec![joined(&state, "box", &key, keys(7))],
        ..Default::default()
    }
    .apply(&mut state)
    .expect("recorded");
    let before = state.clone();
    let recovery = recovery(&site, &state);
    // Six days before every policy expires: recording signs none of them for that
    let now = Timestamp::from_unix_seconds(
        Timestamp::now().unix_seconds() + PAYLOAD_VALIDITY_SECS - 6 * 24 * 3600,
    );
    crate::sign::sign_changed(&mut state, &recovery, now).expect("sign");
    for (n, m) in &state.machines {
        let was = before.machines[n].policy.as_ref().expect("signed");
        let is = m.policy.as_ref().expect("signed");
        if *n == name("box") {
            assert!(was.material.proof.is_some());
            assert!(is.material.proof.is_none());
            assert_eq!(is.version, was.version + 1);
        } else {
            assert!(is == was, "{n}");
        }
    }
    let once = state.clone();
    crate::sign::sign_changed(&mut state, &recovery, now).expect("sign");
    assert_eq!(state, once);
}

#[test]
fn learned_addresses_fill_in_for_public_machines_without_one() {
    let (_dir_tmp, dir) = temp_dir("learned");
    let (_site, mut state) = site(&dir);
    state
        .add(
            name("vps"),
            MachineOptions {
                public: true,
                keys: Some(keys(9)),
                ..MachineOptions::default()
            },
            new_node_id().expect("id"),
        )
        .expect("add");
    let vps = state.machine(&name("vps")).expect("vps").clone();
    let mac = state.machine(&name("mac")).expect("mac").clone();
    assert!(crate::compose::candidates(&state, &mac, &vps).is_empty());
    let learned = crate::state::Learned {
        ipv4: Some(crate::state::LearnedIp {
            ip: "198.51.100.7".parse().expect("ip"),
            from: crate::state::AddressSource::Hub,
        }),
        ..crate::state::Learned::default()
    };
    crate::updates::Updates {
        learned: vec![crate::updates::LearnedFor {
            node_id: vps.node_id.clone(),
            learned,
        }],
        ..Default::default()
    }
    .apply(&mut state)
    .expect("applied");
    let vps = state.machine(&name("vps")).expect("vps").clone();
    assert_eq!(
        crate::compose::candidates(&state, &mac, &vps),
        vec![Candidate::Direct {
            endpoint: "198.51.100.7:41820".parse().expect("endpoint")
        }]
    );
    assert!(state.unknown_public_addresses().is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// A dial-only machine whose system assigns a new WireGuard port at every start: what the Hub
/// learns is listed, so that a change fetched from the Hub is never an empty report
#[test]
fn what_the_hub_learns_about_a_machine_is_listed() {
    let (_dir_tmp, dir) = temp_dir("learned-listed");
    let (_site, before) = site(&dir);
    let mut state = before.clone();
    let mac = state.machine(&name("mac")).expect("mac").clone();
    let learned = crate::state::Learned {
        listen_port: Some(60796),
        lan: vec!["192.168.1.6/24".parse().expect("lan")],
        ..crate::state::Learned::default()
    };
    let applied = crate::updates::Updates {
        learned: vec![crate::updates::LearnedFor {
            node_id: mac.node_id.clone(),
            learned,
        }],
        ..Default::default()
    }
    .apply(&mut state)
    .expect("applied");
    assert_eq!(applied.learned, vec![name("mac")]);
    assert_eq!(
        describe(&before, &state),
        vec!["~ mac: learned WireGuard port 60796, LAN 192.168.1.6/24".to_owned()]
    );
    // A public machine's learned address is in its reachability line, and listed once
    let mut public = state.clone();
    let vps = public.machine(&name("edge-vps")).expect("vps").clone();
    crate::updates::Updates {
        learned: vec![crate::updates::LearnedFor {
            node_id: vps.node_id.clone(),
            learned: crate::state::Learned {
                ipv6: Some(crate::state::LearnedIp {
                    ip: "2001:db8::10".parse().expect("ip"),
                    from: crate::state::AddressSource::Hub,
                }),
                ..crate::state::Learned::default()
            },
        }],
        ..Default::default()
    }
    .apply(&mut public)
    .expect("applied");
    let lines = describe(&state, &public);
    assert_eq!(
        lines.iter().filter(|l| l.starts_with("~ edge-vps")).count(),
        1,
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The site of [`site`] with two more public relays, r2 and r1 (r1 gets the smaller node ID), and a
/// rule that connects mac and nas.
fn relay_site(dir: &Path) -> (SiteDir, State) {
    let (site, mut state) = site(dir);
    let mut ids = [new_node_id().expect("id"), new_node_id().expect("id")];
    ids.sort();
    for (n, k, id, ip) in [
        ("r1", 4, ids[0].clone(), "198.51.100.1"),
        ("r2", 5, ids[1].clone(), "198.51.100.2"),
    ] {
        state
            .add(
                name(n),
                MachineOptions {
                    public: true,
                    ipv4: Some(ip.parse().expect("ip")),
                    keys: Some(keys(k)),
                    ..MachineOptions::default()
                },
                id,
            )
            .expect("add relay");
    }
    let key = crate::state::RelayKey([7; 32]);
    let role = |tls: Option<u16>| crate::state::RelayRole {
        port: 41822,
        tls_port: tls,
        fingerprint: tls.map(|_| {
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .parse()
                .expect("fingerprint")
        }),
        proxy: None,
        obfs_port: None,
        quic_port: None,
    };
    state
        .set_relay(&name("r2"), Some(role(Some(443))), key, PADDING)
        .expect("r2 relays");
    state
        .set_relay(
            &name("r1"),
            Some(role(None)),
            crate::state::RelayKey([8; 32]),
            PADDING,
        )
        .expect("r1 relays");
    assert_eq!(
        state.relay_key,
        Some(key),
        "the first relay creates the key"
    );
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    (site, state)
}

fn path<'a>(
    doc: &'a nett_mesh::config::DesiredMeshDoc,
    state: &State,
    peer: &str,
) -> &'a [Candidate] {
    let id = &state.machine(&name(peer)).expect("peer").node_id;
    &doc.paths
        .iter()
        .find(|p| &p.peer == id)
        .expect("a path to the peer")
        .candidates
}

#[test]
fn connections_go_through_every_relay_udp_first() {
    let (_dir_tmp, dir) = temp_dir("relay-candidates");
    let (_site, state) = relay_site(&dir);
    let id = |n: &str| state.machine(&name(n)).expect("machine").node_id.clone();
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    let nas = desired(&state, &name("nas")).expect("ok").expect("signed");
    let kinds = |c: &[Candidate]| -> Vec<String> {
        c.iter()
            .map(|c| match c {
                Candidate::Direct { endpoint } => format!("direct {endpoint}"),
                Candidate::DirectObfs { endpoint, .. } => format!("direct obfs {endpoint}"),
                Candidate::Lan { endpoint } => format!("lan {endpoint}"),
                Candidate::Punch => "punch".into(),
                Candidate::Relay {
                    relay, endpoint, ..
                } => {
                    format!("udp {} {endpoint}", state.name_of(relay).expect("name"))
                }
                Candidate::RelayTls { relay, address, .. } => {
                    format!("tls {} {address}", state.name_of(relay).expect("name"))
                }
                Candidate::RelayQuic { relay, address, .. } => {
                    format!("quic {} {address}", state.name_of(relay).expect("name"))
                }
                Candidate::RelayObfs { relay, address, .. } => {
                    format!("obfs {} {address}", state.name_of(relay).expect("name"))
                }
            })
            .collect()
    };
    let expected = [
        "punch",
        "udp r1 198.51.100.1:41822",
        "udp r2 198.51.100.2:41822",
        "tls r2 198.51.100.2:443",
    ];
    assert_eq!(kinds(path(&mac, &state, "nas")), expected);
    assert_eq!(
        kinds(path(&nas, &state, "mac")),
        expected,
        "both ends get the same relays"
    );
    // mac decides the connection to r1, so it also reaches r1 through r1's own relay port, before
    // the other relay
    assert_eq!(
        kinds(path(&mac, &state, "r1")),
        [
            "direct 198.51.100.1:41820",
            "udp r1 198.51.100.1:41822",
            "udp r2 198.51.100.2:41822",
            "tls r2 198.51.100.2:443"
        ]
    );

    // The relay gets the connections that list it, and the same token as the member
    let r2 = desired(&state, &name("r2")).expect("ok").expect("signed");
    let relay = r2.relay.expect("r2 runs a relay");
    assert_eq!((relay.port, relay.tls_port), (41822, Some(443)));
    let mut pair = [id("mac"), id("nas")];
    pair.sort();
    assert!(relay.links.contains(&pair));
    // Links to r2 itself are those whose other end reaches it through its relay: the dial-only
    // machines, which decide
    let mut own: Vec<nett_core::id::NodeId> = relay
        .links
        .iter()
        .filter(|l| l.contains(&id("r2")))
        .flat_map(|l| l.iter().filter(|n| **n != id("r2")).cloned())
        .collect();
    own.sort();
    let mut dial_only = vec![id("mac"), id("nas")];
    dial_only.sort();
    assert_eq!(own, dial_only);
    let mac_on_r2 = relay
        .members
        .iter()
        .find(|m| m.node == id("mac"))
        .expect("mac is a member of the relay");
    assert_eq!(
        mac_on_r2.address, None,
        "a dial-only member binds by its handshake"
    );
    let token_in_candidate = path(&mac, &state, "nas")
        .iter()
        .find_map(|c| match c {
            Candidate::Relay { relay, token, .. } if *relay == id("r2") => Some(token.clone()),
            _ => None,
        })
        .expect("mac's candidate through r2");
    assert_eq!(mac_on_r2.token, token_in_candidate);
    let edge_on_r2 = relay
        .members
        .iter()
        .find(|m| m.node == id("edge-vps"))
        .expect("edge-vps is on r2's links");
    assert_eq!(
        edge_on_r2.address,
        Some("203.0.113.10:41820".parse().expect("address")),
        "a public member is bound to its address"
    );
    // Tokens differ per member and per relay
    let other = relay
        .members
        .iter()
        .find(|m| m.node == id("nas"))
        .expect("nas");
    assert_ne!(other.token, mac_on_r2.token);
    for n in ["mac", "nas", "r1", "r2", "edge-vps"] {
        admitted(&state, n);
    }
    assert!(
        desired(&state, &name("mac"))
            .expect("ok")
            .expect("signed")
            .relay
            .is_none()
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A relay behind its machine's reverse proxy (design/mesh.md section 5.3): members connect to the
/// machine's TLS port and check the proxy's certificate against the domain, with no fingerprint to
/// wait for; the relay's machine gets the local address nett-relay listens on, its mesh address by
/// default, and only an address of its own that is not public.
#[test]
fn a_relay_behind_a_proxy_is_checked_by_its_domain() {
    use nett_trust::payload::ServedPort;
    let (_dir_tmp, dir) = temp_dir("relay-proxied");
    let (site, mut state) = relay_site(&dir);
    let proxied = |listen: Option<&str>| crate::state::RelayRole {
        port: 41822,
        tls_port: Some(443),
        fingerprint: None,
        proxy: Some(crate::state::RelayProxy {
            domain: "relay.example.com".parse().expect("domain"),
            listen: listen.map(|l| l.parse().expect("address")),
        }),
        obfs_port: None,
        quic_port: None,
    };
    let key = state.relay_key.expect("relay key");
    let set = |state: &mut State, role| state.set_relay(&name("r1"), Some(role), key, PADDING);
    let old = state.clone();
    set(&mut state, proxied(None)).expect("r1 behind its proxy");
    assert!(
        describe(&old, &state).contains(
            &"~ r1 runs a relay: UDP 41822, TLS 443 through the reverse proxy for relay.example.com"
                .to_owned()
        ),
        "{:?}",
        describe(&old, &state)
    );
    signed(&site, &mut state);
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    let r1_id = state.machine(&name("r1")).expect("r1").node_id.clone();
    let checks: Vec<_> = path(&mac, &state, "r1")
        .iter()
        .filter_map(|c| match c {
            Candidate::RelayTls {
                relay,
                address,
                fingerprint,
                domain,
                ..
            } if *relay == r1_id => Some((
                address.to_string(),
                *fingerprint,
                domain.as_ref().map(ToString::to_string),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        checks,
        [(
            "198.51.100.1:443".to_owned(),
            None,
            Some("relay.example.com".to_owned())
        )],
        "r1's TLS path without a learned fingerprint"
    );
    let relay = |state: &State| {
        desired(state, &name("r1"))
            .expect("ok")
            .expect("signed")
            .relay
            .expect("r1 relays")
    };
    let mesh = state.machine(&name("r1")).expect("r1").mesh;
    assert_eq!(
        (relay(&state).tls_port, relay(&state).proxied),
        (
            Some(443),
            Some(std::net::SocketAddr::new(mesh.ipv4.into(), 41823))
        )
    );
    set(&mut state, proxied(Some("127.0.0.1:8443"))).expect("on loopback");
    assert_eq!(
        relay(&state).proxied,
        Some("127.0.0.1:8443".parse().expect("address"))
    );
    set(&mut state, proxied(Some("172.17.0.1:41823"))).expect("on a container bridge");

    // Never a public address, nor another machine's mesh address
    let other_mesh = state.machine(&name("r2")).expect("r2").mesh.ipv4;
    for refused in [
        "198.51.100.1:41823".to_owned(),
        "0.0.0.0:41823".to_owned(),
        format!("{other_mesh}:41823"),
        "127.0.0.1:0".to_owned(),
    ] {
        assert!(
            set(&mut state, proxied(Some(&refused))).is_err(),
            "{refused}"
        );
    }
    // Checked by its domain only, and only through the proxy's TLS port
    for refused in [
        crate::state::RelayRole {
            fingerprint: Some(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .expect("fingerprint"),
            ),
            ..proxied(None)
        },
        crate::state::RelayRole {
            tls_port: None,
            ..proxied(None)
        },
    ] {
        assert!(set(&mut state, refused).is_err());
    }
    // On the mesh address nett-relay takes its port, which the machine then cannot serve; the TLS
    // port itself is the proxy's
    set(&mut state, proxied(None)).expect("back on the mesh address");
    assert!(
        state
            .set_serve(&name("r1"), vec![ServedPort::tcp(41823)])
            .is_err()
    );
    state
        .set_serve(&name("r1"), vec![ServedPort::tcp(443)])
        .expect("the proxy's port is the machine's own to serve");
    std::fs::remove_dir_all(&dir).ok();
}

/// The relay paths of a candidate list, as `<transport> <relay> <address>`.
fn through(state: &State, candidates: &[Candidate]) -> Vec<String> {
    candidates
        .iter()
        .filter_map(|c| {
            let (kind, relay, address) = match c {
                Candidate::Relay {
                    relay, endpoint, ..
                } => ("udp", relay, endpoint),
                Candidate::RelayObfs { relay, address, .. } => ("obfs", relay, address),
                Candidate::RelayQuic { relay, address, .. } => ("quic", relay, address),
                Candidate::RelayTls { relay, address, .. } => ("tls", relay, address),
                _ => return None,
            };
            Some(format!("{kind} {} {address}", state.name_of(relay)?))
        })
        .collect()
}

fn offer_obfs(state: &mut State, relay: &str, port: u16) {
    let now = state.machine(&name(relay)).expect("relay").relay.clone();
    let role = crate::state::RelayRole {
        obfs_port: Some(port),
        ..now.expect("runs a relay")
    };
    state
        .set_relay(
            &name(relay),
            Some(role),
            crate::state::RelayKey([0; 32]),
            PADDING,
        )
        .expect("obfuscated");
}

/// A relay that offers obfuscated UDP is reached over it before UDP and TLS (design/obfuscation.md
/// section 5); its relay section carries the port, its key and the site's padding range, and the
/// key in a member's candidate is the same one.
#[test]
fn obfuscated_udp_comes_first_where_it_adds_no_hop() {
    let (_dir_tmp, dir) = temp_dir("relay-obfs");
    let (site, mut state) = relay_site(&dir);
    let id = |s: &State, n: &str| s.machine(&name(n)).expect("machine").node_id.clone();
    offer_obfs(&mut state, "r2", 30000);
    signed(&site, &mut state);
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert_eq!(
        through(&state, path(&mac, &state, "nas")),
        [
            "obfs r2 198.51.100.2:30000",
            "udp r1 198.51.100.1:41822",
            "udp r2 198.51.100.2:41822",
            "tls r2 198.51.100.2:443"
        ]
    );
    // mac decides the connection to r2: after the direct path, r2's own relay over each of its
    // transports, the obfuscated one first
    assert_eq!(
        through(&state, path(&mac, &state, "r2")),
        [
            "obfs r2 198.51.100.2:30000",
            "udp r2 198.51.100.2:41822",
            "tls r2 198.51.100.2:443",
            "udp r1 198.51.100.1:41822"
        ]
    );
    assert!(
        matches!(path(&mac, &state, "r2")[0], Candidate::Direct { .. }),
        "{:?}",
        path(&mac, &state, "r2")
    );
    let r2 = desired(&state, &name("r2")).expect("ok").expect("signed");
    let obfs = r2
        .relay
        .expect("r2 runs a relay")
        .obfs
        .expect("and offers obfuscated UDP");
    assert_eq!((obfs.port, obfs.padding), (30000, PADDING));
    let relay_key = state.relay_key.expect("relay key");
    assert_eq!(
        obfs.key,
        crate::compose::obfs_key(
            &relay_key,
            crate::compose::ObfsPortOf::Relay,
            &id(&state, "r2")
        )
    );
    let in_candidate = path(&mac, &state, "nas").iter().find_map(|c| match c {
        Candidate::RelayObfs { key, padding, .. } => Some((key.clone(), *padding)),
        _ => None,
    });
    assert_eq!(in_candidate, Some((obfs.key.clone(), PADDING)));
    std::fs::remove_dir_all(&dir).ok();
}

/// A machine's own obfuscated port (ADR 0031): the end that decides a connection to it reaches it
/// there first after the LAN paths, with the machine's key, which differs from its relay's; the
/// machine's desired state carries the port, the key and the site's padding range. It needs a
/// public machine and a port of its own, and removing it removes the candidates.
#[test]
fn a_machines_own_obfuscated_port_comes_first_after_the_lan_paths() {
    use crate::compose::{ObfsPortOf, obfs_key};
    let (_dir_tmp, dir) = temp_dir("machine-obfs");
    let (site, mut state) = relay_site(&dir);
    let id = |s: &State, n: &str| s.machine(&name(n)).expect("machine").node_id.clone();
    let key = crate::state::RelayKey([0; 32]);
    state
        .set_obfs(&name("r2"), Some(30100), key, PADDING)
        .expect("r2 offers a port");
    state
        .allow(&["r1".into()], &["r2".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let relay_key = state.relay_key.expect("relay key");
    let machine_key = obfs_key(&relay_key, ObfsPortOf::Machine, &id(&state, "r2"));
    assert_ne!(
        machine_key,
        obfs_key(&relay_key, ObfsPortOf::Relay, &id(&state, "r2"))
    );
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert_eq!(
        path(&mac, &state, "r2")[..2],
        [
            Candidate::DirectObfs {
                endpoint: "198.51.100.2:30100".parse().expect("addr"),
                key: machine_key.clone(),
                padding: PADDING,
            },
            Candidate::Direct {
                endpoint: "198.51.100.2:41820".parse().expect("addr"),
            },
        ]
    );
    // r1 and r2 are both public: only the end with the smaller node ID decides, and r1 has it
    let r1 = desired(&state, &name("r1")).expect("ok").expect("signed");
    assert!(matches!(
        path(&r1, &state, "r2")[0],
        Candidate::DirectObfs { .. }
    ));
    let r2 = desired(&state, &name("r2")).expect("ok").expect("signed");
    let own = r2.obfs.clone().expect("r2's own port");
    assert_eq!(
        (own.port, &own.key, own.padding),
        (30100, &machine_key, PADDING)
    );
    assert!(
        r2.paths
            .iter()
            .flat_map(|p| &p.candidates)
            .all(|c| !matches!(c, Candidate::DirectObfs { .. })),
        "r2 decides for no machine with a port"
    );
    // A relay reaches r2's port only from an obfuscated port of its own
    let r2_on_r1 = |state: &State| {
        let r1 = desired(state, &name("r1")).expect("ok").expect("signed");
        r1.relay
            .expect("r1 relays")
            .members
            .into_iter()
            .find(|m| m.node == id(state, "r2"))
            .expect("r2 is on r1's links")
    };
    assert_eq!(r2_on_r1(&state).obfs, None);
    let mut with_relay_obfs = state.clone();
    offer_obfs(&mut with_relay_obfs, "r1", 30001);
    signed(&site, &mut with_relay_obfs);
    let member = r2_on_r1(&with_relay_obfs);
    assert_eq!(
        member.obfs.as_ref().map(|o| (o.port, o.padding)),
        Some((30100, PADDING))
    );
    assert_eq!(member.obfs.map(|o| o.key), Some(own.key.clone()));

    for bad in [41820, 41822, 41821, 0] {
        assert!(
            state
                .clone()
                .set_obfs(&name("r2"), Some(bad), key, PADDING)
                .is_err(),
            "{bad}"
        );
    }
    let dial_only = crate::ops::MachineChange {
        reachability: Some(Reachability::DialOnly),
        ..Default::default()
    };
    assert!(
        state
            .clone()
            .set(&name("edge-vps"), dial_only.clone())
            .is_ok()
    );
    let mut with_port = state.clone();
    with_port
        .set_obfs(&name("edge-vps"), Some(30200), key, PADDING)
        .expect("edge-vps offers one");
    assert!(with_port.set(&name("edge-vps"), dial_only).is_err());

    state
        .set_obfs(&name("r2"), None, key, PADDING)
        .expect("removed");
    signed(&site, &mut state);
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert!(matches!(
        path(&mac, &state, "r2")[0],
        Candidate::Direct { .. }
    ));
    assert!(
        desired(&state, &name("r2"))
            .expect("ok")
            .expect("signed")
            .obfs
            .is_none()
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A relay whose WireGuard and relay ports fall among the transports' loopback ports, as a site may
/// have chosen them before a release took those ports, keeps a valid site, and each machine accepts
/// the desired state composed for it (design/site.md section 4).
#[test]
fn ports_among_the_loopback_ports_stay_valid() {
    let (_dir_tmp, dir) = temp_dir("loopback-ports");
    let (site, mut state) = relay_site(&dir);
    state
        .set(
            &name("r1"),
            crate::ops::MachineChange {
                port: Some(Some(41850)),
                ..crate::ops::MachineChange::default()
            },
        )
        .expect("WireGuard on 41850");
    let role = crate::state::RelayRole {
        port: 41852,
        tls_port: None,
        fingerprint: None,
        proxy: None,
        obfs_port: Some(41851),
        quic_port: None,
    };
    state
        .set_relay(
            &name("r1"),
            Some(role),
            crate::state::RelayKey([0; 32]),
            PADDING,
        )
        .expect("relay on 41852, obfuscated UDP on 41851");
    offer_obfs(&mut state, "r2", 41853);
    signed(&site, &mut state);
    for machine in ["r1", "r2", "mac", "nas"] {
        let doc = desired(&state, &name(machine))
            .expect("ok")
            .expect("signed");
        let mesh = nett_mesh::config::DesiredMesh::from_doc(doc);
        assert!(mesh.is_ok(), "{machine}: {:?}", mesh.err());
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// When UDP and obfuscated paths fill a connection's candidates, QUIC and TLS paths still stay
/// among them: QUIC passes where non-443 UDP is dropped, and TLS passes where all UDP is dropped.
#[test]
fn the_candidate_limit_keeps_a_tls_path() {
    let (_dir_tmp, dir) = temp_dir("relay-obfs-limit");
    let (site, mut state) = relay_site(&dir);
    for (n, ip, k, obfs) in [
        ("r3", "198.51.100.3", 6u8, 30003u16),
        ("r4", "198.51.100.4", 7u8, 30004u16),
    ] {
        state
            .add(
                name(n),
                MachineOptions {
                    public: true,
                    ipv4: Some(ip.parse().expect("ip")),
                    keys: Some(keys(k)),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add relay");
        let role = crate::state::RelayRole {
            port: 41822,
            tls_port: None,
            fingerprint: None,
            proxy: None,
            obfs_port: Some(obfs),
            quic_port: None,
        };
        state
            .set_relay(
                &name(n),
                Some(role),
                crate::state::RelayKey([0; 32]),
                PADDING,
            )
            .expect("relay");
    }
    offer_obfs(&mut state, "r1", 30001);
    offer_obfs(&mut state, "r2", 30002);
    // Give r2 QUIC as well so both QUIC and TLS would fall past the 8-candidate limit (1 punch +
    // 4 obfs + 4 udp) unless kept.
    let r2_role = crate::state::RelayRole {
        quic_port: Some(443),
        ..state
            .machine(&name("r2"))
            .expect("r2")
            .relay
            .clone()
            .expect("relay")
    };
    state
        .set_relay(
            &name("r2"),
            Some(r2_role),
            crate::state::RelayKey([0; 32]),
            PADDING,
        )
        .expect("r2 quic");
    signed(&site, &mut state);
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    let paths = through(&state, path(&mac, &state, "nas"));
    assert_eq!(paths.len(), 7, "{paths:?}");
    assert!(
        paths.iter().any(|p| p.starts_with("quic ")),
        "a QUIC path stays: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.starts_with("tls ")),
        "a TLS path stays: {paths:?}"
    );
    assert_eq!(
        paths.iter().filter(|p| p.starts_with("obfs ")).count(),
        4,
        "{paths:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A machine that decides the path to a relay's machine also reaches it through that relay, over
/// UDP and then TLS, and the relay hands the packets to WireGuard there: the two stay connected
/// when only the relay's port or only TCP passes between them (design/mesh.md section 5.1).
#[test]
fn the_deciding_end_reaches_a_relay_machine_through_its_own_relay() {
    let (_dir_tmp, dir) = temp_dir("relay-own");
    let (_site, state) = relay_site(&dir);
    let id = |n: &str| state.machine(&name(n)).expect("machine").node_id.clone();
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    let r2 = desired(&state, &name("r2")).expect("ok").expect("signed");
    let through = |c: &[Candidate]| -> Vec<(String, bool)> {
        c.iter()
            .filter_map(|c| match c {
                Candidate::Relay { relay, .. } => Some((state.name_of(relay)?.to_string(), false)),
                Candidate::RelayTls { relay, .. } => {
                    Some((state.name_of(relay)?.to_string(), true))
                }
                _ => None,
            })
            .collect()
    };
    // mac is dial-only and decides: r2's own relay, over UDP and then TLS, comes before the other
    // relays
    let r = |n: &str, tls| (n.to_owned(), tls);
    assert_eq!(
        through(path(&mac, &state, "r2")),
        [r("r2", false), r("r2", true), r("r1", false)]
    );
    let own = path(&mac, &state, "r2")
        .iter()
        .find_map(|c| match c {
            Candidate::RelayTls { relay, token, .. } if *relay == id("r2") => Some(token.clone()),
            _ => None,
        })
        .expect("mac's candidate through r2's own relay");
    // r2 follows, and never gets a path through itself
    assert_eq!(through(path(&r2, &state, "mac")), [r("r1", false)]);
    // r2's relay carries the link, with the token in mac's candidate
    let relay = r2.relay.as_ref().expect("r2 runs a relay");
    let mut pair = [id("mac"), id("r2")];
    pair.sort();
    assert!(relay.links.contains(&pair));
    let mac_on_r2 = relay
        .members
        .iter()
        .find(|m| m.node == id("mac"))
        .expect("mac is a member of r2's relay");
    assert_eq!(mac_on_r2.token, own);
    // r1 serves no TLS: mac reaches it through r1's relay over UDP only, then through r2
    assert_eq!(
        through(path(&mac, &state, "r1")),
        [r("r1", false), r("r2", false), r("r2", true)]
    );
    // Between two public machines the one with the smaller node ID decides: once both serve TLS and
    // a rule connects them, r1 reaches r2 through r2's relay, and r2 does not use r1's
    assert!(id("r1") < id("r2"));
    let mut state = state.clone();
    let role = crate::state::RelayRole {
        port: 41822,
        tls_port: Some(443),
        fingerprint: Some(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .parse()
                .expect("fingerprint"),
        ),
        proxy: None,
        obfs_port: None,
        quic_port: None,
    };
    let key = state.relay_key.expect("relay key");
    state
        .set_relay(&name("r1"), Some(role), key, PADDING)
        .expect("r1 serves TLS");
    state
        .allow(&["r1".into()], &["r2".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&_site, &mut state);
    let r1 = desired(&state, &name("r1")).expect("ok").expect("signed");
    let r2 = desired(&state, &name("r2")).expect("ok").expect("signed");
    let through = |c: &[Candidate]| -> Vec<(String, bool)> {
        c.iter()
            .filter_map(|c| match c {
                Candidate::Relay { relay, .. } => Some((state.name_of(relay)?.to_string(), false)),
                Candidate::RelayTls { relay, .. } => {
                    Some((state.name_of(relay)?.to_string(), true))
                }
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        through(path(&r1, &state, "r2")),
        [r("r2", false), r("r2", true)]
    );
    assert!(through(path(&r2, &state, "r1")).is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn relays_need_a_public_machine_and_their_own_port() {
    let (_dir_tmp, dir) = temp_dir("relay-checks");
    let (_site, mut state) = site(&dir);
    let role = |port| crate::state::RelayRole {
        port,
        tls_port: Some(443),
        fingerprint: None,
        proxy: None,
        obfs_port: None,
        quic_port: None,
    };
    let key = crate::state::RelayKey([1; 32]);
    assert!(
        state
            .set_relay(&name("mac"), Some(role(41822)), key, PADDING)
            .is_err()
    );
    assert!(
        state
            .set_relay(&name("edge-vps"), Some(role(41820)), key, PADDING)
            .is_err()
    );
    assert!(
        state
            .set_relay(&name("edge-vps"), Some(role(41821)), key, PADDING)
            .is_err()
    );
    assert_eq!(
        state.relay_key, None,
        "a refused change leaves the site as it was"
    );
    state
        .set_relay(&name("edge-vps"), Some(role(41822)), key, PADDING)
        .expect("relay");
    let to_dial_only = MachineChange {
        reachability: Some(Reachability::DialOnly),
        ipv4: Some(None),
        ..MachineChange::default()
    };
    assert!(
        state.set(&name("edge-vps"), to_dial_only).is_err(),
        "a relay keeps its machine public"
    );
    // Without a fingerprint there is no TLS path yet
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&_site, &mut state);
    let mac = desired(&state, &name("mac")).expect("ok").expect("signed");
    assert!(
        path(&mac, &state, "nas")
            .iter()
            .all(|c| !matches!(c, Candidate::RelayTls { .. }))
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn relay_changes_are_listed_with_the_paths_they_change() {
    let (_dir_tmp, dir) = temp_dir("relay-describe");
    let (site, mut old) = site(&dir);
    old.allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut old);
    let mut new = old.clone();
    new.set_relay(
        &name("edge-vps"),
        Some(crate::state::RelayRole {
            port: 41822,
            tls_port: Some(8443),
            fingerprint: Some(
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .parse()
                    .expect("fingerprint"),
            ),
            proxy: None,
            obfs_port: Some(30000),
            quic_port: None,
        }),
        crate::state::RelayKey([2; 32]),
        PADDING,
    )
    .expect("relay");
    let lines = describe(&old, &new);
    assert!(
        lines.contains(
            &"~ edge-vps runs a relay: UDP 41822, TLS 8443, obfuscated UDP 30000".to_owned()
        ),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"  ~ mac - nas  punch, relay edge-vps (obfs, udp, tls)".to_owned()),
        "{lines:?}"
    );
    let mut off = new.clone();
    off.set_relay(
        &name("edge-vps"),
        None,
        crate::state::RelayKey([2; 32]),
        PADDING,
    )
    .expect("off");
    let lines = describe(&new, &off);
    assert!(
        lines.contains(&"~ edge-vps stops its relay".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"  ~ mac - nas  punch only; connects over a LAN, or once a relay is added: nett site relay <machine>".to_owned()),
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn every_lan_address_a_peer_reports_is_a_candidate() {
    let (_dir_tmp, dir) = temp_dir("lan");
    let (site, mut state) = site(&dir);
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let seen = |ip: &str| crate::state::LearnedIp {
        ip: ip.parse().expect("ip"),
        from: crate::state::AddressSource::Hub,
    };
    let learn = |state: &mut State, n: &str, lan: &[&str], port: u16, nat: &str| {
        let m = state.machine_mut(&name(n)).expect("machine");
        m.learned.ipv4 = Some(seen(nat));
        m.learned.lan = lan.iter().map(|a| a.parse().expect("lan")).collect();
        m.learned.listen_port = Some(port);
    };
    let lan_of = |state: &State, me: &str, peer: &str| {
        let doc = desired(state, &name(me)).expect("ok").expect("signed");
        let id = &state.machine(&name(peer)).expect("peer").node_id;
        doc.paths
            .iter()
            .find(|p| &p.peer == id)
            .map(|p| {
                p.candidates
                    .iter()
                    .filter_map(|c| match c {
                        Candidate::Lan { endpoint } => Some(endpoint.to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    // Behind one NAT, each with the same Docker bridge address, which leads back to the machine itself
    learn(
        &mut state,
        "mac",
        &["192.168.1.10/24", "172.17.0.1/16"],
        50001,
        "198.51.100.7",
    );
    learn(
        &mut state,
        "nas",
        &["fd00::20/64", "192.168.1.20/24", "172.17.0.1/16"],
        50002,
        "198.51.100.7",
    );
    assert_eq!(
        lan_of(&state, "mac", "nas"),
        ["192.168.1.20:50002", "[fd00::20]:50002"],
        "at the peer's reported port, IPv4 first, without an address this machine has itself"
    );
    assert_eq!(lan_of(&state, "nas", "mac"), ["192.168.1.10:50001"]);
    // Elsewhere, on another network: routed LANs of one site, or someone else's; probes decide
    learn(&mut state, "nas", &["10.1.2.10/24"], 50002, "203.0.113.99");
    assert_eq!(lan_of(&state, "mac", "nas"), ["10.1.2.10:50002"]);
    // Without a relay, two dial-only machines connect only over a LAN
    let line = crate::changes::path_kind(
        &state,
        &state.machine(&name("mac")).expect("mac").node_id,
        &state.machine(&name("nas")).expect("nas").node_id,
    );
    assert_eq!(
        line,
        "punch only; connects over a LAN, or once a relay is added: nett site relay <machine>"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn machines_the_hub_sees_on_their_own_lan_connect_over_it() {
    let (_dir_tmp, dir) = temp_dir("lan-hub");
    let (site, mut state) = site(&dir);
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    // The Hub is on their network (a Docker network, a home LAN, a cloud VPC): no NAT between it
    // and them, so it sees each one at its own LAN address
    let learn = |state: &mut State, n: &str, ip: &str, port: u16| {
        let m = state.machine_mut(&name(n)).expect("machine");
        m.learned.ipv4 = Some(crate::state::LearnedIp {
            ip: ip.parse().expect("ip"),
            from: crate::state::AddressSource::Hub,
        });
        m.learned.lan = vec![format!("{ip}/24").parse().expect("lan")];
        m.learned.listen_port = Some(port);
    };
    learn(&mut state, "mac", "172.31.0.11", 50001);
    learn(&mut state, "nas", "172.31.0.12", 50002);
    let first = |state: &State, me: &str, peer: &str| {
        let doc = desired(state, &name(me)).expect("ok").expect("signed");
        let id = &state.machine(&name(peer)).expect("peer").node_id;
        doc.paths
            .iter()
            .find(|p| &p.peer == id)
            .and_then(|p| p.candidates.first().cloned())
    };
    assert_eq!(
        first(&state, "mac", "nas"),
        Some(Candidate::Lan {
            endpoint: "172.31.0.12:50002".parse().expect("endpoint")
        })
    );
    assert_eq!(
        first(&state, "nas", "mac"),
        Some(Candidate::Lan {
            endpoint: "172.31.0.11:50001".parse().expect("endpoint")
        })
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn lan_paths_leave_the_relays_their_room() {
    let (_dir_tmp, dir) = temp_dir("lan-room");
    let (site, mut state) = site(&dir);
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    state
        .set_relay(
            &name("edge-vps"),
            Some(crate::state::RelayRole {
                port: 41822,
                tls_port: Some(8443),
                fingerprint: Some(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        .parse()
                        .expect("fingerprint"),
                ),
                proxy: None,
                obfs_port: None,
                quic_port: None,
            }),
            crate::state::RelayKey([2; 32]),
            PADDING,
        )
        .expect("relay");
    signed(&site, &mut state);
    let nas = state.machine_mut(&name("nas")).expect("nas");
    nas.learned.lan = (1..=8)
        .map(|i| format!("10.0.{i}.20/24").parse().expect("lan"))
        .collect();
    nas.learned.listen_port = Some(50002);
    let doc = desired(&state, &name("mac")).expect("ok").expect("signed");
    let id = &state.machine(&name("nas")).expect("nas").node_id;
    let candidates = &doc
        .paths
        .iter()
        .find(|p| &p.peer == id)
        .expect("path")
        .candidates;
    let lan = candidates
        .iter()
        .filter(|c| matches!(c, Candidate::Lan { .. }))
        .count();
    let relays = candidates
        .iter()
        .filter(|c| matches!(c, Candidate::Relay { .. } | Candidate::RelayTls { .. }))
        .count();
    assert_eq!((lan, relays), (8, 2), "{candidates:?}");
    std::fs::remove_dir_all(&dir).ok();
}

fn new_device(k: u8, relay: Option<&str>, dns: Option<&str>) -> NewDevice {
    let (device_id, credential_id) = new_device_ids().expect("ids");
    NewDevice {
        device_id,
        credential_id,
        public_key: X25519PublicKey::from_bytes([k; 32]),
        relay: relay.map(name),
        dns: dns.map(name),
    }
}

/// Runs a UDP relay on `n`.
fn run_relay(state: &mut State, n: &str) {
    state
        .set_relay(
            &name(n),
            Some(crate::state::RelayRole {
                port: crate::state::DEFAULT_RELAY_PORT,
                tls_port: None,
                fingerprint: None,
                proxy: None,
                obfs_port: None,
                quic_port: None,
            }),
            crate::state::RelayKey([7; 32]),
            PADDING,
        )
        .expect("relay");
}

/// A site whose edge-vps relays, with the devices `phone` and `work` and no rule for either.
fn device_site(dir: &Path) -> (SiteDir, State) {
    let (site, mut state) = site(dir);
    run_relay(&mut state, "edge-vps");
    for (n, k) in [("phone", 0x51), ("work", 0x52)] {
        state
            .add_device(name(n), new_device(k, None, None))
            .expect("add device");
    }
    signed(&site, &mut state);
    (site, state)
}

/// The files that hold signed artifacts are bounded by their size, and most of it is signatures of
/// 11 KB (design/mesh.md section 17, design/hub.md section 8.2)
#[test]
fn a_site_with_hybrid_signatures_fits_its_bounds() {
    let (_dir_tmp, dir) = temp_dir("bounds");
    let (site, mut state) = device_site(&dir);
    // The one rule set is there from the start, so that what follows is what each one adds
    state
        .allow(&["phone".into()], &["mac".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let site_bytes = |state: &State| serde_json::to_vec_pretty(state).expect("json").len();
    let desired_bytes = |state: &State| {
        let doc = desired(state, &name("mac")).expect("composed");
        serde_json::to_vec_pretty(&doc).expect("json").len()
    };
    let (site0, desired0) = (site_bytes(&state), desired_bytes(&state));

    let options = MachineOptions {
        public: true,
        ipv4: Some("203.0.113.77".parse().expect("ip")),
        ipv6: Some("2001:db8:77::1".parse().expect("ip")),
        keys: Some(keys(77)),
        ..MachineOptions::default()
    };
    state
        .add(name("one-more"), options, new_node_id().expect("id"))
        .expect("add");
    state
        .allow(&["mac".into()], &["one-more".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let (site1, desired1) = (site_bytes(&state), desired_bytes(&state));
    let (member, desired_member) = (site1 - site0, desired1 - desired0);

    state
        .add_device(name("tablet"), new_device(0x78, None, None))
        .expect("device");
    state
        .allow(&["tablet".into()], &["mac".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let device = site_bytes(&state) - site1;
    assert!(member > 11_000 && device > 11_000, "{member} {device}");

    let bound = usize::try_from(MAX_DESIRED_BYTES).expect("fits");
    let members = nett_mesh::config::MAX_MEMBERS;
    assert!(
        desired0 + members * desired_member < bound,
        "{desired_member}"
    );
    assert!(site0 + members * member < bound, "{member}");
    // The database holds the site twice, and the sealed bundle holds it in base64
    let site = site0 + 100 * member + 50 * device;
    assert!(site * 2 * 4 / 3 < nett_trust::MAX_BACKUP_BYTES, "{site}");
}

/// The devices a machine's desired state names, as the mesh verifies them.
fn devices_of(state: &State, n: &str) -> nett_mesh::devices::Devices {
    let doc = desired(state, &name(n)).expect("composed").expect("signed");
    let desired = DesiredMesh::from_doc(doc).expect("valid");
    let members = admitted(state, n);
    let mut devices = nett_mesh::devices::Devices::default();
    let mut events = VecSink::default();
    devices.apply(
        &desired,
        members.members(),
        members.revocations(),
        &mut events,
    );
    assert!(
        !events
            .0
            .iter()
            .any(|e| matches!(e, nett_mesh::event::Event::DeviceRejected { .. })),
        "{:?}",
        events.0
    );
    devices
}

/// The machines with a WireGuard peer for a device, by name.
fn linked(state: &State, device: &str) -> Vec<String> {
    let address = state.devices[&name(device)].credential.addresses;
    state
        .machines
        .keys()
        .filter(|n| {
            devices_of(state, n.as_str())
                .linked()
                .any(|d| d.addresses == address)
        })
        .map(ToString::to_string)
        .collect()
}

/// A device is admitted everywhere and reaches nothing: linked with its relay's machine only, named
/// by no signed rule, and its relay's machine has no role for it (ADR 0008)
#[test]
fn a_device_without_rules_reaches_nothing() {
    let (_tmp, dir) = temp_dir("devices");
    let (_site, state) = device_site(&dir);
    for n in ["edge-vps", "mac", "nas"] {
        assert_eq!(devices_of(&state, n).all().count(), 2, "{n}");
    }
    assert_eq!(linked(&state, "phone"), ["edge-vps"]);
    assert!(expand_rules(&state).expect("expanded").is_empty());
    assert!(state.access_rules.is_none());
    let edge = state.machine(&name("edge-vps")).expect("edge-vps");
    assert!(
        admitted(&state, "edge-vps").members()[&edge.node_id]
            .roles
            .is_empty()
    );
    // Addresses come from the same counter as machines, after them
    let phone = &state.devices[&name("phone")];
    assert_eq!(phone.credential.addresses.ipv4.to_string(), "100.88.0.4");
}

/// A rule links the device with the machines it names, in either direction and by their routes, and
/// the relay's assignment follows; the machines' own connections stay as they were
#[test]
fn a_rule_links_a_device_with_its_machines() {
    let (_tmp, dir) = temp_dir("device-rules");
    let (site, mut state) = device_site(&dir);
    let pairs = connections(&state);
    state
        .set_routes(&name("nas"), vec!["192.0.2.0/24".parse().expect("prefix")])
        .expect("routes");
    state
        .allow(
            &["work".into()],
            &["nas.routes".into()],
            vec![tcp(80)],
            None,
        )
        .expect("allow");
    state
        .allow(&["mac".into()], &["work".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    assert_eq!(linked(&state, "work"), ["edge-vps", "mac", "nas"]);
    assert_eq!(linked(&state, "phone"), ["edge-vps"]);
    assert_eq!(connections(&state), pairs);

    let host = |n: &str| {
        nett_core::prefix::IpPrefix::host(state.devices[&name(n)].credential.addresses.ipv4.into())
    };
    let rules = expand_rules(&state).expect("expanded");
    assert_eq!(rules.len(), 2);
    assert!(rules[0].from.contains(&host("work")) && rules[0].ports == [tcp(80)]);
    assert!(rules[1].to.contains(&host("work")) && rules[1].ports == [tcp(22)]);
    assert!(
        !rules
            .iter()
            .any(|r| r.from.contains(&host("phone")) || r.to.contains(&host("phone")))
    );

    // The relay forwards between each device and the machines linked with it
    let id = |n: &str| state.machine(&name(n)).expect("machine").node_id.clone();
    let relay = desired(&state, &name("edge-vps"))
        .expect("composed")
        .expect("signed")
        .relay
        .expect("relays");
    let links = |device: &str| {
        let credential = &state.devices[&name(device)].credential.id;
        let found = relay.devices.iter().find(|d| d.credential == *credential);
        let links = &found.expect("in the assignment").links;
        links
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(links("work"), [id("edge-vps"), id("mac"), id("nas")].into());
    assert_eq!(links("phone"), [id("edge-vps")].into());

    // A `dial-only` machine linked with a device probes the relay, with the token the relay has for
    // it; the relay's machine is `public` and does not
    for n in ["mac", "nas"] {
        let doc = desired(&state, &name(n))
            .expect("composed")
            .expect("signed");
        let [probed] = doc.device_relays.as_slice() else {
            panic!("{n}: {:?}", doc.device_relays);
        };
        assert_eq!(probed.relay, id("edge-vps"));
        assert_eq!(
            probed.endpoint,
            "203.0.113.10:41822".parse().expect("address")
        );
        let member = relay.members.iter().find(|m| m.node == id(n));
        assert_eq!(member.expect("a member of the relay").token, probed.token);
    }
    let own = desired(&state, &name("edge-vps"))
        .expect("composed")
        .expect("signed");
    assert!(own.device_relays.is_empty());
}

#[test]
fn devices_do_not_reach_each_other() {
    let (_tmp, dir) = temp_dir("device-to-device");
    let (_site, mut state) = device_site(&dir);
    let before = state.clone();
    for to in [vec!["work".to_owned()], vec!["nas".into(), "work".into()]] {
        assert!(state.allow(&["phone".into()], &to, vec![], None).is_err());
    }
    assert_eq!(state, before);
}

#[test]
fn removing_a_device_revokes_it_and_strips_its_rules() {
    let (_tmp, dir) = temp_dir("device-remove");
    let (site, mut state) = device_site(&dir);
    state
        .allow(&["mac".into()], &["work".into()], vec![tcp(22)], None)
        .expect("allow");
    signed(&site, &mut state);
    let old = state.clone();
    let credential = state.devices[&name("work")].credential.id.clone();
    state.remove_device(&name("work")).expect("removed");
    signed(&site, &mut state);
    assert!(state.rules.is_empty());
    let lines = describe(&old, &state);
    assert!(
        lines.iter().any(|l| l.starts_with("- work (device")),
        "{lines:?}"
    );
    let doc = desired(&state, &name("mac"))
        .expect("composed")
        .expect("signed");
    assert!(
        doc.revocations
            .contains(&nett_trust::revocation::Revocation::DeviceCredential {
                credential_id: credential
            })
    );
    assert_eq!(doc.devices.len(), 1);
    assert!(
        doc.device_relays.is_empty(),
        "nothing to probe the relay for"
    );
}

/// The machine whose relay a device uses stays in the site, `public` and relaying
#[test]
fn the_relay_devices_use_stays() {
    let (_tmp, dir) = temp_dir("device-relay");
    let (_site, mut state) = device_site(&dir);
    assert!(state.remove(&name("edge-vps")).is_err());
    assert!(
        state
            .set(
                &name("edge-vps"),
                MachineChange {
                    reachability: Some(Reachability::DialOnly),
                    ..MachineChange::default()
                },
            )
            .is_err()
    );
    let stop = |state: &mut State| {
        state.set_relay(
            &name("edge-vps"),
            None,
            crate::state::RelayKey([7; 32]),
            PADDING,
        )
    };
    let refused = stop(&mut state).expect_err("in use").to_string();
    assert!(
        refused.contains("nett site device remove phone"),
        "{refused}"
    );
    for n in ["phone", "work"] {
        state.remove_device(&name(n)).expect("removed");
    }
    stop(&mut state).expect("no device uses it");
}

/// The relay a new device uses: the one given, the one in use, or the only one
#[test]
fn a_device_uses_one_relay() {
    let (_tmp, dir) = temp_dir("device-relay-choice");
    let (_site, mut state) = relay_site(&dir);
    let refused = |state: &mut State, relay: Option<&str>| {
        state
            .add_device(name("phone"), new_device(9, relay, None))
            .expect_err("refused")
            .to_string()
    };
    assert!(refused(&mut state, None).contains("--relay"), "two relays");
    for other in ["mac", "edge-vps"] {
        assert!(refused(&mut state, Some(other)).contains("runs no relay"));
    }
    let relay_of = |state: &State, n: &str| {
        let id = &state.devices[&name(n)].relay;
        state.name_of(id).expect("in the site").to_string()
    };
    state
        .add_device(name("phone"), new_device(9, Some("r2"), None))
        .expect("r2 relays");
    state
        .add_device(name("tablet"), new_device(10, None, None))
        .expect("the one in use");
    assert_eq!(relay_of(&state, "tablet"), "r2");
    state
        .add_device(name("laptop"), new_device(11, Some("r1"), None))
        .expect("r1 relays");
    assert!(
        state
            .add_device(name("watch"), new_device(12, None, None))
            .is_err(),
        "two in use"
    );
    // Names are shared between machines and devices
    assert!(
        state
            .add(
                name("phone"),
                MachineOptions::default(),
                new_node_id().expect("id")
            )
            .is_err()
    );

    let (_tmp2, dir2) = temp_dir("device-no-relay");
    let (_site2, mut plain) = site(&dir2);
    let refused = refused(&mut plain, None);
    assert!(refused.contains("nett site relay"), "{refused}");
}

#[test]
fn a_site_without_devices_serializes_as_before() {
    let (_tmp, dir) = temp_dir("no-devices");
    let (site, mut state) = site(&dir);
    signed(&site, &mut state);
    let json = serde_json::to_string(&state).expect("json");
    assert!(!json.contains("devices"));
    assert!(!json.contains("revoked_credentials"));
    assert!(!json.contains("aliases"));
}

/// `--dns` adds an ordinary rule to that machine's DNS port, which goes with the device
#[test]
fn a_device_with_dns_gets_a_rule_to_that_machine() {
    let (_tmp, dir) = temp_dir("device-dns");
    let (site, mut state) = site(&dir);
    run_relay(&mut state, "edge-vps");
    assert!(
        state
            .add_device(name("phone"), new_device(0x61, None, Some("gone")))
            .is_err()
    );
    state
        .add_device(name("phone"), new_device(0x61, None, Some("nas")))
        .expect("add device");
    signed(&site, &mut state);
    assert_eq!(state.rules.len(), 1, "{:?}", state.rules);
    let dns = PortRange {
        protocol: Protocol::Udp,
        first: 53,
        last: 53,
    };
    let rules = expand_rules(&state).expect("expanded");
    let host = |ip: std::net::Ipv4Addr| nett_core::prefix::IpPrefix::host(ip.into());
    let phone = state.devices[&name("phone")].credential.addresses.ipv4;
    let nas = state.machine(&name("nas")).expect("nas").mesh.ipv4;
    assert_eq!(rules[0].ports, [dns]);
    assert!(rules[0].from.contains(&host(phone)));
    assert!(rules[0].to.contains(&host(nas)));
    assert_eq!(linked(&state, "phone"), ["edge-vps", "nas"]);
    state.remove_device(&name("phone")).expect("removed");
    assert!(state.rules.is_empty());
}

#[test]
fn aliases_point_at_machines_and_routed_addresses_only() {
    let (_tmp, dir) = temp_dir("aliases");
    let (site, mut state) = site(&dir);
    state
        .set_routes(&name("nas"), vec!["192.0.2.0/24".parse().expect("prefix")])
        .expect("routes");
    signed(&site, &mut state);
    let old = state.clone();
    state
        .set_alias(name("grafana"), Some(AliasTo::Machine(name("nas"))))
        .expect("grafana");
    state
        .set_alias(
            name("printer"),
            Some(AliasTo::Address("192.0.2.20".parse().expect("ip"))),
        )
        .expect("printer");
    let lines = describe(&old, &state);
    assert!(
        lines.contains(&"+ grafana.nett.internal -> nas".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"+ printer.nett.internal -> 192.0.2.20 (nas.routes)".to_owned()),
        "{lines:?}"
    );
    // Outside every route, a machine's own name, a machine that is not there
    let refused = [
        (
            "outside",
            AliasTo::Address("198.51.100.1".parse().expect("ip")),
        ),
        ("mac", AliasTo::Machine(name("nas"))),
        ("ghost", AliasTo::Machine(name("missing"))),
    ];
    for (n, to) in refused {
        let before = state.clone();
        assert!(state.set_alias(name(n), Some(to)).is_err(), "{n}");
        assert_eq!(state, before, "{n}");
    }
    assert!(state.set_alias(name("ghost"), None).is_err());
    // Names are shared with machines and devices
    assert!(
        state
            .add(
                name("grafana"),
                MachineOptions::default(),
                new_node_id().expect("id")
            )
            .is_err()
    );
    run_relay(&mut state, "edge-vps");
    assert!(
        state
            .add_device(name("printer"), new_device(0x71, None, None))
            .is_err()
    );
    // Every machine's desired state carries them, and the mesh accepts it
    signed(&site, &mut state);
    let doc = desired(&state, &name("mac"))
        .expect("composed")
        .expect("signed");
    assert_eq!(doc.aliases.len(), 2);
    DesiredMesh::from_doc(doc).expect("valid");
    // Routes that no longer cover an alias take it, and so does its machine leaving
    let old = state.clone();
    state
        .set_routes(
            &name("nas"),
            vec!["198.51.100.0/24".parse().expect("prefix")],
        )
        .expect("routes");
    let lines = describe(&old, &state);
    assert!(
        lines.contains(&"- printer.nett.internal: no route covers 192.0.2.20".to_owned()),
        "{lines:?}"
    );
    let old = state.clone();
    state.remove(&name("nas")).expect("removed");
    let lines = describe(&old, &state);
    assert!(
        lines.contains(&"- grafana.nett.internal: its machine leaves".to_owned()),
        "{lines:?}"
    );
    assert!(state.aliases.is_empty());
}

#[test]
fn a_command_waits_for_the_site_lock_for_a_bounded_time() {
    let (_tmp, dir) = temp_dir("lock");
    SiteDir::init(&dir, "https://nett.invalid").expect("init");
    let held = SiteDir::open(&dir).expect("open");
    let started = std::time::Instant::now();
    let second = SiteDir::open(&dir);
    let waited = started.elapsed();
    let err = second.err().expect("the lock is held");
    assert!(
        err.to_string().contains("another nett site command"),
        "{err}"
    );
    assert!(waited >= crate::dir::LOCK_WAIT, "{waited:?}");
    assert!(waited < crate::dir::LOCK_WAIT * 2, "{waited:?}");
    drop(held);
    assert!(SiteDir::open(&dir).is_ok());
}

/// Approving an upgrade (design/release.md section 7, ADR 0027) is part of the site and listed as
/// a change, leaves what is signed and the machines' desired states alone, and a site without
/// approvals is written as before.
#[test]
fn upgrade_approvals_are_listed_and_change_nothing_signed() {
    let (_tmp, dir) = temp_dir("upgrades");
    let (site, mut state) = site(&dir);
    signed(&site, &mut state);
    let plain = serde_json::to_string(&state).expect("json");
    assert!(!plain.contains("upgrade_to"), "{plain}");

    let before = state.clone();
    let version: nett_trust::release::Version = "0.6.0".parse().expect("version");
    state
        .approve_upgrade(version, &[name("mac")], true)
        .expect("approve");
    assert_eq!(
        describe(&before, &state),
        vec![
            "~ the Hub: upgrade to 0.6.0 approved".to_owned(),
            "~ mac: upgrade to 0.6.0 approved".to_owned(),
        ]
    );
    for n in ["edge-vps", "mac", "nas"] {
        assert_eq!(
            desired(&before, &name(n)).expect("composed"),
            desired(&state, &name(n)).expect("composed"),
            "{n}"
        );
    }
    let back: State =
        serde_json::from_str(&serde_json::to_string(&state).expect("json")).expect("parses");
    assert_eq!(back, state);
    assert_eq!(back.machines[&name("mac")].upgrade_to, Some(version));
    assert_eq!(back.machines[&name("nas")].upgrade_to, None);

    assert!(
        state
            .approve_upgrade(version, &[name("nowhere")], false)
            .is_err()
    );
}

#[test]
fn served_ports_are_signed_listed_with_who_reaches_them_and_bounded() {
    use nett_trust::payload::ServedPort;
    let (_dir_tmp, dir) = temp_dir("serve");
    let (site, mut state) = site(&dir);
    state
        .set_edge(
            &name("edge-vps"),
            Some(vec!["172.17.0.2/32".parse().expect("prefix")]),
        )
        .expect("edge");
    signed(&site, &mut state);
    let before = state.machine(&name("mac")).expect("mac").policy.clone();
    // A machine that serves nothing keeps its signature: no serve field goes into the inputs
    signed(&site, &mut state);
    assert_eq!(state.machine(&name("mac")).expect("mac").policy, before);

    let old = state.clone();
    state
        .set_serve(
            &name("mac"),
            vec![ServedPort::tcp(8080), ServedPort::tcp(3000)],
        )
        .expect("serve");
    signed(&site, &mut state);
    let lines = describe(&old, &state);
    assert_eq!(
        lines,
        [
            "+ mac serves 3000/tcp, 8080/tcp to 127.0.0.1",
            "    3000/tcp is reached by nothing yet: nett site allow <from> mac 3000/tcp; the service sees 127.0.0.1",
            "    8080/tcp is reached by nothing yet: nett site allow <from> mac 8080/tcp; the service sees 127.0.0.1",
        ]
    );
    let mac = state.machine(&name("mac")).expect("mac");
    assert_eq!(
        mac.policy.as_ref().map(|p| p.version),
        before.as_ref().map(|p| p.version + 1)
    );
    // Every member admits the policy and sees the ports
    let members = admitted(&state, "nas");
    let member = members.get(&mac.node_id).expect("mac admitted");
    assert_eq!(
        member.serve,
        vec![ServedPort::tcp(3000), ServedPort::tcp(8080)]
    );

    // Who reaches a newly served port: the rules to the machine that cover it
    state
        .allow(
            &["edge-vps.edge".into()],
            &["mac".into()],
            vec![tcp(8080)],
            None,
        )
        .expect("rule");
    state
        .allow(&["nas".into()], &["mac".into()], vec![], None)
        .expect("rule");
    state
        .allow(&["edge-vps".into()], &["mac".into()], vec![tcp(22)], None)
        .expect("rule");
    let mac = state.machine(&name("mac")).expect("mac").clone();
    assert_eq!(
        crate::changes::reached_by(&state, &mac, ServedPort::tcp(8080)),
        "edge-vps.edge (r1) and nas (r2)"
    );
    signed(&site, &mut state);
    let old = state.clone();
    state
        .set_serve(&name("mac"), vec![ServedPort::tcp(8080)])
        .expect("narrowed");
    signed(&site, &mut state);
    assert_eq!(
        describe(&old, &state),
        ["~ mac serves 8080/tcp to 127.0.0.1"]
    );
    let old = state.clone();
    state.set_serve(&name("mac"), vec![]).expect("removed");
    signed(&site, &mut state);
    assert_eq!(describe(&old, &state), ["- mac serves nothing on loopback"]);

    // At most 16 ports, none zero, and not the relay's TLS port
    let many: Vec<ServedPort> = (1..=17).map(ServedPort::tcp).collect();
    assert!(state.set_serve(&name("mac"), many).is_err());
    assert!(
        state
            .set_serve(&name("mac"), vec![ServedPort::tcp(0)])
            .is_err()
    );
    state
        .set_relay(
            &name("edge-vps"),
            Some(crate::state::RelayRole {
                port: crate::state::DEFAULT_RELAY_PORT,
                tls_port: Some(443),
                fingerprint: None,
                proxy: None,
                obfs_port: None,
                quic_port: None,
            }),
            crate::state::RelayKey([7; 32]),
            PADDING,
        )
        .expect("relay");
    assert!(
        state
            .set_serve(&name("edge-vps"), vec![ServedPort::tcp(443)])
            .is_err()
    );
    assert!(
        state
            .machine(&name("edge-vps"))
            .expect("edge-vps")
            .serve
            .is_empty()
    );
}

fn choice(
    way: Option<nett_mesh::config::PathWay>,
    transport: Option<nett_mesh::config::PathTransport>,
) -> Option<nett_mesh::config::PathChoice> {
    Some(nett_mesh::config::PathChoice { way, transport })
}

/// A chosen path reaches both ends as the same choice, its candidates come first, and nothing is
/// signed for it; taking it back leaves no trace (design/mesh.md section 8.6).
#[test]
fn a_chosen_path_reaches_both_ends_and_signs_nothing() {
    use nett_mesh::config::{PathTransport, PathWay};
    let (_dir_tmp, dir) = temp_dir("chosen-path");
    let (site, old) = relay_site(&dir);
    let id = |n: &str| old.machine(&name(n)).expect("machine").node_id.clone();
    let mut state = old.clone();
    let through_r2 = choice(Some(PathWay::Relay(id("r2"))), None);
    state
        .choose_path(&name("nas"), &name("mac"), through_r2.clone())
        .expect("chosen");
    for (n, peer) in [("mac", "nas"), ("nas", "mac")] {
        let doc = desired(&state, &name(n)).expect("ok").expect("signed");
        let entry = doc
            .paths
            .iter()
            .find(|p| p.peer == id(peer))
            .expect("a path to the peer");
        assert_eq!(entry.choice, through_r2, "{n}");
        assert_eq!(
            through(&state, &entry.candidates),
            [
                "udp r2 198.51.100.2:41822",
                "tls r2 198.51.100.2:443",
                "udp r1 198.51.100.1:41822"
            ],
            "{n}"
        );
        assert!(
            doc.paths
                .iter()
                .filter(|p| p.peer != id(peer))
                .all(|p| p.choice.is_none())
        );
        admitted(&state, n);
    }
    let lines = describe(&old, &state);
    assert_eq!(
        lines,
        [
            "Connections:",
            "  ~ mac - nas  punch, relay r2 (udp, tls), relay r1 (udp); chosen: relay r2"
        ]
    );
    let unsigned = state.clone();
    signed(&site, &mut state);
    assert_eq!(state, unsigned, "nothing to sign");

    // The written site holds it, and a site without one is written as before
    let text = serde_json::to_string(&state).expect("json");
    assert_eq!(serde_json::from_str::<State>(&text).expect("read"), state);
    let tls = choice(None, Some(PathTransport::Tls));
    state
        .choose_path(&name("mac"), &name("nas"), tls.clone())
        .expect("replaced");
    assert_eq!(state.path_choices.len(), 1, "one choice for each pair");
    assert_eq!(Some(&state.path_choices[0].choice), tls.as_ref());
    state
        .choose_path(&name("mac"), &name("nas"), None)
        .expect("back to measurement");
    assert_eq!(state, old);
    assert!(
        !serde_json::to_string(&state)
            .expect("json")
            .contains("path_choices")
    );
}

/// A choice nothing offers is refused with what is missing, and one whose relay, port or connection
/// goes away later goes with it.
#[test]
fn a_choice_needs_a_path_that_offers_it() {
    use nett_mesh::config::{PathTransport, PathWay};
    let (_dir_tmp, dir) = temp_dir("impossible-path");
    let (_site, mut state) = relay_site(&dir);
    let relay =
        |s: &State, n: &str| PathWay::Relay(s.machine(&name(n)).expect("m").node_id.clone());
    let (r1, r2) = (relay(&state, "r1"), relay(&state, "r2"));
    let edge = relay(&state, "edge-vps");
    let mut refused = |a: &str, b: &str, c, what: &str| {
        let err = state
            .choose_path(&name(a), &name(b), c)
            .expect_err(what)
            .to_string();
        assert!(err.contains(what), "{err}");
    };
    use PathTransport::{Obfs, Tls, Udp};
    refused("mac", "mac", choice(None, Some(Tls)), "two machines");
    refused("r1", "r2", choice(None, Some(Udp)), "no connection");
    refused("mac", "nas", choice(None, None), "choose a way");
    refused("mac", "nas", choice(Some(edge), None), "runs no relay");
    refused(
        "mac",
        "nas",
        choice(Some(r1.clone()), Some(Tls)),
        "does not offer tls",
    );
    refused("mac", "nas", choice(None, Some(Obfs)), "offers obfs");
    refused(
        "mac",
        "r2",
        choice(Some(PathWay::Direct), Some(Obfs)),
        "`r2` has no obfuscated port",
    );
    refused(
        "mac",
        "nas",
        choice(Some(PathWay::Direct), Some(Tls)),
        "goes through a relay",
    );
    assert!(state.path_choices.is_empty());

    // The relay on the machine mac dials carries the pair
    state
        .choose_path(
            &name("mac"),
            &name("r2"),
            choice(Some(r2.clone()), Some(Tls)),
        )
        .expect("through r2's own relay");
    state
        .choose_path(&name("mac"), &name("nas"), choice(Some(r1), None))
        .expect("through r1");
    let pairs = |s: &State| -> Vec<String> {
        let mut out: Vec<String> = s
            .path_choices
            .iter()
            .map(|c| c.choice.text(|id| s.node_label(id)))
            .collect();
        out.sort();
        out
    };
    assert_eq!(pairs(&state), ["relay r1", "relay r2 over tls"]);

    // r2 stops serving TLS: what named it goes, and the listing says so
    let before = state.clone();
    let role = state.machine(&name("r2")).expect("r2").relay.clone();
    let role = crate::state::RelayRole {
        tls_port: None,
        fingerprint: None,
        ..role.expect("runs a relay")
    };
    let key = crate::state::RelayKey([7; 32]);
    state
        .set_relay(&name("r2"), Some(role), key, PADDING)
        .expect("no TLS");
    assert_eq!(pairs(&state), ["relay r1"]);
    let lines = describe(&before, &state);
    assert!(
        lines.contains(&"  ~ mac - r2  direct, relay r2 (udp), relay r1 (udp)".to_owned()),
        "{lines:?}"
    );
    // The only rule between mac and nas goes: they have no connection, and no choice
    let rule = *state.rules.keys().next().expect("a rule");
    state.remove_rule(rule).expect("removed");
    assert!(state.path_choices.is_empty());
}

mod signing_computers {
    use nett_trust::anchors::TrustAnchors;
    use nett_trust::signed::Signer;
    use nett_trust::signing::{SignerKey, SignerKeyPair};

    use super::*;
    use crate::dir::new_signer_id;
    use crate::pushed;
    use crate::signers::{self, SiteKey};

    /// The version of a machine's node policy, and who signed it by the site's trust anchors.
    fn policy_signer(state: &State, n: &str) -> (u64, Signer) {
        let p = state
            .machine(&name(n))
            .expect("machine")
            .policy
            .as_ref()
            .expect("signed");
        let anchors = TrustAnchors::from_doc(&state.trust_anchors).expect("anchors");
        let verified = p.material.policy.verify(&anchors).expect("verifies");
        (p.version, verified.signer)
    }

    fn is_recovery(signer: &Signer) -> bool {
        matches!(signer, Signer::RecoveryKey(_))
    }

    /// A site whose second computer, `laptop`, signs with its own key.
    fn with_laptop(dir: &Path) -> (SiteDir, State, SiteKey) {
        let (site, mut state) = site(dir);
        signed(&site, &mut state);
        let key = SignerKeyPair::generate().expect("key");
        let public = signers::parse_key_line(&signers::key_line(&key.public_key())).expect("line");
        let id = new_signer_id().expect("id");
        let recovery = recovery(&site, &state);
        signers::add(&mut state, &recovery, id.clone(), name("laptop"), public).expect("added");
        (site, state, SiteKey::Signer(SignerKey { id, key }))
    }

    #[test]
    fn a_second_computer_signs_with_its_own_key() {
        let (_tmp, dir) = temp_dir("signer-add");
        let (site, mut state, laptop) = with_laptop(&dir);
        assert_eq!(state.trust_anchors.version, 2);
        assert!(state.trust_update.is_some());
        let old = state.clone();
        state
            .add(
                name("pi"),
                MachineOptions {
                    keys: Some(keys(4)),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add pi");
        sign(&mut state, &laptop, Timestamp::now(), &[]).expect("laptop signs");
        let SiteKey::Signer(k) = &laptop else {
            unreachable!()
        };
        assert_eq!(
            policy_signer(&state, "pi").1,
            Signer::SigningKey(k.id.clone())
        );
        // What the recovery key signed before stays
        assert!(is_recovery(&policy_signer(&state, "mac").1));
        assert_eq!(admitted(&state, "mac").members().len(), 4);
        assert!(describe(&old, &state).iter().any(|l| l.starts_with("+ pi")));

        // The site directory signs with the key the anchors name
        assert!(matches!(
            site.key(&state.trust_anchors).expect("key"),
            SiteKey::Recovery(_)
        ));
        let mut old_anchors = old.clone();
        old_anchors.trust_anchors = site.load().expect("load").trust_anchors;
        old_anchors.trust_update = None;
        assert_eq!(
            describe(&old_anchors, &old)[..2],
            [
                "~ trust anchors v1 -> v2, signed by the recovery key".to_owned(),
                "+ signing computer laptop: its key signs this site".to_owned()
            ]
        );
    }

    #[test]
    fn a_computer_the_anchors_do_not_name_cannot_sign() {
        let (_tmp, dir) = temp_dir("signer-unnamed");
        let (_site, mut state) = site(&dir);
        let stranger = SignerKey {
            id: new_signer_id().expect("id"),
            key: SignerKeyPair::generate().expect("key"),
        };
        assert!(sign(&mut state, &stranger, Timestamp::now(), &[]).is_err());
        let other_recovery = RecoveryKeyPair::generate().expect("key");
        assert!(
            signers::add(
                &mut state,
                &other_recovery,
                new_signer_id().expect("id"),
                name("laptop"),
                stranger.key.public_key(),
            )
            .is_err()
        );
        assert_eq!(state.trust_anchors.version, 1);
        assert!(signers::parse_key_line("nett_sgk_AAAA").is_err());
        assert!(signers::parse_key_line(&stranger.key.public_key()).is_err());
    }

    #[test]
    fn a_name_or_key_signs_once() {
        let (_tmp, dir) = temp_dir("signer-unique");
        let (site, mut state, laptop) = with_laptop(&dir);
        let SiteKey::Signer(k) = &laptop else {
            unreachable!()
        };
        let recovery = recovery(&site, &state);
        let other = SignerKeyPair::generate().expect("key");
        assert!(
            signers::add(
                &mut state,
                &recovery,
                new_signer_id().expect("id"),
                name("laptop"),
                other.public_key(),
            )
            .is_err()
        );
        assert!(
            signers::add(
                &mut state,
                &recovery,
                new_signer_id().expect("id"),
                name("desk"),
                k.key.public_key(),
            )
            .is_err()
        );
        assert_eq!(state.trust_anchors.signers.len(), 1);
    }

    #[test]
    fn removing_a_computer_signs_what_it_signed_again() {
        let (_tmp, dir) = temp_dir("signer-remove");
        let (site, mut state, laptop) = with_laptop(&dir);
        state
            .add(
                name("pi"),
                MachineOptions {
                    keys: Some(keys(4)),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add pi");
        sign(&mut state, &laptop, Timestamp::now(), &[]).expect("laptop signs");
        let (pi_version, _) = policy_signer(&state, "pi");
        let mac_before = policy_signer(&state, "mac");
        let old = state.clone();

        let recovery = recovery(&site, &state);
        let removed = signers::remove(&mut state, &recovery, &name("laptop"), Timestamp::now())
            .expect("removed");
        assert_eq!(removed.name, name("laptop"));
        assert_eq!(state.trust_anchors.version, 3);
        assert!(state.trust_anchors.signers.is_empty());
        let (version, signer) = policy_signer(&state, "pi");
        assert!(is_recovery(&signer));
        assert!(version > pi_version);
        // What the recovery key signed is not signed again
        assert_eq!(policy_signer(&state, "mac"), mac_before);
        assert_eq!(admitted(&state, "mac").members().len(), 4);
        let lines = describe(&old, &state);
        assert!(lines.contains(
            &"- signing computer laptop: its key stops signing; what it signed is signed again \
              with the recovery key"
                .to_owned()
        ));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("~ pi: node policy") && l.ends_with("with the recovery key")),
            "{lines:?}"
        );
        assert!(
            signers::remove(&mut state, &recovery, &name("laptop"), Timestamp::now(),).is_err()
        );
    }

    #[test]
    fn a_pushed_state_carries_its_revision_and_follows_the_held_anchors() {
        let (_tmp, dir) = temp_dir("signer-pushed");
        let (site, state, laptop) = with_laptop(&dir);
        let bytes = crate::dir::site_bytes(&state).expect("bytes");
        let signature = pushed::sign(&bytes, 7, &laptop).expect("signed");
        let verified = pushed::verify(&bytes, &signature).expect("verified");
        assert_eq!(verified.revision, 7);
        assert!(matches!(verified.signer, Signer::SigningKey(_)));

        let mut changed = bytes.clone();
        changed.insert(1, b' ');
        assert!(pushed::verify(&changed, &signature).is_err());

        // The anchors held before the update follow to the new ones through it
        let held = site.load().expect("load").trust_anchors;
        pushed::follows(&held, &state).expect("follows");
        pushed::follows(&state.trust_anchors, &state).expect("same list");
        let mut without = state.clone();
        without.trust_update = None;
        assert!(pushed::follows(&held, &without).is_err());

        // A list the site's recovery key did not sign does not follow, even signed consistently
        let mut forged = state.clone();
        let other = RecoveryKeyPair::generate().expect("key");
        forged.trust_anchors = held.clone();
        forged.trust_anchors.recovery_key = other.doc();
        forged.trust_update = None;
        signers::add(
            &mut forged,
            &other,
            new_signer_id().expect("id"),
            name("intruder"),
            SignerKeyPair::generate().expect("key").public_key(),
        )
        .expect("consistent");
        assert!(pushed::follows(&held, &forged).is_err());
        let forged_bytes = crate::dir::site_bytes(&forged).expect("bytes");
        let forged_sig = pushed::sign(&forged_bytes, 8, &other).expect("signed");
        // Its signature is consistent with its own anchors; only `follows` refuses it
        assert!(pushed::verify(&forged_bytes, &forged_sig).is_ok());
    }

    #[test]
    fn the_copy_keeps_its_signature_beside_it() {
        let (_tmp, dir) = temp_dir("signer-copy");
        let (site, state, laptop) = with_laptop(&dir);
        let bytes = crate::dir::site_bytes(&state).expect("bytes");
        let signature = pushed::sign(&bytes, 1, &laptop).expect("signed");
        site.save_copy(&bytes, Some(&signature)).expect("saved");
        let (read, sig) = site.load_copy().expect("loaded");
        assert_eq!(read, bytes);
        assert_eq!(sig.as_ref(), Some(&signature));
        site.save(&state).expect("saved without a Hub");
        assert_eq!(site.load_copy().expect("loaded").1, None);
    }

    #[test]
    fn the_signing_key_is_made_once() {
        let (_tmp, dir) = temp_dir("signer-key");
        let computer = SiteDir::open_for_signer(&dir).expect("open");
        assert!(computer.signer_key().expect("read").is_none());
        let (key, created) = computer.ensure_signer_key().expect("made");
        assert!(created);
        let (again, created) = computer.ensure_signer_key().expect("read");
        assert!(!created);
        assert_eq!(key.public_key(), again.public_key());
        let mode = std::fs::metadata(dir.join(crate::dir::SIGNER_FILE))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A directory with neither a key the anchors name nor the recovery key cannot sign
        let (_other_tmp, other) = temp_dir("signer-key-site");
        let (_site, state) = site(&other);
        assert!(computer.key(&state.trust_anchors).is_err());
    }
}

/// Replacing the recovery key (design/site.md section 3.2).
mod handover {
    use nett_trust::anchors::TrustAnchors;
    use nett_trust::keys::{Algorithm, KeyKind};
    use nett_trust::signed::SignedPayload;
    use nett_trust::signing::{SignerKey, SignerKeyPair};
    use nett_trust::update::MAX_HANDOVERS;

    use super::*;
    use crate::dir::{RECOVERY_FILE, SIGNER_FILE, new_signer_id};
    use crate::pushed;
    use crate::signers::{self, NewSigner, SiteKey};

    fn artifacts(state: &State) -> Vec<(String, u64, &SignedPayload)> {
        let mut all = Vec::new();
        for (n, m) in &state.machines {
            if let Some(p) = &m.policy {
                all.push((format!("{n} policy"), p.version, &p.material.policy));
            }
            if let Some(p) = m.enrollment.as_ref().and_then(|e| e.policy.as_ref()) {
                all.push((format!("{n} waiting policy"), p.version, &p.signed));
            }
            if let Some(r) = &m.routes_signed {
                all.push((format!("{n} routes"), r.version, &r.signed));
            }
        }
        if let Some(r) = &state.access_rules {
            all.push(("rules".to_owned(), r.version, &r.signed));
        }
        all
    }

    /// The names of the artifacts the site's trust anchors do not verify.
    fn unsigned(state: &State) -> Vec<String> {
        let anchors = TrustAnchors::from_doc(&state.trust_anchors).expect("anchors");
        artifacts(state)
            .into_iter()
            .filter(|(_, _, signed)| signed.verify(&anchors).is_err())
            .map(|(what, _, _)| what)
            .collect()
    }

    /// Adds a signing computer with a key of the earlier kind, as a release before 0.20 did.
    fn add_earlier(
        site: &SiteDir,
        state: &mut State,
        n: &str,
    ) -> (nett_core::id::SignerId, SignerKeyPair) {
        let key = SignerKeyPair::generate_earlier().expect("key");
        let id = new_signer_id().expect("id");
        let recovery = recovery(site, state);
        signers::add(state, &recovery, id.clone(), name(n), key.public_key()).expect("added");
        (id, key)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .expect("the site directory")
            .map(|e| e.expect("entry").file_name().into_string().expect("name"))
            .filter(|n| n.contains(".key") || n.contains(".pk8"))
            .collect();
        names.sort();
        names
    }

    /// A site of the earlier kind as an existing user has it: `desk` is this computer, `laptop` the
    /// other one, `nas` joined through the Hub with a proof, and `box` waits to join.
    fn existing(dir: &Path) -> (SiteDir, State, nett_core::id::SignerId) {
        let (site, mut state) = earlier_site(dir);
        let (desk, key) = add_earlier(&site, &mut state, "desk");
        std::fs::write(dir.join("signer.pk8"), &*key.to_file()).expect("signer.pk8");
        let (laptop, laptop_key) = add_earlier(&site, &mut state, "laptop");
        state
            .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
            .expect("allowed");
        state
            .set_routes(
                &name("nas"),
                vec!["192.168.2.0/24".parse().expect("prefix")],
            )
            .expect("routes");
        let laptop = SignerKey {
            id: laptop,
            key: laptop_key,
        };
        sign(&mut state, &laptop, Timestamp::now(), &[]).expect("laptop signs");
        state
            .add(
                name("box"),
                MachineOptions::default(),
                new_node_id().expect("id"),
            )
            .expect("add");
        awaiting(&mut state, "box");
        signed(&site, &mut state);
        (site, state, desk)
    }

    #[test]
    fn a_site_of_the_earlier_kind_gets_hybrid_keys() {
        let (_tmp, dir) = temp_dir("handover");
        let (site, mut state, desk) = existing(&dir);
        let old = state.clone();
        let present = recovery(&site, &state);
        let (own, created) = site.ensure_signer_key().expect("own key");
        assert!(created);
        assert_eq!(
            files(&dir),
            ["recovery.pk8", "signer.key", "signer.pk8"],
            "a new signing key does not touch the one in use"
        );
        assert!(matches!(
            site.key(&old.trust_anchors).expect("key"),
            SiteKey::Signer(k) if k.id == desk && k.key.alg() == Algorithm::Es256
        ));
        let next = site.next_recovery_key().expect("next");
        assert_eq!(
            site.next_recovery_key().expect("again").doc(),
            next.doc(),
            "an interrupted command goes on with the same key"
        );
        assert!(!site.settle_keys(&old.trust_anchors).expect("nothing yet"));
        assert_eq!(files(&dir).len(), 4);

        let own = NewSigner {
            replaces: desk,
            id: new_signer_id().expect("id"),
            key: &own,
        };
        signers::replace_recovery_key(&mut state, &present, &next, Some(&own), Timestamp::now())
            .expect("replaced");
        assert_eq!(state.trust_anchors.version, 4);
        assert_eq!(state.trust_anchors.kind(), KeyKind::Hybrid);
        assert_eq!(state.trust_handovers.len(), 1);
        assert!(state.trust_update.is_none());
        let names: Vec<_> = state
            .trust_anchors
            .signers
            .iter()
            .map(|s| &s.name)
            .collect();
        assert_eq!(names, [&name("desk")]);
        // Everything is signed again, each with a higher version than the machines hold
        assert!(unsigned(&state).is_empty(), "{:?}", unsigned(&state));
        let before = artifacts(&old);
        assert_eq!(before.len(), 6);
        for ((what, was, _), (_, now, _)) in before.iter().zip(artifacts(&state)) {
            assert!(now > *was, "{what}: v{was} -> v{now}");
        }
        // Joined machines' policies hold their keys, and need no proof
        for n in ["edge-vps", "mac", "nas"] {
            let policy = state.machine(&name(n)).expect("machine").policy.as_ref();
            assert!(policy.expect("signed").material.proof.is_none());
            assert_eq!(admitted(&state, n).members().len(), 3);
        }
        // The token names the list of before
        let waiting = state
            .machine(&name("box"))
            .expect("box")
            .enrollment
            .as_ref();
        assert_eq!(waiting.expect("waits").expires_at, 0);

        assert_eq!(
            describe(&old, &state),
            [
                "~ trust anchors v3 -> v4, signed by the present and the new recovery key",
                "~ the recovery key: a new one, P-384 and SLH-DSA; the present one stops counting, \
                 and everything is signed again",
                "~ signing computer desk: a new key, P-384 and SLH-DSA",
                "- signing computer laptop: its key is of the earlier kind and stops signing; add \
                 it again with the line `nett site signer key` prints there",
                "~ box: its token to join stops working; `nett site invite box` prints a new one",
                "~ edge-vps: node policy v1 -> v2, signed again with the new recovery key",
                "~ mac: node policy v1 -> v2, signed again with the new recovery key",
                "~ nas: node policy v1 -> v2, signed again with the new recovery key",
                "~ nas.routes v1 -> v2, signed again with the new recovery key",
                "Access rules v1 -> v2, signed again with the new recovery key",
            ]
        );

        // Whoever holds the list of before follows, and this computer signs before and after the
        // files are settled
        pushed::follows(&old.trust_anchors, &state).expect("follows");
        let signs = |site: &SiteDir| {
            matches!(
                site.key(&state.trust_anchors).expect("key"),
                SiteKey::Signer(k) if k.id == own.id && k.key.alg() == Algorithm::Hybrid
            )
        };
        assert!(signs(&site));
        assert_eq!(recovery(&site, &state).doc(), next.doc());
        assert!(site.settle_keys(&state.trust_anchors).expect("settled"));
        assert_eq!(files(&dir), [RECOVERY_FILE, SIGNER_FILE]);
        assert!(!site.settle_keys(&state.trust_anchors).expect("once"));
        assert!(signs(&site));
        assert_eq!(recovery(&site, &state).doc(), next.doc());

        // A new token carries a key of the site's kind, and its policy is signed again
        awaiting(&mut state, "box");
        signed(&site, &mut state);
        assert!(unsigned(&state).is_empty());
    }

    #[test]
    fn a_hybrid_recovery_key_is_replaced_and_the_computers_stay() {
        let (_tmp, dir) = temp_dir("handover-again");
        let (site, mut state) = site(&dir);
        let laptop = SignerKey {
            id: new_signer_id().expect("id"),
            key: SignerKeyPair::generate().expect("key"),
        };
        let present = recovery(&site, &state);
        let public = laptop.key.public_key();
        signers::add(
            &mut state,
            &present,
            laptop.id.clone(),
            name("laptop"),
            public,
        )
        .expect("added");
        sign(&mut state, &laptop, Timestamp::now(), &[]).expect("laptop signs");
        let old = state.clone();
        let next = site.next_recovery_key().expect("next");
        // The handovers a site keeps are the last ones: older ones are for machines away longer
        state.trust_handovers = (0..MAX_HANDOVERS)
            .map(|_| state.trust_update.clone().expect("an update"))
            .collect();
        signers::replace_recovery_key(&mut state, &present, &next, None, Timestamp::now())
            .expect("replaced");
        assert_eq!(state.trust_handovers.len(), MAX_HANDOVERS);
        assert_ne!(state.trust_handovers.last(), old.trust_update.as_ref());
        assert_eq!(state.trust_anchors.signers, old.trust_anchors.signers);
        assert!(unsigned(&state).is_empty());
        // What the laptop signed still counts, so it stays
        assert_eq!(state.machines, old.machines);
        assert_eq!(
            describe(&old, &state)[..2],
            [
                "~ trust anchors v2 -> v3, signed by the present and the new recovery key",
                "~ the recovery key: a new one, P-384 and SLH-DSA; the present one stops counting, \
                 and everything is signed again",
            ]
        );
        assert!(site.settle_keys(&state.trust_anchors).expect("settled"));
        assert_eq!(files(&dir), [RECOVERY_FILE]);
        assert_eq!(recovery(&site, &state).doc(), next.doc());
        // The key of before replaces nothing any more
        let third = RecoveryKeyPair::generate().expect("key");
        assert!(
            signers::replace_recovery_key(&mut state, &present, &third, None, Timestamp::now())
                .is_err()
        );
    }

    /// With hybrid keys, a machine that joined through the Hub gets a policy with its keys at the
    /// next change, and the proof it brought is needed only until then.
    #[test]
    fn a_joined_machines_policy_is_signed_again_with_its_keys() {
        let (_tmp, dir) = temp_dir("enrolled-hybrid");
        let (site, mut state) = site(&dir);
        state
            .add(
                name("box"),
                MachineOptions::default(),
                new_node_id().expect("id"),
            )
            .expect("add");
        let key = awaiting(&mut state, "box");
        signed(&site, &mut state);
        let material = joined(&state, "box", &key, keys(7));
        crate::updates::record_enrollment(&mut state, &material).expect("recorded");
        assert_eq!(admitted(&state, "mac").members().len(), 4);
        let version = |s: &State| {
            let p = s.machine(&name("box")).expect("box").policy.clone();
            let p = p.expect("signed");
            (p.version, p.material.proof.is_some())
        };
        assert_eq!(version(&state), (1, true));
        let before = state.clone();
        signed(&site, &mut state);
        assert_eq!(version(&state), (2, false));
        assert_eq!(admitted(&state, "mac").members().len(), 4);
        assert_eq!(
            describe(&before, &state),
            ["~ box: node policy v1 -> v2, signed again with the keys it joined with"]
        );
        let after = state.clone();
        signed(&site, &mut state);
        assert_eq!(state, after);
    }
}

/// The state of a linked site with two machines and a rule, as nett 0.18.0 wrote it, is read, and
/// written back unchanged: signing computers and a Hub still on that release go on reading it.
#[test]
fn a_site_of_an_earlier_release_is_read_and_written_back_the_same() {
    let written = include_str!("../tests/data/state-0.18.0.json");
    let state = State::from_json(written.as_bytes()).expect("a site of 0.18.0");
    let key = state.backup_key.as_ref().expect("a backup key");
    assert!(!key.is_post_quantum());
    assert_eq!(
        serde_json::to_string_pretty(&state).expect("json").trim(),
        written.trim()
    );
}
