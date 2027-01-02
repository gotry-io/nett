//! End-to-end test of the node gateway (design/hub.md section 5): the Hub terminates TLS itself on
//! 127.0.0.1 (test certificate, verified by fingerprint), and a real nett-node session connects: it
//! receives the desired state, writes it as the desired state file and acknowledges; after the site
//! changes it receives a new one. Identities not in the site, mismatched node IDs and a wrong Hub
//! public key all fail to connect.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::StatusCode;
use nett_hub::hub::Hub;
use nett_mesh::config::DesiredMeshDoc;
use nett_node::config::HubConfig;
use nett_node::session::{Exit, Node, SessionError};
use nett_proto::token::Bytes32;
use nett_proto::v1::ErrorCode;
use x25519_dalek::{PublicKey, StaticSecret};

use common::*;

fn node(url: &str, node_id: &str, identity: StaticSecret, dir: &Path) -> Node {
    Node {
        config: HubConfig {
            url: url.to_owned(),
            hub_key: Bytes32(PublicKey::from(&StaticSecret::from([200; 32])).to_bytes()),
            node_id: node_id.to_owned(),
            tls_fingerprint: Some(Bytes32(cert_fingerprint())),
        },
        identity,
        desired: dir.join("desired.json"),
        // No mesh: after the desired state is written it is acknowledged as pending
        mesh: no_mesh(),
        upgrader: None,
        link: std::sync::Arc::new(nett_node::fetch::HubLink::new()),
        services: None,
    }
}

/// Waits until the Hub records that this machine acknowledged `generation`.
async fn acked(hub: &Hub, node_id: &str, generation: i64) -> nett_hub::db::NodeRow {
    for _ in 0..200 {
        if let Some(row) = hub
            .db
            .nodes()
            .await
            .expect("nodes")
            .into_iter()
            .find(|r| r.node_id == node_id && r.applied_generation == Some(generation))
        {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{node_id} did not acknowledge generation {generation}");
}

fn written(path: &PathBuf) -> DesiredMeshDoc {
    serde_json::from_slice(&std::fs::read(path).expect("desired state written")).expect("valid")
}

#[tokio::test]
async fn nodes_receive_apply_and_acknowledge_the_desired_state() {
    // The Hub's address must be fixed before linking: reserve a port first
    let (hub, app, token, site, mut state, _linked_tmp) =
        linked("gateway", "https://127.0.0.1").await;
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    let url = serve(hub.clone()).await;
    let (_dir_tmp, dir) = temp_dir("gateway-mac");
    let mac = state
        .machine(&name("mac"))
        .expect("mac")
        .node_id
        .to_string();

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let agent = node(&url, &mac, identity(2), &dir);
    let task = tokio::spawn(nett_node::session::run(agent, async move {
        stopped.await.ok();
    }));

    let row = acked(&hub, &mac, 1).await;
    assert_eq!(row.ack_result.as_deref(), Some("pending"), "no mesh here");
    assert_eq!(row.platform.as_deref().map(|p| p.contains('-')), Some(true));
    let expected = nett_site::compose::desired(&state, &name("mac"))
        .expect("composed")
        .expect("signed");
    assert_eq!(written(&dir.join("desired.json")), expected);

    // Site changes: the Hub sends down a new one
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    acked(&hub, &mac, 2).await;
    let doc = written(&dir.join("desired.json"));
    assert!(doc.access_rules.is_some());
    assert_eq!(
        doc,
        nett_site::compose::desired(&state, &name("mac"))
            .expect("composed")
            .expect("signed")
    );
    assert!(hub.online().await.iter().any(|n| n.as_str() == mac));

    stop.send(()).ok();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the node stops")
        .expect("no panic");
}

#[tokio::test]
async fn unknown_or_mismatched_machines_are_refused() {
    let (hub, app, token, site, state, _linked_tmp) =
        linked("gateway-refuse", "https://127.0.0.1").await;
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    let url = serve(hub.clone()).await;
    let (_dir_tmp, dir) = temp_dir("gateway-refuse-node");
    let mac = state
        .machine(&name("mac"))
        .expect("mac")
        .node_id
        .to_string();
    let nas = state
        .machine(&name("nas"))
        .expect("nas")
        .node_id
        .to_string();

    let refused = |r: Result<nett_node::session::Exit, SessionError>| match r {
        Err(SessionError::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    };
    // An identity not in the site
    assert_eq!(
        refused(
            node(&url, &mac, identity(9), &dir)
                .session(&mut None, &nett_node::coord::Coordination::start(no_mesh()))
                .await
        ),
        ErrorCode::NodeUnknown
    );
    // mac's identity impersonates nas
    assert_eq!(
        refused(
            node(&url, &nas, identity(2), &dir)
                .session(&mut None, &nett_node::coord::Coordination::start(no_mesh()))
                .await
        ),
        ErrorCode::NodeUnknown
    );
    // Wrong Hub public key: the handshake fails
    let mut wrong = node(&url, &mac, identity(2), &dir);
    wrong.config.hub_key = Bytes32([7; 32]);
    assert!(matches!(
        wrong
            .session(&mut None, &nett_node::coord::Coordination::start(no_mesh()))
            .await,
        Err(SessionError::Connect(_))
    ));
    // Wrong certificate fingerprint: TLS fails
    let mut wrong = node(&url, &mac, identity(2), &dir);
    wrong.config.tls_fingerprint = Some(Bytes32([1; 32]));
    assert!(matches!(
        wrong
            .session(&mut None, &nett_node::coord::Coordination::start(no_mesh()))
            .await,
        Err(SessionError::Connect(_))
    ));
    assert!(!dir.join("desired.json").exists());
}

#[tokio::test]
async fn release_manifests_reach_connected_nodes_and_their_answers_are_kept() {
    let (hub, app, token, site, state, _linked_tmp) =
        linked("gateway-release", "https://127.0.0.1").await;
    assert_eq!(push(&app, &token, &site, &state).await.0, StatusCode::OK);
    let url = serve(hub.clone()).await;
    let (_dir_tmp, dir) = temp_dir("gateway-release-mac");
    let mac = state
        .machine(&name("mac"))
        .expect("mac")
        .node_id
        .to_string();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(nett_node::session::run(
        node(&url, &mac, identity(2), &dir),
        async move {
            stopped.await.ok();
        },
    ));
    acked(&hub, &mac, 1).await;

    // A manifest that does not parse is not taken
    assert!(
        hub.take_release(b"{\"version\": \"1\"}".to_vec())
            .await
            .is_err()
    );
    // A new release reaches a connected node once the user approved its upgrade (ADR 0027); this
    // one does not upgrade itself. Nothing serves its program, so the Hub does not hold it and
    // relays the manifest all the same
    let manifest = common::release_key().manifest(
        "9.9.9".parse().expect("version"),
        "x86_64-unknown-linux-musl",
        "https://127.0.0.1:9/dl/nett-9.9.9-x86_64-unknown-linux-musl",
        b"program",
    );
    let missing = hub.take_release(manifest).await.expect("manifest");
    assert_eq!(missing.len(), 1, "{missing:?}");
    let answered = async || {
        hub.db
            .nodes()
            .await
            .expect("nodes")
            .into_iter()
            .find(|r| r.node_id == mac && r.upgrade_result.is_some())
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        answered().await.is_none(),
        "not relayed before it is approved"
    );
    let mut approved = state.clone();
    approved
        .approve_upgrade("9.9.9".parse().expect("version"), &[name("mac")], false)
        .expect("approve");
    assert_eq!(push(&app, &token, &site, &approved).await.0, StatusCode::OK);
    let mut answer = None;
    for _ in 0..200 {
        answer = answered().await;
        if answer.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let row = answer.expect("the node answered the release");
    assert_eq!(row.upgrade_result.as_deref(), Some("rejected"));
    assert_eq!(
        row.upgrade_reason.as_deref(),
        Some("9.9.9 is available; this machine does not upgrade itself")
    );
    // The answer appears in the site status
    let (_, body) = call(&app, "GET", "/api/v1/site/status", Some(&token), vec![]).await;
    let status: nett_proto::api::StatusResponse = serde_json::from_slice(&body).expect("status");
    let m = status
        .machines
        .iter()
        .find(|m| m.name == "mac")
        .expect("mac");
    assert_eq!(m.upgrade_result.as_deref(), Some("rejected"));

    stop.send(()).ok();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the node stops")
        .expect("no panic");
}

/// The Hub holds the verified programs of the current release before it relays the manifest, and a
/// node fetches one over its session (ADR 0025); a program the Hub does not hold is answered with
/// `NOT_FOUND`, which leaves the node to fetch it from its URL
#[tokio::test]
async fn nodes_fetch_the_program_of_a_release_from_the_hub() {
    let (hub, app, token, site, state, linked_tmp) =
        linked("gateway-program", "https://127.0.0.1").await;
    assert_eq!(push(&app, &token, &site, &state).await.0, StatusCode::OK);
    let target = "x86_64-unknown-linux-musl";
    let version: nett_trust::release::Version = "9.9.9".parse().expect("version");
    // Several parts, the last one shorter
    let program: Vec<u8> = (0..150_000u32).map(|i| (i % 253) as u8).collect();
    let minisig2 = common::mirrored(linked_tmp.path(), version, target, &program);
    let releases = linked_tmp.path().join(nett_hub::mirror::DIR);
    std::fs::write(
        releases.join("nett-9.9.8-x86_64-unknown-linux-musl"),
        b"older",
    )
    .expect("older");
    let manifest = release_key().manifest(version, target, "https://127.0.0.1:9/nett", &program);
    let missing = hub.take_release(manifest).await.expect("manifest");
    assert!(missing.is_empty(), "{missing:?}");
    // Only the current version is kept
    assert!(
        !releases
            .join("nett-9.9.8-x86_64-unknown-linux-musl")
            .exists()
    );

    let url = serve(hub.clone()).await;
    let (_dir_tmp, dir) = temp_dir("gateway-program-mac");
    let mac = state
        .machine(&name("mac"))
        .expect("mac")
        .node_id
        .to_string();
    let node = node(&url, &mac, identity(2), &dir);
    let link = node.link.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(nett_node::session::run(node, async move {
        stopped.await.ok();
    }));
    acked(&hub, &mac, 1).await;

    let path = dir.join("nett.new");
    let mut file = nett_node::fetch::ProgramFile::create(&path).expect("file");
    let sent = nett_node::fetch::from_hub(&link, "9.9.9", target, &mut file)
        .await
        .expect("fetched from the Hub");
    file.finish().expect("written");
    assert_eq!(sent, Some(minisig2), "its signature comes with it");
    assert_eq!(std::fs::read(&path).expect("read"), program);

    for (version, target) in [("9.9.8", target), ("9.9.9", "aarch64-apple-darwin")] {
        let mut file = nett_node::fetch::ProgramFile::create(&path).expect("file");
        let result = nett_node::fetch::from_hub(&link, version, target, &mut file).await;
        assert!(
            matches!(&result, Err(nett_node::fetch::FetchError::Unavailable(r)) if r.contains("does not hold")),
            "{result:?}"
        );
    }

    stop.send(()).ok();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the node stops")
        .expect("no panic");
}

/// A coordination with the mesh replaced by channels the test holds: what the mesh
/// would send, and what it would receive.
fn coordination() -> (
    nett_node::coord::Coordination,
    tokio::sync::mpsc::Sender<nett_mesh::coord::PathSwitchLine>,
    tokio::sync::mpsc::Receiver<nett_mesh::coord::PathSwitchLine>,
) {
    let (hub, _) = tokio::sync::watch::channel(false);
    let (to_mesh, received) = tokio::sync::mpsc::channel(16);
    let (sent, from_mesh) = tokio::sync::mpsc::channel(16);
    (
        nett_node::coord::Coordination {
            hub,
            to_mesh,
            from_mesh: tokio::sync::Mutex::new(from_mesh),
        },
        sent,
        received,
    )
}

/// Switch messages between two dial-only members pass through the Hub (design/mesh.md section 8.4),
/// and only between members the site connects.
#[tokio::test]
async fn switch_messages_pass_between_connected_members() {
    let (hub, app, token, site, mut state, _linked_tmp) =
        linked("gateway-switch", "https://127.0.0.1").await;
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    let url = serve(hub.clone()).await;
    let id = |n: &str| state.machine(&name(n)).expect("machine").node_id.clone();
    let (mac, nas) = (id("mac"), id("nas"));

    let mut ends = Vec::new();
    for (n, key) in [("mac", 2), ("nas", 3)] {
        let (_dir_tmp, dir) = temp_dir(&format!("gateway-switch-{n}"));
        let agent = node(&url, id(n).as_str(), identity(key), &dir);
        let (coordination, sent, received) = coordination();
        tokio::spawn(async move { agent.session(&mut None, &coordination).await });
        ends.push((sent, received));
    }
    for _ in 0..200 {
        let online = hub.online().await;
        if online.contains(&mac) && online.contains(&nas) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (mac_sends, _) = &ends[0];
    mac_sends
        .send(nett_mesh::coord::PathSwitchLine {
            peer: nas.clone(),
            message: vec![1, 2, 3],
        })
        .await
        .expect("queued");
    let got = tokio::time::timeout(Duration::from_secs(5), ends[1].1.recv())
        .await
        .expect("delivered in time")
        .expect("open");
    assert_eq!(got.peer, mac, "the receiver learns who sent it");
    assert_eq!(got.message, vec![1, 2, 3]);

    // Without the rule there is no connection between the two: the Hub does not pass it on
    state.rules.clear();
    resign(&site, &mut state);
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    ends[0]
        .0
        .send(nett_mesh::coord::PathSwitchLine {
            peer: nas.clone(),
            message: vec![4],
        })
        .await
        .expect("queued");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), ends[1].1.recv())
            .await
            .is_err(),
        "not passed on between members the site does not connect"
    );
}

/// A line between a machine and the Hub that, once `held`, takes nothing more of what the Hub sends
/// and still passes what the machine sends, as a slow one does while its buffers are full.
async fn line(hub: &str, held: tokio::sync::watch::Receiver<bool>) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let to = hub.trim_start_matches("https://").to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        loop {
            let (near, _) = listener.accept().await.expect("accept");
            let far = tokio::net::TcpStream::connect(&to).await.expect("the Hub");
            let ((mut from_node, mut to_node), (mut from_hub, mut to_hub)) =
                (near.into_split(), far.into_split());
            let mut held = held.clone();
            tokio::spawn(async move { tokio::io::copy(&mut from_node, &mut to_hub).await });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while held.wait_for(|held| !held).await.is_ok() {
                    match from_hub.read(&mut buf).await {
                        Ok(n) if n > 0 && to_node.write_all(&buf[..n]).await.is_ok() => {}
                        _ => break,
                    }
                }
            });
        }
    });
    format!("https://127.0.0.1:{port}")
}

/// The Hub keeps reading a machine whose line takes nothing more of the program being sent to it: its
/// pings count, so a download over a slow line is not cut off as a machine gone silent, and what it
/// sends for other members goes on (protocol.md section 8).
#[tokio::test]
async fn a_machine_is_heard_while_a_program_waits_for_its_line() {
    let (hub, app, token, site, mut state, linked_tmp) =
        linked("gateway-slow", "https://127.0.0.1").await;
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    assert_eq!(push(&app, &token, &site, &state).await.0, StatusCode::OK);
    let target = "x86_64-unknown-linux-musl";
    let version: nett_trust::release::Version = "9.9.9".parse().expect("version");
    // More than the sockets' buffers on the way hold
    let program = vec![7u8; nett_trust::release::MAX_PROGRAM_BYTES];
    common::mirrored(linked_tmp.path(), version, target, &program);
    let manifest = release_key().manifest(version, target, "https://127.0.0.1:9/nett", &program);
    assert!(hub.take_release(manifest).await.expect("held").is_empty());

    let direct = serve(hub.clone()).await;
    let (hold, held) = tokio::sync::watch::channel(false);
    let slow = line(&direct, held).await;
    let mut ends = Vec::new();
    let mut links = Vec::new();
    for (n, key, url) in [("mac", 2, &slow), ("nas", 3, &direct)] {
        let (tmp, dir) = temp_dir(&format!("gateway-slow-{n}"));
        let id = state.machine(&name(n)).expect("machine").node_id.clone();
        let agent = node(url, id.as_str(), identity(key), &dir);
        links.push(agent.link.clone());
        let (coordination, sent, received) = coordination();
        tokio::spawn(async move { agent.session(&mut None, &coordination).await });
        acked(&hub, id.as_str(), 1).await;
        ends.push((id, sent, received, tmp));
    }

    let path = ends[0].3.path().join("nett.new");
    let mut file = nett_node::fetch::ProgramFile::create(&path).expect("file");
    let link = links.remove(0);
    let fetched = tokio::spawn(async move {
        nett_node::fetch::from_hub(&link, "9.9.9", target, &mut file)
            .await
            .map(|_| file.finish())
    });
    for _ in 0..200 {
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    hold.send(true).expect("the line");
    let nas = ends[1].0.clone();
    for n in 0..20u8 {
        ends[0]
            .1
            .send(nett_mesh::coord::PathSwitchLine {
                peer: nas.clone(),
                message: vec![n],
            })
            .await
            .expect("queued");
        let got = tokio::time::timeout(Duration::from_secs(5), ends[1].2.recv())
            .await
            .unwrap_or_else(|_| panic!("message {n} was not read while the line was held"))
            .expect("open");
        assert_eq!(got.message, vec![n]);
        // The Hub goes on filling the line meanwhile
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    hold.send(false).expect("the line");
    tokio::time::timeout(Duration::from_secs(60), fetched)
        .await
        .expect("in time")
        .expect("no panic")
        .expect("fetched from the Hub")
        .expect("written");
    assert!(std::fs::read(&path).expect("read") == program);
}

/// A stopping Hub says goodbye to each connected machine and records when it was last seen and the
/// disconnection before it exits.
#[tokio::test]
async fn a_stopping_hub_says_goodbye_and_records_the_disconnection() {
    let (hub, app, token, site, state, _linked_tmp) =
        linked("gateway-stop", "https://127.0.0.1").await;
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (url, hub_task) = serve_until(hub.clone(), async move {
        stopped.await.ok();
    })
    .await;
    let mac = state
        .machine(&name("mac"))
        .expect("mac")
        .node_id
        .to_string();
    let (_dir_tmp, dir) = temp_dir("gateway-stop-mac");
    let agent = node(&url, &mac, identity(2), &dir);
    let session = tokio::spawn(async move {
        let (coordination, _sent, _received) = coordination();
        agent.session(&mut None, &coordination).await
    });
    acked(&hub, &mac, 1).await;
    // Seen long ago: the Hub must record the end of the session
    hub.db.seen(&mac, 0, "0.0.0").await.expect("seen");
    let stopped_at = nett_hub::now();

    stop.send(()).ok();
    let ended = tokio::time::timeout(Duration::from_secs(5), session)
        .await
        .expect("the session ends")
        .expect("no panic");
    assert!(matches!(ended, Ok(Exit::Shutdown)), "{ended:?}");
    tokio::time::timeout(nett_hub::SHUTDOWN_GRACE + Duration::from_secs(1), hub_task)
        .await
        .expect("the Hub stops")
        .expect("no panic");
    let row = hub
        .db
        .nodes()
        .await
        .expect("nodes")
        .into_iter()
        .find(|r| r.node_id == mac)
        .expect("mac");
    assert!(row.last_seen >= stopped_at, "last seen {}", row.last_seen);
    let events = hub.db.events(&mac, 1).await.expect("events");
    assert_eq!(
        (events[0].kind.as_str(), events[0].detail.as_str()),
        ("disconnected", "the Hub is stopping")
    );
}

/// The Hub holds a release and relays it only as the user approves (design/release.md section
/// 7, ADR 0027): approved for a machine, it reaches that machine; approved for the Hub too, the Hub
/// readies its own program and holds the release for the machines until it has upgraded; a
/// program it cannot place, and a version that failed before, show as the Hub's problem.
#[tokio::test]
async fn the_hub_relays_and_upgrades_only_as_approved() {
    let (hub, app, token, site, state, linked_tmp) =
        linked("gateway-approved", "https://127.0.0.1").await;
    assert_eq!(push(&app, &token, &site, &state).await.0, StatusCode::OK);
    let version: nett_trust::release::Version = "99.0.0".parse().expect("version");
    let data = linked_tmp.path();
    let (node, hub_program) = (b"node program".to_vec(), b"hub program".to_vec());
    let mut programs = serde_json::Map::new();
    for (target, bytes) in [
        ("x86_64-unknown-linux-musl", &node),
        (common::HUB_TARGET, &hub_program),
    ] {
        common::mirrored(data, version, target, bytes);
        let entry: serde_json::Value = serde_json::from_slice(&common::release_key().manifest(
            version,
            target,
            "https://127.0.0.1:9/nett",
            bytes,
        ))
        .expect("manifest");
        programs.insert(target.into(), entry["programs"][target].clone());
    }
    let manifest = serde_json::json!({ "version": version.to_string(), "programs": programs })
        .to_string()
        .into_bytes();
    let mac = state.machine(&name("mac")).expect("mac").node_id.clone();
    let status = async || -> nett_proto::api::StatusResponse {
        let (_, body) = call(&app, "GET", "/api/v1/site/status", Some(&token), vec![]).await;
        serde_json::from_slice(&body).expect("status")
    };

    // Held and shown, relayed to no one, and the Hub stays
    assert!(
        hub.take_release(manifest.clone())
            .await
            .expect("manifest")
            .is_empty()
    );
    assert_eq!(status().await.release.as_deref(), Some("99.0.0"));
    assert!(hub.release_for(&mac).await.is_none());
    assert!(hub.upgrade_ready().borrow().is_none());
    assert!(!data.join("nett-hub.new").exists());

    // Approved for mac alone: relayed to mac, and the Hub stays
    let mut approved = state.clone();
    approved
        .approve_upgrade(version, &[name("mac")], false)
        .expect("approve");
    assert_eq!(push(&app, &token, &site, &approved).await.0, StatusCode::OK);
    assert_eq!(
        hub.release_for(&mac).await.map(|r| r.version),
        Some(version)
    );
    assert!(hub.upgrade_ready().borrow().is_none());

    // Approved for the Hub too, where its program cannot be placed yet: the Hub says why and holds
    // the release for mac, since it upgrades first
    std::fs::create_dir_all(data.join("nett-hub.new/in-the-way")).expect("in the way");
    approved
        .approve_upgrade(version, &[], true)
        .expect("approve the Hub");
    assert_eq!(push(&app, &token, &site, &approved).await.0, StatusCode::OK);
    assert!(hub.upgrade_ready().borrow().is_none());
    assert!(hub.release_for(&mac).await.is_none());
    let problem = status().await.hub_upgrade.expect("a problem");
    assert!(
        problem.starts_with("99.0.0: not placed yet (copying"),
        "{problem}"
    );

    // Taken again with the way clear: readied for the Hub's upgrade, still held for mac
    std::fs::remove_dir_all(data.join("nett-hub.new")).expect("out of the way");
    assert!(
        hub.take_release(manifest.clone())
            .await
            .expect("manifest")
            .is_empty()
    );
    let ready = hub.upgrade_ready().borrow().clone().expect("readied");
    assert_eq!(ready.version, version);
    for text in [&ready.signatures.minisig, &ready.signatures.minisig2] {
        assert!(text.contains(&format!("nett-{version}-{}", common::HUB_TARGET)));
    }
    assert_eq!(
        std::fs::read(data.join("nett-hub.new")).expect("readied"),
        hub_program
    );
    assert!(hub.release_for(&mac).await.is_none());
    assert_eq!(status().await.hub_upgrade, None);

    // A version that failed for the Hub is not tried again: the machines get it
    std::fs::write(
        data.join("upgrade.json"),
        br#"{"failed": {"99.0.0": "nett-hub 99.0.0 started 3 times without settling; back to 0.5.0"}}"#,
    )
    .expect("record");
    assert_eq!(
        hub.release_for(&mac).await.map(|r| r.version),
        Some(version)
    );
    assert_eq!(
        status().await.hub_upgrade.as_deref(),
        Some("99.0.0: nett-hub 99.0.0 started 3 times without settling; back to 0.5.0")
    );

    // A release with no program for the Hub, approved for the Hub and mac: mac gets it
    let next: nett_trust::release::Version = "99.1.0".parse().expect("version");
    let target = "x86_64-unknown-linux-musl";
    common::mirrored(data, next, target, &node);
    let manifest = common::release_key().manifest(next, target, "https://127.0.0.1:9/nett", &node);
    assert!(
        hub.take_release(manifest)
            .await
            .expect("manifest")
            .is_empty()
    );
    approved
        .approve_upgrade(next, &[name("mac")], true)
        .expect("approve");
    assert_eq!(push(&app, &token, &site, &approved).await.0, StatusCode::OK);
    assert_eq!(hub.release_for(&mac).await.map(|r| r.version), Some(next));
}

/// A mesh that reports the status it holds.
struct Reporting(serde_json::Value);

impl nett_mesh::status::StatusSource for Reporting {
    fn snapshot(&self) -> Option<nett_mesh::status::StatusDoc> {
        Some(serde_json::from_value(self.0.clone()).expect("a status"))
    }
    fn reload(&self) -> Option<nett_mesh::status::ReloadOutcome> {
        None
    }
    fn coordinate(&self, _: std::os::unix::net::UnixStream) -> std::io::Result<()> {
        Err(std::io::Error::other("no coordination in this test"))
    }
    fn whois(&self, _: std::net::IpAddr) -> Option<nett_mesh::status::Whois> {
        None
    }
    fn probe(&self, _: nett_core::id::NodeId) -> Option<Option<usize>> {
        None
    }
}

/// A relay that starts again reports before nett-relay has told it the certificate, and may report
/// before its interface is up: what it does not know yet takes no path from the other members. A new
/// certificate replaces the one the Hub knows, and a machine that runs no relay has none.
#[tokio::test]
async fn a_relay_that_starts_again_keeps_its_learned_certificate_and_port() {
    use nett_core::transport::CertFingerprint;
    use nett_mesh::config::Candidate;

    let (hub, app, token, site, mut state, _linked_tmp) =
        linked("relearn", "https://127.0.0.1").await;
    let vps = state
        .machine(&name("edge-vps"))
        .expect("edge-vps")
        .node_id
        .clone();
    let mac = state.machine(&name("mac")).expect("mac").node_id.clone();
    state
        .set_relay(
            &name("edge-vps"),
            Some(nett_site::state::RelayRole {
                port: 41822,
                tls_port: Some(443),
                fingerprint: None,
                proxy: None,
                obfs_port: None,
                quic_port: Some(443),
            }),
            nett_site::state::RelayKey([7; 32]),
            nett_mesh::config::ObfsPadding { min: 16, max: 16 },
        )
        .expect("a relay");
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    assert_eq!(push(&app, &token, &site, &state).await.0, StatusCode::OK);
    let url = serve(hub.clone()).await;

    // One session of the relay's machine that reports this status; returns once the Hub has it
    let session = async |relay: serde_json::Value, listen_port: Option<u16>| {
        let (_dir_tmp, dir) = temp_dir("relearn-vps");
        let agent = Node {
            mesh: std::sync::Arc::new(Reporting(serde_json::json!({
                "v": 1, "version": "0.21.0",
                "node": {"id": vps, "name": "edge-vps", "admitted": true, "mesh": [], "edge": [],
                         "routes": [], "reachability": "public", "dataplane": "kernel",
                         "listen_port": listen_port, "nat": null, "clock_trusted": true,
                         "started_at": "2027-01-02T00:00:00Z"},
                "relay": relay,
                "config": {"applied_at": null, "access_rules_version": 1},
                "peers": [], "problems": [], "events": []
            }))),
            ..node(&url, vps.as_str(), identity(1), &dir)
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(nett_node::session::run(agent, async move {
            stopped.await.ok();
        }));
        let reported = async || {
            let rows = hub.db.nodes().await.expect("nodes");
            let status = rows
                .into_iter()
                .find(|r| r.node_id == vps.as_str())
                .and_then(|r| r.status)?;
            let status: serde_json::Value = serde_json::from_str(&status).expect("a status");
            (status["relay"]["fingerprint"] == relay["fingerprint"]
                && status["relay"].is_null() == relay.is_null()
                && status["node"]["listen_port"] == serde_json::json!(listen_port))
            .then_some(())
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while reported().await.is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the Hub has the status");
        // The session ends after the Hub has handled the report
        stop.send(()).ok();
        task.await.expect("joined");
        while hub.online().await.contains(&vps) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let relay = |fingerprint: Option<CertFingerprint>| {
        serde_json::json!({"port": 41822, "tls_port": 443, "quic_port": 443, "members": 3,
                           "links": 1, "fingerprint": fingerprint, "fetched_at": null})
    };
    // What mac is told of the relay's certificate, and what the Hub knows of the machine's port
    let known = async || {
        let current = hub.site().await.expect("site");
        let mut told: Vec<CertFingerprint> = desired(&current, &mac)
            .paths
            .into_iter()
            .flat_map(|p| p.candidates)
            .filter_map(|c| match c {
                Candidate::RelayTls {
                    fingerprint: Some(f),
                    ..
                }
                | Candidate::RelayQuic { fingerprint: f, .. } => Some(f),
                _ => None,
            })
            .collect();
        told.sort_unstable_by_key(ToString::to_string);
        told.dedup();
        let port = current
            .state
            .by_id(&vps)
            .expect("edge-vps")
            .learned
            .listen_port;
        (told, port, current.generation)
    };
    let (first, second): (CertFingerprint, CertFingerprint) = (
        format!("sha256:{}", "a".repeat(64)).parse().expect("one"),
        format!("sha256:{}", "b".repeat(64)).parse().expect("other"),
    );

    session(relay(Some(first)), Some(41820)).await;
    let (told, port, generation) = known().await;
    assert_eq!((told, port), (vec![first], Some(41820)));

    session(relay(None), None).await;
    assert_eq!(
        known().await,
        (vec![first], Some(41820), generation),
        "nothing changed for the others"
    );

    session(relay(Some(second)), Some(41900)).await;
    let (told, port, _) = known().await;
    assert_eq!((told, port), (vec![second], Some(41900)));

    session(serde_json::Value::Null, Some(41900)).await;
    let current = hub.site().await.expect("site");
    let learned = &current.state.by_id(&vps).expect("edge-vps").learned;
    assert_eq!(learned.relay_fingerprint, None);
}
