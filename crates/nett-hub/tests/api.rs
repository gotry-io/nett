//! The Hub's HTTP interface (design/hub.md section 4, section 10): temporary SQLite, called through
//! the real router. A link code can be used only once; requests with no token or a wrong token are
//! rejected; pushed signed artifacts are verified against the trust anchor pinned at link time, and
//! forgeries, version rollback, same version with different content, and restoring a revoked
//! machine are all rejected as a whole.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::StatusCode;
use nett_hub::api::MAX_LINK_BYTES;
use nett_hub::hub::MAX_LINK_REQUESTS;
use nett_proto::api::{LinkResponse, PushResponse, StatusResponse};

use common::*;

#[tokio::test]
async fn link_code_works_once() {
    let (_dir_tmp, dir) = temp_dir("link");
    let (_site, state) = site(&dir.join("site"));
    let app = nett_hub::api::router(hub(&dir, URL).await);
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body([1; 32], &state),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a wrong secret");
    let (status, body) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = serde_json::from_slice::<LinkResponse>(&body)
        .expect("token")
        .token;
    assert!(token.starts_with("nett_tok_"), "{token}");
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "used once already");
}

#[tokio::test]
async fn expired_link_code_is_refused() {
    let (_dir_tmp, dir) = temp_dir("expired");
    let (_site, state) = site(&dir.join("site"));
    let db = nett_hub::db::Db::open(&dir.join("hub.db"))
        .await
        .expect("database");
    db.set_link(URL, &nett_hub::sha256(&SECRET), nett_hub::now() - 1)
        .await
        .expect("set link");
    let hub = nett_hub::hub::Hub::load(
        db,
        x25519_dalek::StaticSecret::from([200; 32]),
        URL.into(),
        None,
        release_keys(),
        None,
    )
    .await
    .expect("hub");
    let app = nett_hub::api::router(hub);
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// JSON that parses itself again at every layer: the key is the one serde_json gives a raw value it
/// buffers, and the string under it holds the next layer under 120 arrays, inside the parser's
/// depth limit each time.
fn nested_without_bound(layers: usize) -> String {
    let mut inner = "1".to_owned();
    for _ in 0..layers {
        let text = format!("{}{inner}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        inner = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    inner
}

/// The link route parses its request before it looks at the link code, so anyone who reaches the
/// Hub can send it this, with as many layers as a link request has room for. A parser that follows
/// the layers without counting them overflows the stack, which ends the process.
#[tokio::test]
async fn a_link_request_nested_without_bound_is_refused() {
    let (_dir_tmp, dir) = temp_dir("link-nested");
    let (_site, state) = site(&dir.join("site"));
    let app = nett_hub::api::router(hub(&dir, URL).await);
    let secret = serde_json::to_string(&nett_proto::token::Bytes32(SECRET)).expect("secret");
    let body = format!(
        r#"{{"secret":{secret},"trust_anchors":{}}}"#,
        nested_without_bound(60)
    );
    assert!(body.len() <= MAX_LINK_BYTES, "the parser gets this request");
    let (status, _) = call(&app, "POST", "/api/v1/link", None, body.into_bytes()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The Hub still answers, and the link code is unused
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// Anyone who reaches the Hub can send a link request, so the Hub takes no more than one holds.
/// This one is a valid request with spaces after it: a Hub that parsed it would link.
#[tokio::test]
async fn a_link_request_over_the_size_limit_is_refused_unparsed() {
    let (_dir_tmp, dir) = temp_dir("link-large");
    let (_site, state) = site(&dir.join("site"));
    let app = nett_hub::api::router(hub(&dir, URL).await);
    let mut body = link_body(SECRET, &state);
    body.resize(MAX_LINK_BYTES + 1, b' ');
    let (status, _) = call(&app, "POST", "/api/v1/link", None, body.clone()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // One byte less is a link request, and the link code is unused
    body.truncate(MAX_LINK_BYTES);
    let (status, _) = call(&app, "POST", "/api/v1/link", None, body).await;
    assert_eq!(status, StatusCode::OK);
}

/// A body that never arrives.
fn stalled() -> Body {
    Body::from_stream(futures_util::stream::pending::<std::io::Result<Vec<u8>>>())
}

/// Slow senders hold the Hub's memory for as long as it reads them, so it reads a few link
/// requests at a time and refuses one more before reading it.
#[tokio::test]
async fn link_requests_over_the_count_limit_are_refused() {
    let (_dir_tmp, dir) = temp_dir("link-many");
    let (_site, state) = site(&dir.join("site"));
    let hub = hub(&dir, URL).await;
    let app = nett_hub::api::router(hub.clone());
    let slow: Vec<_> = (0..MAX_LINK_REQUESTS)
        .map(|_| {
            let app = app.clone();
            tokio::spawn(async move { send(&app, "POST", "/api/v1/link", None, stalled()).await })
        })
        .collect();
    while hub.links.available_permits() > 0 {
        tokio::task::yield_now().await;
    }
    let link = || {
        call(
            &app,
            "POST",
            "/api/v1/link",
            None,
            link_body(SECRET, &state),
        )
    };
    let (status, _) = link().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // When the slow ones have gone the Hub reads the next, and the link code is unused
    for request in slow {
        request.abort();
        let _ = request.await;
    }
    let (status, _) = link().await;
    assert_eq!(status, StatusCode::OK);
}

/// The Hub gives up on a link request whose body does not arrive, so a sender that says nothing
/// holds its place only for a while.
#[tokio::test]
async fn a_link_request_that_does_not_arrive_is_given_up() {
    let (_dir_tmp, dir) = temp_dir("link-stalled");
    let (_site, state) = site(&dir.join("site"));
    let app = nett_hub::api::router(hub(&dir, URL).await);
    // Nothing else runs while the Hub waits, so the paused clock moves on to the Hub's limit
    tokio::time::pause();
    let (status, _) = send(&app, "POST", "/api/v1/link", None, stalled()).await;
    tokio::time::resume();
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A request without the owner token is refused on its headers: the Hub reads no body from a
/// sender it does not know.
#[tokio::test]
async fn a_site_request_without_the_token_is_refused_before_its_body_is_read() {
    let (_hub, app, token, site, state, _linked_tmp) = linked("token-first", URL).await;
    let recovery = site.recovery().expect("recovery");
    let read = Arc::new(AtomicBool::new(false));
    // The site, in a body that notes when the Hub asks for it
    let body = || {
        let (read, push) = (read.clone(), push_body(&state, 1, &recovery));
        Body::from_stream(futures_util::stream::once(async move {
            read.store(true, Ordering::Relaxed);
            std::io::Result::Ok(push)
        }))
    };
    for t in [None, Some("nett_tok_00_wrong")] {
        let (status, _) = send(&app, "PUT", "/api/v1/site", t, body()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{t:?}");
        assert!(!read.load(Ordering::Relaxed), "{t:?}");
    }
    let (status, _) = send(&app, "PUT", "/api/v1/site", Some(&token), body()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(read.load(Ordering::Relaxed), "the owner's push is read");
}

/// Every published operation except linking and the node handshake needs the site token.
/// Check the router too, including the HTTP method and the streaming response headers.
#[tokio::test]
async fn published_owner_operations_require_authentication() {
    use axum::http::Request;
    use nett_proto::api::{CONNECT_PATH, LINK_PATH};
    use tower::ServiceExt as _;

    let (_hub, app, _token, _site, _state, _dir) = linked("openapi", URL).await;
    let api = serde_json::to_value(<nett_hub::openapi::ApiDoc as utoipa::OpenApi>::openapi())
        .expect("OpenAPI");
    for (path, operations) in api["paths"].as_object().expect("paths") {
        for (method, op) in operations.as_object().expect("operations") {
            assert!(op["x-nett-risk"].is_string(), "{method} {path}");
            if matches!(
                (method.as_str(), path.as_str()),
                ("post", LINK_PATH) | ("get", CONNECT_PATH)
            ) {
                continue;
            }
            assert_eq!(op["x-nett-scope"], "owner", "{method} {path}");
            assert_eq!(
                op["security"],
                serde_json::json!([{"owner_token": []}]),
                "{method} {path}"
            );
            let request = Request::builder()
                .method(method.to_ascii_uppercase().as_str())
                .uri(path)
                .body(Body::empty())
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }
}

/// Every route the router registers is in the OpenAPI document, so the check above covers each one.
/// The router names its paths with the constants of `nett_proto::api`.
#[test]
fn every_route_is_documented() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &str| std::fs::read_to_string(root.join(path)).expect("source");
    let constants = read("../nett-proto/src/api.rs");
    let paths: std::collections::HashMap<&str, &str> = constants
        .lines()
        .filter_map(|line| {
            let (name, value) = line.strip_prefix("pub const ")?.split_once(": &str = \"")?;
            Some((name, value.strip_suffix("\";")?))
        })
        .collect();
    let source = read("src/api.rs");
    let start = source.find("pub fn router(").expect("router");
    let body = &source[start..start + source[start..].find("\n}\n").expect("end of router")];
    let api = serde_json::to_value(<nett_hub::openapi::ApiDoc as utoipa::OpenApi>::openapi())
        .expect("OpenAPI");
    let mut routes = 0;
    for call in body.split(".route(").skip(1) {
        let (name, rest) = call.split_once(',').expect("a path and a method");
        let name = name.trim();
        let path = paths
            .get(name)
            .unwrap_or_else(|| panic!("{name} is not a path constant of nett_proto::api"));
        let method = rest.trim_start().split('(').next().expect("method");
        assert!(
            api["paths"][path][method].is_object(),
            "{method} {path} is routed but not in the OpenAPI document"
        );
        routes += 1;
    }
    let documented: usize = api["paths"]
        .as_object()
        .expect("paths")
        .values()
        .map(|operations| operations.as_object().expect("operations").len())
        .sum();
    assert_eq!(routes, documented, "routed and documented operations");
}

#[tokio::test]
async fn site_routes_need_the_owner_token() {
    let (_hub, app, token, site, state, _linked_tmp) = linked("token", URL).await;
    let body = serde_json::to_vec(&state).expect("json");
    for t in [
        None,
        Some("nett_tok_00_wrong"),
        Some(&token[..token.len() - 1]),
    ] {
        let (status, _) = call(&app, "PUT", "/api/v1/site", t, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{t:?}");
        let (status, _) = call(&app, "GET", "/api/v1/site/status", t, vec![]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{t:?}");
    }
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_push_without_a_signature_is_refused() {
    let (_hub, app, token, _site, state, _linked_tmp) = linked("unsigned", URL).await;
    let body = serde_json::to_vec(&state).expect("json");
    let (status, _) = call(&app, "PUT", "/api/v1/site", Some(&token), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, held) = call(&app, "GET", "/api/v1/site", Some(&token), vec![]).await;
    let held: nett_proto::api::SiteResponse = serde_json::from_slice(&held).expect("site");
    assert_eq!((held.revision, held.state), (0, None));
}

#[tokio::test]
async fn pushes_advance_and_status_lists_the_machines() {
    let (_hub, app, token, site, mut state, _linked_tmp) = linked("push", URL).await;
    let (status, body) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<PushResponse>(&body)
            .expect("reply")
            .generation,
        1
    );
    // Push the same version again: the generation does not change
    let (_, body) = push(&app, &token, &site, &state).await;
    assert_eq!(
        serde_json::from_slice::<PushResponse>(&body)
            .expect("reply")
            .generation,
        1
    );

    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    let (status, body) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<PushResponse>(&body)
            .expect("reply")
            .generation,
        2
    );

    let (status, body) = call(&app, "GET", "/api/v1/site/status", Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let reply: StatusResponse = serde_json::from_slice(&body).expect("status");
    assert_eq!(reply.generation, 2);
    let names: Vec<&str> = reply.machines.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["edge-vps", "mac", "nas"]);
    assert!(
        reply
            .machines
            .iter()
            .all(|m| !m.online && m.last_seen.is_none())
    );
}

#[tokio::test]
async fn forged_or_older_artifacts_are_refused_whole() {
    let (_hub, app, token, site, state, _linked_tmp) = linked("forged", URL).await;
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);

    // Two different modifications each signed as the same version
    let mut a = state.clone();
    a.allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut a);
    let mut b = state.clone();
    b.allow(&["nas".into()], &["mac".into()], vec![tcp(80)], None)
        .expect("allow");
    resign(&site, &mut b);
    assert_eq!(
        a.access_rules.as_ref().map(|r| r.version),
        b.access_rules.as_ref().map(|r| r.version)
    );
    let (status, _) = push(&app, &token, &site, &a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = push(&app, &token, &site, &b).await;
    assert_eq!(status, StatusCode::CONFLICT, "same version, other content");
    assert!(String::from_utf8_lossy(&body).contains("access rules"));

    // Going back to an older version, or removing the signed access rules
    let mut c = a.clone();
    c.allow(&["edge-vps".into()], &["mac".into()], vec![tcp(443)], None)
        .expect("allow");
    resign(&site, &mut c);
    let (status, _) = push(&app, &token, &site, &c).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = push(&app, &token, &site, &a).await;
    assert_eq!(status, StatusCode::CONFLICT, "older version");
    assert!(String::from_utf8_lossy(&body).contains("does not follow"));
    let (status, body) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::CONFLICT, "access rules gone");
    assert!(String::from_utf8_lossy(&body).contains("gone"));
    let a = c;

    // The signature does not match
    let mut forged = a.clone();
    forged
        .allow(&["edge-vps".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut forged);
    if let Some(rules) = forged.access_rules.as_mut()
        && let Some(byte) = rules.signed.payload.last_mut()
    {
        *byte ^= 1;
    }
    let (status, _) = push(&app, &token, &site, &forged).await;
    assert_eq!(status, StatusCode::CONFLICT, "bad signature");

    // Another site's trust anchor
    let (_other_tmp, other) = temp_dir("forged-other");
    let (_, foreign) = common::site(&other);
    let (status, body) = push(&app, &token, &site, &foreign).await;
    assert_eq!(status, StatusCode::CONFLICT, "other trust anchors");
    assert!(String::from_utf8_lossy(&body).contains("trust anchors"));
}

#[tokio::test]
async fn removed_machines_stay_removed() {
    let (_hub, app, token, site, state, _linked_tmp) = linked("revoked", URL).await;
    let (status, _) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK);
    // Dropping a machine without leaving a revocation
    let mut gone = state.clone();
    gone.machines.remove(&name("nas"));
    let (status, _) = push(&app, &token, &site, &gone).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Normal removal
    let mut removed = state.clone();
    removed.remove(&name("nas")).expect("remove");
    resign(&site, &mut removed);
    let (status, body) = push(&app, &token, &site, &removed).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    // A revocation cannot be removed
    let mut back = removed.clone();
    back.revoked.clear();
    let (status, _) = push(&app, &token, &site, &back).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn device_credentials_are_verified_and_revocations_kept() {
    let (hub, app, token, site, mut state, _linked_tmp) = linked("devices", URL).await;
    state
        .set_relay(
            &name("edge-vps"),
            Some(nett_site::state::RelayRole {
                port: nett_site::state::DEFAULT_RELAY_PORT,
                tls_port: None,
                fingerprint: None,
                proxy: None,
                obfs_port: None,
            }),
            nett_site::state::RelayKey([7; 32]),
            nett_mesh::config::ObfsPadding { min: 8, max: 64 },
        )
        .expect("relay");
    let (device_id, credential_id) = nett_site::dir::new_device_ids().expect("ids");
    state
        .add_device(
            "phone".parse().expect("name"),
            nett_site::ops::NewDevice {
                device_id,
                credential_id,
                public_key: nett_trust::keys::X25519PublicKey::from_bytes([0x51; 32]),
                relay: None,
                dns: None,
            },
        )
        .expect("device");
    state
        .allow(&["phone".into()], &["mac".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    let (status, body) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Each machine gets the links of devices the site gives it
    let current = hub.site().await.expect("site");
    for machine in ["edge-vps", "mac"] {
        let node = &state.machine(&name(machine)).expect("machine").node_id;
        let doc: nett_mesh::config::DesiredMeshDoc =
            serde_json::from_slice(&current.desired[node]).expect("desired");
        let composed = nett_site::compose::desired(&state, &name(machine))
            .expect("composed")
            .expect("signed");
        assert_eq!(doc, composed, "{machine}");
        nett_mesh::config::DesiredMesh::from_doc(doc).expect("valid");
    }

    // A credential whose signed content is not the device's
    let mut forged = state.clone();
    if let Some(d) = forged.devices.values_mut().next() {
        d.credential.public_key = nett_trust::keys::X25519PublicKey::from_bytes([0x52; 32]);
    }
    let (status, body) = push(&app, &token, &site, &forged).await;
    assert_eq!(status, StatusCode::CONFLICT, "forged credential");
    assert!(String::from_utf8_lossy(&body).contains("differs"));

    // A device gone without a revocation
    let mut gone = state.clone();
    gone.devices.clear();
    gone.rules.clear();
    resign(&site, &mut gone);
    let (status, body) = push(&app, &token, &site, &gone).await;
    assert_eq!(status, StatusCode::CONFLICT, "gone without revocation");
    assert!(String::from_utf8_lossy(&body).contains("without a revocation"));

    // Removed with a revocation, which cannot be taken back
    let mut removed = state.clone();
    removed
        .remove_device(&"phone".parse().expect("name"))
        .expect("removed");
    resign(&site, &mut removed);
    let (status, body) = push(&app, &token, &site, &removed).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let mut back = removed.clone();
    back.revoked_credentials.clear();
    let (status, body) = push(&app, &token, &site, &back).await;
    assert_eq!(status, StatusCode::CONFLICT, "revocation taken back");
    assert!(String::from_utf8_lossy(&body).contains("cannot come back"));
}

/// The Hub checks what aliases point at as the signing tool does (design/site.md section 4.2): a
/// site whose alias points outside every route does not parse as a site.
#[tokio::test]
async fn aliases_point_only_at_machines_and_routes() {
    let (_hub, app, token, site, mut state, _linked_tmp) = linked("aliases", URL).await;
    state
        .set_routes(
            &"mac".parse().expect("name"),
            vec!["192.0.2.0/24".parse().expect("prefix")],
        )
        .expect("routes");
    state
        .set_alias(
            "printer".parse().expect("name"),
            Some(nett_site::ops::AliasTo::Address(
                "192.0.2.20".parse().expect("ip"),
            )),
        )
        .expect("alias");
    resign(&site, &mut state);
    let (status, body) = push(&app, &token, &site, &state).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let mut outside = state.clone();
    outside.aliases.insert(
        "outside".parse().expect("name"),
        nett_mesh::config::AliasTarget::Address("198.51.100.1".parse().expect("ip")),
    );
    let (status, body) = push(&app, &token, &site, &outside).await;
    assert_eq!(status, StatusCode::CONFLICT, "alias outside every route");
    assert!(String::from_utf8_lossy(&body).contains("outside"));
}
