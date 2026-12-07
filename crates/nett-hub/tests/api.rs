//! The Hub's HTTP interface (design/hub.md section 4, section 10): temporary SQLite, called through
//! the real router. A link code can be used only once; requests with no token or a wrong token are
//! rejected; pushed signed artifacts are verified against the trust anchor pinned at link time, and
//! forgeries, version rollback, same version with different content, and restoring a revoked
//! machine are all rejected as a whole.

mod common;

use axum::http::StatusCode;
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
/// Hub can send it this. A parser that follows the layers without counting them overflows the
/// stack, which ends the process.
#[tokio::test]
async fn a_link_request_nested_without_bound_is_refused() {
    let (_dir_tmp, dir) = temp_dir("link-nested");
    let (_site, state) = site(&dir.join("site"));
    let app = nett_hub::api::router(hub(&dir, URL).await);
    let secret = serde_json::to_string(&nett_proto::token::Bytes32(SECRET)).expect("secret");
    let body = format!(
        r#"{{"secret":{secret},"trust_anchors":{}}}"#,
        nested_without_bound(200)
    );
    let (status, _) = call(&app, "POST", "/api/v1/link", None, body.into_bytes()).await;
    assert!(status.is_client_error(), "{status}");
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

#[tokio::test]
async fn site_routes_need_the_owner_token() {
    let (_hub, app, token, _site, state, _linked_tmp) = linked("token", URL).await;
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
    let (status, _) = push(&app, &token, &state).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn pushes_advance_and_status_lists_the_machines() {
    let (_hub, app, token, site, mut state, _linked_tmp) = linked("push", URL).await;
    let (status, body) = push(&app, &token, &state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<PushResponse>(&body)
            .expect("reply")
            .generation,
        1
    );
    // Push the same version again: the generation does not change
    let (_, body) = push(&app, &token, &state).await;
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
    let (status, body) = push(&app, &token, &state).await;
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
    let (status, _) = push(&app, &token, &state).await;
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
    let (status, _) = push(&app, &token, &a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = push(&app, &token, &b).await;
    assert_eq!(status, StatusCode::CONFLICT, "same version, other content");
    assert!(String::from_utf8_lossy(&body).contains("access rules"));

    // Going back to an older version, or removing the signed access rules
    let mut c = a.clone();
    c.allow(&["edge-vps".into()], &["mac".into()], vec![tcp(443)], None)
        .expect("allow");
    resign(&site, &mut c);
    let (status, _) = push(&app, &token, &c).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = push(&app, &token, &a).await;
    assert_eq!(status, StatusCode::CONFLICT, "older version");
    assert!(String::from_utf8_lossy(&body).contains("does not follow"));
    let (status, body) = push(&app, &token, &state).await;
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
    let (status, _) = push(&app, &token, &forged).await;
    assert_eq!(status, StatusCode::CONFLICT, "bad signature");

    // Another site's trust anchor
    let (_other_tmp, other) = temp_dir("forged-other");
    let (_, foreign) = common::site(&other);
    let (status, body) = push(&app, &token, &foreign).await;
    assert_eq!(status, StatusCode::CONFLICT, "other trust anchors");
    assert!(String::from_utf8_lossy(&body).contains("trust anchors"));
}

#[tokio::test]
async fn removed_machines_stay_removed() {
    let (_hub, app, token, site, state, _linked_tmp) = linked("revoked", URL).await;
    let (status, _) = push(&app, &token, &state).await;
    assert_eq!(status, StatusCode::OK);
    // Dropping a machine without leaving a revocation
    let mut gone = state.clone();
    gone.machines.remove(&name("nas"));
    let (status, _) = push(&app, &token, &gone).await;
    assert_eq!(status, StatusCode::CONFLICT);
    // Normal removal
    let mut removed = state.clone();
    removed.remove(&name("nas")).expect("remove");
    resign(&site, &mut removed);
    let (status, body) = push(&app, &token, &removed).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    // A revocation cannot be removed
    let mut back = removed.clone();
    back.revoked.clear();
    let (status, _) = push(&app, &token, &back).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn device_credentials_are_verified_and_revocations_kept() {
    let (_hub, app, token, site, mut state, _linked_tmp) = linked("devices", URL).await;
    let (device_id, credential_id) = nett_site::dir::new_device_ids().expect("ids");
    state
        .add_device(
            "phone".parse().expect("name"),
            nett_site::ops::NewDevice {
                device_id,
                credential_id,
                public_key: nett_trust::keys::X25519PublicKey::from_bytes([0x51; 32]),
                limited: false,
                gateway: Some("edge-vps".parse().expect("name")),
            },
        )
        .expect("device");
    resign(&site, &mut state);
    let (status, body) = push(&app, &token, &state).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // A credential whose signed content is not the device's
    let mut forged = state.clone();
    if let Some(d) = forged.devices.values_mut().next() {
        d.credential.public_key = nett_trust::keys::X25519PublicKey::from_bytes([0x52; 32]);
    }
    let (status, body) = push(&app, &token, &forged).await;
    assert_eq!(status, StatusCode::CONFLICT, "forged credential");
    assert!(String::from_utf8_lossy(&body).contains("differs"));

    // A device gone without a revocation
    let mut gone = state.clone();
    gone.devices.clear();
    resign(&site, &mut gone);
    let (status, body) = push(&app, &token, &gone).await;
    assert_eq!(status, StatusCode::CONFLICT, "gone without revocation");
    assert!(String::from_utf8_lossy(&body).contains("without a revocation"));

    // Removed with a revocation, which cannot be taken back
    let mut removed = state.clone();
    removed
        .remove_device(&"phone".parse().expect("name"))
        .expect("removed");
    resign(&site, &mut removed);
    let (status, body) = push(&app, &token, &removed).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let mut back = removed.clone();
    back.revoked_credentials.clear();
    let (status, body) = push(&app, &token, &back).await;
    assert_eq!(status, StatusCode::CONFLICT, "revocation taken back");
    assert!(String::from_utf8_lossy(&body).contains("cannot come back"));
}
