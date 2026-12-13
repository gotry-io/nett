//! Several signing computers (ADR 0036, design/hub.md section 4): signed pushes and their
//! revisions, the trust anchor update, a signer's link code and token.

mod common;

use axum::http::StatusCode;
use common::*;
use nett_proto::api::{LinkResponse, PushResponse, SignerLinkResponse, SiteResponse};
use nett_site::dir::{SiteDir, new_node_id, new_signer_id};
use nett_site::ops::MachineOptions;
use nett_site::signers;
use nett_site::state::State;
use nett_trust::encoding::Timestamp;
use nett_trust::signing::{RecoveryKeyPair, SignerKey, SignerKeyPair};

fn generation(body: &[u8]) -> u64 {
    serde_json::from_slice::<PushResponse>(body)
        .expect("reply")
        .generation
}

async fn fetch(app: &axum::Router, token: &str) -> SiteResponse {
    let (status, body) = call(app, "GET", "/api/v1/site", Some(token), vec![]).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).expect("site")
}

/// Adds the computer `laptop` with a key of its own, signed by the recovery key.
fn add_laptop(site: &SiteDir, state: &mut State) -> SignerKey {
    add_signer(site, state, "laptop")
}

fn add_signer(site: &SiteDir, state: &mut State, computer: &str) -> SignerKey {
    let key = SignerKey {
        id: new_signer_id().expect("id"),
        key: SignerKeyPair::generate().expect("key"),
    };
    signers::add(
        state,
        &site.recovery().expect("recovery"),
        key.id.clone(),
        name(computer),
        key.key.public_key(),
    )
    .expect("added");
    key
}

/// Links `signer` with a link code made for it; returns its token.
async fn link_signer(app: &axum::Router, token: &str, signer: &SignerKey) -> String {
    let path = nett_proto::api::signer_link_path(signer.id.as_str());
    let (status, body) = call(app, "POST", &path, Some(token), vec![]).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let code: SignerLinkResponse = serde_json::from_slice(&body).expect("code");
    let request = nett_proto::api::LinkRequest {
        secret: code.secret,
        trust_anchors: None,
    };
    let (status, body) = call(
        app,
        "POST",
        "/api/v1/link",
        None,
        serde_json::to_vec(&request).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice::<LinkResponse>(&body)
        .expect("token")
        .token
}

fn add_pi(state: &mut State) {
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
}

#[tokio::test]
async fn a_signed_push_makes_the_next_revision() {
    let (_hub, app, token, site, mut state, _tmp) = linked("revisions", URL).await;
    let recovery = site.recovery().expect("recovery");
    assert_eq!(fetch(&app, &token).await.revision, 0);

    let (status, body) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(generation(&body), 1);
    let fetched = fetch(&app, &token).await;
    assert_eq!(fetched.revision, 1);
    let bytes = fetched.state.expect("state");
    let signature = serde_json::from_value(fetched.signature.expect("signature")).expect("parsed");
    let verified = nett_site::pushed::verify(bytes.as_bytes(), &signature).expect("verified");
    assert_eq!(verified.state, state);

    // The same push again, after a lost reply, changes nothing
    let (status, body) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(generation(&body), 1);

    // A push that did not start from revision 1 is refused
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    for revision in [1, 3] {
        let (status, body) = push_signed(&app, &token, &state, revision, &recovery).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    let (status, body) = push_signed(&app, &token, &state, 2, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(generation(&body), 2);

    // A revision whose state the machines already have keeps the generation
    let (status, body) = push_signed(&app, &token, &state, 3, &recovery).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(generation(&body), 2);
    assert_eq!(fetch(&app, &token).await.revision, 3);
}

#[tokio::test]
async fn a_push_is_signed_by_a_key_the_anchors_name() {
    let (_hub, app, token, _site, state, _tmp) = linked("stranger", URL).await;
    let stranger = SignerKey {
        id: new_signer_id().expect("id"),
        key: SignerKeyPair::generate().expect("key"),
    };
    let (status, _) = push_signed(&app, &token, &state, 1, &stranger).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let other = RecoveryKeyPair::generate().expect("key");
    let (status, _) = push_signed(&app, &token, &state, 1, &other).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Anchors of another recovery key, consistent with themselves, do not follow the Hub's
    let mut forged = state.clone();
    forged.trust_anchors.recovery_key = other.doc();
    let (status, body) = push_signed(&app, &token, &forged, 1, &other).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(fetch(&app, &token).await.revision, 0);
}

#[tokio::test]
async fn a_second_computer_links_signs_and_leaves() {
    let (hub, app, token, site, mut state, _tmp) = linked("second", URL).await;
    let recovery = site.recovery().expect("recovery");
    let laptop = add_laptop(&site, &mut state);
    let (status, body) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let held = hub.db.hub().await.expect("read").expect("hub");
    assert!(
        held.trust_anchors
            .expect("anchors")
            .contains(laptop.id.as_str())
    );

    // Only a signer the anchors name gets a link code
    let stranger = new_signer_id().expect("id");
    let path = nett_proto::api::signer_link_path(stranger.as_str());
    let (status, _) = call(&app, "POST", &path, Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let laptop_token = link_signer(&app, &token, &laptop).await;
    // A linked signer gets no second token, so no token can take its place
    let path = nett_proto::api::signer_link_path(laptop.id.as_str());
    let (status, _) = call(&app, "POST", &path, Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The laptop starts from what the Hub holds and signs with its own key
    let fetched = fetch(&app, &laptop_token).await;
    let mut from_hub = State::from_json(fetched.state.expect("state").as_bytes()).expect("state");
    assert_eq!(from_hub, state);
    add_pi(&mut from_hub);
    nett_site::sign::sign(&mut from_hub, &laptop, Timestamp::now(), &[]).expect("signed");
    let (status, body) = push_signed(&app, &laptop_token, &from_hub, 2, &laptop).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    // From now on every push is signed
    let (status, body) = push(&app, &token, &from_hub).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("signing computers"));

    // Removing the laptop without signing its artifacts again is refused
    let mut state = from_hub.clone();
    let mut removed = state.clone();
    signers::remove(&mut removed, &recovery, &name("laptop"), Timestamp::now()).expect("removed");
    let mut unsigned_again = state.clone();
    unsigned_again.trust_anchors = removed.trust_anchors.clone();
    unsigned_again.trust_update = removed.trust_update.clone();
    let (status, body) = push_signed(&app, &token, &unsigned_again, 3, &recovery).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        String::from_utf8_lossy(&body).contains("pi"),
        "{}",
        String::from_utf8_lossy(&body)
    );

    state = removed;
    let (status, body) = push_signed(&app, &token, &state, 3, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _) = call(&app, "GET", "/api/v1/site", Some(&laptop_token), vec![]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the removed computer's token is gone"
    );
    // The first computer's token stays
    assert_eq!(fetch(&app, &token).await.revision, 3);
}

#[tokio::test]
async fn the_first_token_belongs_to_the_signer_that_signs_with_it() {
    let (_hub, app, token, site, mut state, _tmp) = linked("first", URL).await;
    let recovery = site.recovery().expect("recovery");
    // This computer adds itself
    let own = add_laptop(&site, &mut state);
    let (status, _) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK);
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    nett_site::sign::sign(&mut state, &own, Timestamp::now(), &[]).expect("signed");
    let (status, body) = push_signed(&app, &token, &state, 2, &own).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Removing it from another computer removes its token, the one issued at link time
    let other = add_signer(&site, &mut state, "desk");
    let (status, _) = push_signed(&app, &token, &state, 3, &own).await;
    assert_eq!(status, StatusCode::OK);
    let desk_token = link_signer(&app, &token, &other).await;
    signers::remove(&mut state, &recovery, &name("laptop"), Timestamp::now()).expect("removed");
    let (status, body) = push_signed(&app, &desk_token, &state, 4, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _) = call(&app, "GET", "/api/v1/site", Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A computer that removes itself with the recovery key keeps its token
    signers::remove(&mut state, &recovery, &name("desk"), Timestamp::now()).expect("removed");
    let (status, body) = push_signed(&app, &desk_token, &state, 5, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(fetch(&app, &desk_token).await.revision, 5);
}

#[tokio::test]
async fn an_unsigned_site_continues_as_revision_1_and_a_restored_hub_takes_a_copy_ahead() {
    let (hub, app, token, site, mut state, _tmp) = linked("legacy", URL).await;
    let recovery = site.recovery().expect("recovery");
    // A release before signatures pushed the site
    let (status, _) = push(&app, &token, &state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetch(&app, &token).await.revision, 0);
    let (status, body) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Restored from a backup made at revision 1: a computer's copy at revision 4 continues as 5
    hub.db.set_restored().await.expect("restored");
    assert!(fetch(&app, &token).await.restored);
    state
        .allow(&["mac".into()], &["nas".into()], vec![tcp(22)], None)
        .expect("allow");
    resign(&site, &mut state);
    let (status, body) = push_signed(&app, &token, &state, 5, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let fetched = fetch(&app, &token).await;
    assert_eq!((fetched.revision, fetched.restored), (5, false));
    // Until the next push only: then revisions follow one another again
    let (status, _) = push_signed(&app, &token, &state, 7, &recovery).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn a_link_code_goes_with_its_signer() {
    let (_hub, app, token, site, mut state, _tmp) = linked("code", URL).await;
    let recovery = site.recovery().expect("recovery");
    let laptop = add_laptop(&site, &mut state);
    let (status, _) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK);
    let path = nett_proto::api::signer_link_path(laptop.id.as_str());
    let (status, body) = call(&app, "POST", &path, Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let code: SignerLinkResponse = serde_json::from_slice(&body).expect("code");

    signers::remove(&mut state, &recovery, &name("laptop"), Timestamp::now()).expect("removed");
    let (status, body) = push_signed(&app, &token, &state, 2, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let request = nett_proto::api::LinkRequest {
        secret: code.secret,
        trust_anchors: None,
    };
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        serde_json::to_vec(&request).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A Hub that an earlier release linked, before signing computers: the token it issued still works
/// once the Hub opens its database with this release, and the site, pushed unsigned, continues as
/// revision 1 when a computer pushes its copy.
#[tokio::test]
async fn a_hub_linked_by_an_earlier_release_keeps_its_token_and_site() {
    let (_tmp, dir) = temp_dir("earlier");
    let (site, state) = site(&dir.join("site"));
    let earlier = dir.join("migrations");
    std::fs::create_dir_all(&earlier).expect("dir");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/0001_init.sql"),
        earlier.join("0001_init.sql"),
    )
    .expect("copy");
    let id = "00112233445566778899aabbcc";
    let token = format!("nett_tok_{id}_{}", "A".repeat(43));
    {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(dir.join("hub.db"))
                    .create_if_missing(true),
            )
            .await
            .expect("database");
        sqlx::migrate::Migrator::new(earlier.as_path())
            .await
            .expect("migrations")
            .run(&pool)
            .await
            .expect("the first migration");
        // The rows as the earlier release wrote them: its schema is not the one the query macros
        // check against
        sqlx::query(
            "INSERT INTO hub (id, url, trust_anchors, owner_token_id, owner_token_hash) \
             VALUES (1, ?, ?, ?, ?)",
        )
        .bind(URL)
        .bind(serde_json::to_string(&state.trust_anchors).expect("anchors"))
        .bind(id)
        .bind(nett_hub::sha256(token.as_bytes()))
        .execute(&pool)
        .await
        .expect("hub row");
        sqlx::query("INSERT INTO site (id, generation, state, pushed_at) VALUES (1, 3, ?, ?)")
            .bind(serde_json::to_string(&state).expect("state"))
            .bind(nett_hub::now())
            .execute(&pool)
            .await
            .expect("site row");
        pool.close().await;
    }
    let db = nett_hub::db::Db::open(&dir.join("hub.db"))
        .await
        .expect("this release opens it");
    let app = nett_hub::api::router(load(db, &dir, URL).await);

    let held = fetch(&app, &token).await;
    assert_eq!(
        (held.state, held.revision, held.restored),
        (None, 0, false),
        "a site pushed unsigned has no revision yet"
    );
    let recovery = site.recovery().expect("recovery");
    let (status, body) = push_signed(&app, &token, &state, 1, &recovery).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        generation(&body),
        3,
        "the same site makes no new generation"
    );
    let held = fetch(&app, &token).await;
    assert_eq!(held.revision, 1);
    let (status, _) = call(
        &app,
        "GET",
        "/api/v1/site",
        Some(&format!("nett_tok_{id}_{}", "B".repeat(43))),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the hash still decides");
}
