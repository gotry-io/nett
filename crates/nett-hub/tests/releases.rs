//! A check for a release on request (design/release.md section 7), called through the real router:
//! `nett site upgrade` asks for one before it lists what it approves.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use nett_hub::releases::follow;
use nett_proto::api::{RELEASE_CHECK_PATH, ReleaseCheck, ReleaseFetch, StatusResponse};
use nett_trust::release::Version;
use tokio::sync::Notify;

use common::*;

const TARGET: &str = "x86_64-unknown-linux-musl";
const DONE: ReleaseCheck = ReleaseCheck {
    running: false,
    fetching: None,
    problem: None,
};

async fn check(app: &axum::Router, token: &str) -> ReleaseCheck {
    let (status, body) = call(app, "POST", RELEASE_CHECK_PATH, Some(token), vec![]).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).expect("a check")
}

async fn held(app: &axum::Router, token: &str) -> Option<String> {
    let (_, body) = call(app, "GET", "/api/v1/site/status", Some(token), vec![]).await;
    serde_json::from_slice::<StatusResponse>(&body)
        .expect("status")
        .release
}

/// Offers `version` at `source` with one program, which is at `url`.
fn offer(source: &Path, version: &str, url: &str) -> Version {
    let version = version.parse().expect("version");
    let manifest = release_key().manifest(version, TARGET, url, b"program");
    std::fs::write(source, manifest).expect("manifest");
    version
}

/// The next check of the Hub's own is six hours away: only the request finds the newer release.
/// When the source cannot be read, or holds no manifest, the reply says why and the Hub keeps the
/// release it holds.
#[tokio::test]
async fn a_requested_check_finds_a_release_at_once() {
    let (hub, app, token, _site, _state, tmp) = linked("release-check", URL).await;
    let source = tmp.path().join("release.json");
    let url = "https://127.0.0.1:9/nett";
    mirrored(tmp.path(), offer(&source, "9.9.8", url), TARGET, b"program");
    follow(hub, source.to_str().expect("path").to_owned());
    assert_eq!(check(&app, &token).await, DONE);
    assert_eq!(held(&app, &token).await.as_deref(), Some("9.9.8"));

    mirrored(tmp.path(), offer(&source, "9.9.9", url), TARGET, b"program");
    assert_eq!(check(&app, &token).await, DONE);
    assert_eq!(held(&app, &token).await.as_deref(), Some("9.9.9"));

    std::fs::remove_file(&source).expect("remove");
    let failed = check(&app, &token).await;
    assert!(!failed.running);
    let why = failed.problem.expect("a reason");
    assert!(why.contains("release.json is not there"), "{why}");

    // The reason quotes the manifest, and a command shows it in a terminal
    std::fs::write(&source, br#"{"version": "\u001b[2J", "programs": {}}"#).expect("write");
    let why = check(&app, &token).await.problem.expect("a reason");
    assert!(why.contains("is not a release version"), "{why}");
    assert!(!why.contains(char::is_control), "{why:?}");
    assert_eq!(held(&app, &token).await.as_deref(), Some("9.9.9"));
}

/// A Hub started with `--releases off` looks for no release, asked or not, and says so.
#[tokio::test]
async fn a_hub_with_upgrades_off_checks_for_nothing() {
    let (_hub, app, token, _site, _state, _tmp) = linked("release-off", URL).await;
    let (status, body) = call(&app, "POST", RELEASE_CHECK_PATH, Some(&token), vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let body = String::from_utf8(body).expect("text");
    assert!(body.contains("--releases off"), "{body}");
}

/// While a download goes on, a request is told how far it is within what its caller waits for a
/// reply, and requests meanwhile wait for the same check: the website sees one download.
#[tokio::test]
async fn requests_during_a_check_wait_for_that_one() {
    let (hub, app, token, _site, _state, tmp) = linked("release-slow", URL).await;
    // A website that takes connections and says nothing until it is let go
    let website = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = website.local_addr().expect("address").port();
    let (connections, let_go) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    tokio::spawn({
        let (connections, let_go) = (connections.clone(), let_go.clone());
        async move {
            let first = website.accept().await;
            connections.fetch_add(1, Ordering::Relaxed);
            let_go.notified().await;
            drop(first);
            while website.accept().await.is_ok() {
                connections.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let source = tmp.path().join("release.json");
    offer(&source, "9.9.9", &format!("https://127.0.0.1:{port}/nett"));
    follow(hub, source.to_str().expect("path").to_owned());

    let asked = std::time::Instant::now();
    assert_eq!(
        check(&app, &token).await,
        ReleaseCheck {
            running: true,
            fetching: Some(ReleaseFetch {
                version: "9.9.9".into(),
                done: 0,
                programs: 1,
            }),
            problem: None,
        }
    );
    assert!(asked.elapsed() < Duration::from_secs(10), "{asked:?}");
    assert_eq!(
        held(&app, &token).await,
        None,
        "not held before its programs"
    );

    let (first, second, ()) = tokio::join!(check(&app, &token), check(&app, &token), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let_go.notify_one();
    });
    assert_eq!(first, second);
    assert!(!first.running);
    let why = first.problem.expect("a program is missing");
    assert!(why.contains(TARGET), "{why}");
    // A check of their own would follow at once
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    // Machines fetch the program from its URL when the Hub has none
    assert_eq!(held(&app, &token).await.as_deref(), Some("9.9.9"));
}
