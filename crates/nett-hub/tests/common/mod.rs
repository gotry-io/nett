//! Shared by Hub tests: temporary directory, a signed site, starting the Hub.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_hub::db::Db;
use nett_hub::hub::Hub;
use nett_mesh::config::DesiredMeshDoc;
use nett_proto::api::LinkResponse;
use nett_site::dir::{SiteDir, new_node_id};
use nett_site::ops::MachineOptions;
use nett_site::sign::sign;
use nett_site::state::{NodeKeys, State};
use nett_trust::encoding::Timestamp;
use nett_trust::keys::X25519PublicKey;
use nett_trust::payload::{PortRange, Protocol};
use nett_trust::signing::RecoveryKeyPair;
use tower::ServiceExt as _;
use x25519_dalek::{PublicKey, StaticSecret};

pub const URL: &str = "https://127.0.0.1";
pub const SECRET: [u8; 32] = [42; 32];

/// A directory removed with everything in it when the returned guard is dropped; keep the
/// guard for as long as the path is used.
pub fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("nett-hub-{name}-"))
        .tempdir()
        .expect("temp dir");
    let dir = tmp.path().to_path_buf();
    (tmp, dir)
}

pub fn name(s: &str) -> NodeName {
    s.parse().expect("valid name")
}

/// A machine's identity key: its public key is registered in the site, and the Hub recognizes the
/// machine by it.
pub fn identity(n: u8) -> StaticSecret {
    StaticSecret::from([n; 32])
}

pub fn keys(n: u8) -> NodeKeys {
    NodeKeys {
        mesh: X25519PublicKey::from_bytes([n.wrapping_add(100); 32]),
        identity: X25519PublicKey::from_bytes(PublicKey::from(&identity(n)).to_bytes()),
    }
}

pub fn tcp(port: u16) -> PortRange {
    PortRange {
        protocol: Protocol::Tcp,
        first: port,
        last: port,
    }
}

/// The site: public edge-vps (identity key 1), dial-only mac (2) and nas (3), signed.
pub fn site(dir: &Path) -> (SiteDir, State) {
    site_of(dir, &RecoveryKeyPair::generate().expect("recovery key"))
}

/// The same site with this recovery key.
pub fn site_of(dir: &Path, recovery: &RecoveryKeyPair) -> (SiteDir, State) {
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
    resign(&site, &mut state);
    (site, state)
}

pub fn resign(site: &SiteDir, state: &mut State) {
    sign(state, &recovery(site, state), Timestamp::now(), &[]).expect("signed");
}

/// The recovery key of `site`, as the trust anchors in `state` name it.
pub fn recovery(site: &SiteDir, state: &State) -> RecoveryKeyPair {
    site.recovery(&state.trust_anchors)
        .expect("read")
        .expect("the site's recovery key")
}

/// The release key the Hubs of these tests trust, generated once per test run.
pub fn release_key() -> &'static nett_trust::signing::ReleaseKeyPair {
    static KEY: std::sync::OnceLock<nett_trust::signing::ReleaseKeyPair> =
        std::sync::OnceLock::new();
    KEY.get_or_init(|| nett_trust::signing::ReleaseKeyPair::generate().expect("release key"))
}

pub fn release_keys() -> nett_trust::release::ReleaseKeys {
    nett_trust::release::ReleaseKeys::parse(&release_key().public_keys()).expect("release keys")
}

/// Puts a program signed by [`release_key`], with its `.minisig2`, where the mirror of the Hub at
/// `data` keeps it, as after a restart of the Hub: checked again, not fetched. Returns the
/// signature.
pub fn mirrored(
    data: &Path,
    version: nett_trust::release::Version,
    target: &str,
    program: &[u8],
) -> String {
    let releases = data.join(nett_hub::mirror::DIR);
    std::fs::create_dir_all(&releases).expect("releases");
    let name = format!("nett-{version}-{target}");
    std::fs::write(releases.join(&name), program).expect("program");
    let minisig2 = release_key()
        .sign_program(version, target, program)
        .minisig2;
    std::fs::write(releases.join(format!("{name}.minisig2")), &minisig2).expect("signature");
    minisig2
}

/// An initialized Hub waiting to be linked (the random secret in the link code is `SECRET`).
pub async fn hub(dir: &Path, url: &str) -> Arc<Hub> {
    let db = Db::open(&dir.join("hub.db")).await.expect("database");
    assert!(
        db.set_link(url, &nett_hub::sha256(&SECRET), nett_hub::now() + 3600)
            .await
            .expect("set link")
    );
    load(db, dir, url).await
}

/// The Hub on `db`, with its data in `dir`, as `nett-hub serve` starts it.
pub async fn load(db: Db, dir: &Path, url: &str) -> Arc<Hub> {
    Hub::load(
        db,
        StaticSecret::from([200; 32]),
        url.to_owned(),
        Some(dir.to_path_buf()),
        release_keys(),
        Some(nett_node::launch::Staged {
            keys: release_keys(),
            target: HUB_TARGET.into(),
            current: env!("CARGO_PKG_VERSION").parse().expect("version"),
            dir: dir.to_path_buf(),
            name: "nett-hub",
        }),
    )
    .await
    .expect("hub")
}

/// The Hub's own target in these tests.
pub const HUB_TARGET: &str = "hub-x86_64-unknown-linux-musl";

pub async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    send(app, method, path, token, Body::from(body)).await
}

/// As `call`, with a body the test hands over as it likes: in parts, late or never.
pub async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Body,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(body).expect("request"))
        .await
        .expect("response");
    let status = res.status();
    let bytes = res
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, bytes)
}

pub fn link_body(secret: [u8; 32], state: &State) -> Vec<u8> {
    serde_json::to_vec(&nett_proto::api::LinkRequest {
        secret: nett_proto::token::Bytes32(secret),
        trust_anchors: Some(serde_json::to_value(&state.trust_anchors).expect("anchors")),
    })
    .expect("json")
}

/// Pushes `state` as the revision after the Hub's, signed with the recovery key of `site`.
pub async fn push(
    app: &axum::Router,
    token: &str,
    site: &SiteDir,
    state: &State,
) -> (StatusCode, Vec<u8>) {
    let (_, held) = call(app, "GET", "/api/v1/site", Some(token), vec![]).await;
    let held: nett_proto::api::SiteResponse = serde_json::from_slice(&held).expect("site");
    let recovery = recovery(site, state);
    push_signed(app, token, state, held.revision + 1, &recovery).await
}

/// Pushes `state` as revision `revision`, signed with `key`, as a signing computer does.
pub async fn push_signed(
    app: &axum::Router,
    token: &str,
    state: &State,
    revision: u64,
    key: &impl nett_trust::signing::PayloadSigner,
) -> (StatusCode, Vec<u8>) {
    let body = push_body(state, revision, key);
    call(app, "PUT", "/api/v1/site", Some(token), body).await
}

/// The request that pushes `state` as revision `revision`, signed with `key`.
pub fn push_body(
    state: &State,
    revision: u64,
    key: &impl nett_trust::signing::PayloadSigner,
) -> Vec<u8> {
    let bytes = nett_site::dir::site_bytes(state).expect("bytes");
    let signature = nett_site::pushed::sign(&bytes, revision, key).expect("signed");
    serde_json::to_vec(&nett_proto::api::PushRequest {
        state: String::from_utf8(bytes).expect("UTF-8"),
        signature: serde_json::to_value(&signature).expect("signature"),
    })
    .expect("json")
}

pub type Linked = (
    Arc<Hub>,
    axum::Router,
    String,
    SiteDir,
    State,
    tempfile::TempDir,
);

/// A linked Hub: returns the Hub, router, owner token and site, and the guard of their directory.
pub async fn linked(name: &str, url: &str) -> Linked {
    let recovery = RecoveryKeyPair::generate().expect("recovery key");
    linked_of(name, url, &recovery).await
}

/// The same with a site that has this recovery key.
pub async fn linked_of(name: &str, url: &str, recovery: &RecoveryKeyPair) -> Linked {
    let (_dir_tmp, dir) = temp_dir(name);
    let (site, state) = site_of(&dir.join("site"), recovery);
    let hub = hub(&dir, url).await;
    let app = nett_hub::api::router(hub.clone());
    let (status, body) = call(
        &app,
        "POST",
        "/api/v1/link",
        None,
        link_body(SECRET, &state),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let token = serde_json::from_slice::<LinkResponse>(&body)
        .expect("token")
        .token;
    (hub, app, token, site, state, _dir_tmp)
}

/// The desired state the Hub sends a member.
pub fn desired(site: &nett_hub::hub::Site, node: &NodeId) -> DesiredMeshDoc {
    let bytes = site.desired(node).expect("composed").expect("a member");
    serde_json::from_slice(&bytes).expect("desired state")
}

pub const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

pub fn cert_fingerprint() -> [u8; 32] {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let der = CertificateDer::from_pem_file(Path::new(DATA).join("test-cert.pem")).expect("cert");
    let digest = ring::digest::digest(&ring::digest::SHA256, der.as_ref());
    digest.as_ref().try_into().expect("32 bytes")
}

/// Starts the Hub's HTTPS service and returns its address.
pub async fn serve(hub: Arc<Hub>) -> String {
    serve_until(hub, std::future::pending()).await.0
}

/// Starts the Hub's HTTPS service until `stop` completes; returns its address, and the task that
/// ends when the Hub has stopped.
pub async fn serve_until(
    hub: Arc<Hub>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let acceptor = nett_hub::tls::acceptor(
        &Path::new(DATA).join("test-cert.pem"),
        &Path::new(DATA).join("test-key.pem"),
    )
    .expect("tls");
    let task = tokio::spawn(async move {
        nett_hub::serve(listener, Some(acceptor), hub, stop).await;
    });
    (format!("https://127.0.0.1:{port}"), task)
}

/// The Hub's identity public key (the private key used by `hub()` is `[200; 32]`).
pub fn hub_key() -> nett_proto::token::Bytes32 {
    nett_proto::token::Bytes32(PublicKey::from(&StaticSecret::from([200; 32])).to_bytes())
}

/// The mesh beside nett-node in these tests: none answers (ADR 0013).
pub struct NoMesh;

impl nett_mesh::status::StatusSource for NoMesh {
    fn snapshot(&self) -> Option<nett_mesh::status::StatusDoc> {
        None
    }
    fn reload(&self) -> Option<nett_mesh::status::ReloadOutcome> {
        None
    }
    fn coordinate(&self, _: std::os::unix::net::UnixStream) -> std::io::Result<()> {
        Err(std::io::Error::other("no mesh in this test"))
    }
    fn whois(&self, _: std::net::IpAddr) -> Option<nett_mesh::status::Whois> {
        None
    }
    fn probe(&self, _: nett_core::id::NodeId) -> Option<Option<usize>> {
        None
    }
}

/// A mesh for a nett-node session in these tests.
pub fn no_mesh() -> Arc<dyn nett_mesh::status::StatusSource + Sync> {
    Arc::new(NoMesh)
}
