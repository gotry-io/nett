//! The Hub server (design/hub.md): database, site verification and composition, HTTP interface,
//! node gateway. The executable `nett-hub` is in `main.rs`; integration tests call through the same
//! router and [`serve`].

pub mod api;
pub mod db;
pub mod gateway;
pub mod hub;
mod listen;
pub mod live;
pub mod mirror;
pub mod openapi;
pub mod release_checks;
pub mod releases;
pub mod tls;

use std::sync::Arc;
use std::time::Duration;

/// How long a link code stays valid (design/hub.md section 3.1).
pub const LINK_VALIDITY_SECS: i64 = 3600;

/// How long a stopping Hub waits for the requests it is answering to finish, and then for the
/// node sessions to record their end (design/hub.md section 8).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Serves the HTTP interface and the node gateway on `listener` until `shutdown` completes,
/// terminating TLS itself when given an acceptor; then ends the node sessions. A node's WebSocket
/// leaves its HTTP connection once upgraded, so the listener waits only for requests.
pub async fn serve(
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    hub: Arc<hub::Hub>,
    shutdown: impl Future<Output = ()>,
) {
    let app = api::router(hub.clone());
    // A live view's stream lasts until the view ends: the streams end when the shutdown begins,
    // and their requests with them
    let shutdown = {
        let hub = hub.clone();
        async move {
            shutdown.await;
            hub.views.end();
        }
    };
    listen::run(
        listener,
        tls,
        app,
        listen::MAX_HTTP_CONNECTIONS,
        SHUTDOWN_GRACE,
        shutdown,
    )
    .await;
    hub.shut_down(SHUTDOWN_GRACE).await;
}

/// What the Hub's bounds hold open at once: the machines' sessions, the HTTP connections, and the
/// database, its log and its shared memory for each database connection (architecture.md section
/// 13.2).
pub const OPEN_FILES: u64 = (hub::MAX_CONNECTIONS + listen::MAX_HTTP_CONNECTIONS) as u64
    + 3 * db::MAX_CONNECTIONS as u64
    + nett_mesh::open_files::RESERVE;

pub use nett_core::time::now_seconds as now;

pub fn random<const N: usize>() -> Result<[u8; N], ring::error::Unspecified> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut bytes = [0u8; N];
    SystemRandom::new().fill(&mut bytes)?;
    Ok(bytes)
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .to_vec()
}
