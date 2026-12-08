//! The Hub's connections before it knows their sender (design/hub.md section 4, protocol.md
//! section 11), through the real listener: a connection that says nothing holds up no other, a
//! request head has a size limit, and a connection carries one request.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use common::*;

/// Longer than the Hub takes to answer on this machine, shorter than any of its time limits.
const SOON: Duration = Duration::from_secs(3);

/// Starts the Hub without TLS, as behind a reverse proxy, and returns its address.
async fn serve_plain(hub: std::sync::Arc<nett_hub::hub::Hub>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        nett_hub::serve(listener, None, hub, std::future::pending()).await;
    });
    addr
}

/// What the Hub sends until it closes the connection, or `None` when it is still open after
/// `SOON`. A connection the Hub closes while more was on its way to it ends with a reset, after
/// the answer.
async fn answer(stream: &mut TcpStream) -> Option<String> {
    let mut all = Vec::new();
    let closed = async {
        let mut part = [0u8; 4096];
        while let Ok(n @ 1..) = stream.read(&mut part).await {
            all.extend_from_slice(&part[..n]);
        }
    };
    tokio::time::timeout(SOON, closed).await.ok()?;
    Some(String::from_utf8_lossy(&all).into_owned())
}

/// Where the Hub terminates TLS, a connection that never starts its handshake waits in a task of
/// its own: the next one is answered at once, not after the first one's time limit.
#[tokio::test]
async fn a_connection_that_says_nothing_holds_up_no_other() {
    let (hub, _app, token, _site, _state, _linked_tmp) =
        linked("connections-silent", "https://127.0.0.1").await;
    let url = serve(hub).await;
    let addr = url.strip_prefix("https://").expect("an https address");
    let _silent = TcpStream::connect(addr).await.expect("connect");
    // The Hub has taken the silent connection before the next one arrives
    tokio::time::sleep(Duration::from_millis(200)).await;
    let target = nett_node::http::Target {
        url: url.clone(),
        tls_fingerprint: Some(cert_fingerprint()),
    };
    let status = tokio::time::timeout(
        SOON,
        nett_node::http::call(&target, "GET", "/api/v1/site/status", Some(&token), None),
    )
    .await
    .expect("answered while the other connection says nothing");
    assert!(status.is_ok(), "{status:?}");
}

/// A request head is refused once it passes its size limit, however much more its sender has: the
/// Hub does not hold what it has read to wait for the rest.
#[tokio::test]
async fn a_request_head_over_the_size_limit_is_refused() {
    let (hub, _app, _token, _site, _state, _linked_tmp) =
        linked("connections-head", "https://127.0.0.1").await;
    let addr = serve_plain(hub).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    // Under the limit first, which the Hub reads and waits on, then past it
    let head = format!(
        "GET /api/v1/site/status HTTP/1.1\r\nHost: hub\r\nX-Pad: {}",
        "a".repeat(15 * 1024)
    );
    stream.write_all(head.as_bytes()).await.expect("sent");
    tokio::time::sleep(Duration::from_millis(200)).await;
    stream
        .write_all("a".repeat(2 * 1024).as_bytes())
        .await
        .expect("sent");
    let answer = answer(&mut stream).await.expect("answered and closed");
    assert!(answer.starts_with("HTTP/1.1 431 "), "{answer}");
}

/// A connection carries one request: the Hub closes it after the answer, so none stays open
/// holding a place while its sender says nothing more.
#[tokio::test]
async fn a_connection_carries_one_request() {
    let (hub, _app, _token, _site, _state, _linked_tmp) =
        linked("connections-one", "https://127.0.0.1").await;
    let addr = serve_plain(hub).await;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /api/v1/site/status HTTP/1.1\r\nHost: hub\r\n\r\n")
        .await
        .expect("sent");
    let answer = answer(&mut stream).await.expect("answered and closed");
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
}
