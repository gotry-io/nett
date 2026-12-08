//! The Hub's listener (design/hub.md section 4, protocol.md section 11). Anyone who reaches the
//! Hub can open a connection, so before the Hub knows a connection's sender it bounds what the
//! connection costs: how many are handled at a time, how large a request head is, and how long
//! the handshake and the head may take.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode, header};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service as _, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::gateway::Peer;

/// Connections handled at a time. A node's session leaves its connection once it is a WebSocket
/// and is counted on its own (`hub::MAX_CONNECTIONS`), so these are requests, live views, and
/// connections that have not sent their request yet.
pub const MAX_HTTP_CONNECTIONS: usize = 128;
/// The largest request head: nett's requests carry a token and a few short headers, and a reverse
/// proxy adds a few more.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How long a connection has to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a TLS handshake may take.
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// The wait after the system refuses a connection, as when it is out of file descriptors.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// How often the log says that connections over the limit are being closed: anyone can cause
/// one, so each does not get a line.
const CLOSED_REPORT: Duration = Duration::from_secs(60);

fn http() -> http1::Builder {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES);
    http
}

/// Serves `app` on `listener`, terminating TLS when given an acceptor, with at most `limit`
/// connections at a time: one more is closed as it is accepted, so its sender learns at once and
/// tries again. When `shutdown` completes no more are accepted, and the requests being answered
/// get `grace` to finish.
pub(crate) async fn run(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    app: Router,
    limit: usize,
    grace: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let places = Arc::new(Semaphore::new(limit));
    let (stop, stopping) = watch::channel(false);
    let http = http();
    let (mut closed, mut reported) = (0u64, None::<tokio::time::Instant>);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(connection) => connection,
            Err(e) => {
                tracing::warn!(error = %e, "accepting a connection");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let Ok(place) = places.clone().try_acquire_owned() else {
            closed += 1;
            if reported.is_none_or(|at| at.elapsed() >= CLOSED_REPORT) {
                tracing::warn!(
                    closed,
                    limit,
                    "connections closed: as many as the Hub handles at a time are open"
                );
                (closed, reported) = (0, Some(tokio::time::Instant::now()));
            }
            continue;
        };
        let (http, tls, app, mut stopping) =
            (http.clone(), tls.clone(), app.clone(), stopping.clone());
        // The handshake and the request run here, off the loop that accepts: a connection that
        // says nothing holds up no other
        tokio::spawn(async move {
            let _place = place;
            let Some(acceptor) = tls else {
                return connection(&http, stream, peer, app, stopping).await;
            };
            let handshake = tokio::select! {
                handshake = tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(stream)) => handshake,
                () = stopped(&mut stopping) => return,
            };
            match handshake {
                Ok(Ok(stream)) => connection(&http, stream, peer, app, stopping).await,
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        });
    }
    stop.send_replace(true);
    // A connection holds its place until it ends
    let all = u32::try_from(limit).expect("the connection limit fits in u32");
    if tokio::time::timeout(grace, places.acquire_many(all))
        .await
        .is_err()
    {
        tracing::warn!("requests were still being answered when the Hub stopped");
    }
}

/// Completes when the Hub stops; a listener that is gone has stopped too.
async fn stopped(stopping: &mut watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stop| *stop).await;
}

/// Answers the one request of a connection: nett's clients open a connection for each request,
/// and one kept open would hold its place while its sender says nothing. The answer says so
/// itself, since a node's WebSocket goes on over its connection. When the Hub stops, a connection
/// that has sent nothing ends, and a request being answered finishes first.
async fn connection<I>(
    http: &http1::Builder,
    io: I,
    peer: SocketAddr,
    app: Router,
    mut stopping: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let app = TowerToHyperService::new(app);
    let service = service_fn(move |mut request: Request<Incoming>| {
        // The gateway learns a machine's public address from where its connection comes
        request.extensions_mut().insert(ConnectInfo(Peer(peer)));
        let answer = app.call(request);
        async move {
            let mut answer = answer.await?;
            if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                answer
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            Ok::<_, std::convert::Infallible>(answer)
        }
    });
    let mut connection = std::pin::pin!(
        http.serve_connection(TokioIo::new(io), service)
            .with_upgrades()
    );
    let ended = tokio::select! {
        ended = connection.as_mut() => ended,
        () = stopped(&mut stopping) => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(e) = ended {
        tracing::debug!(%peer, error = %e, "connection ended");
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::*;

    /// Longer than an answer takes on this machine, shorter than any of the time limits.
    const SOON: Duration = Duration::from_secs(3);

    fn app() -> Router {
        Router::new().route("/", get(|| async { "ok" }))
    }

    fn peer() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], 40000))
    }

    /// A connection over an in-memory stream, so the paused clock moves on to the time limit as
    /// soon as both ends wait; returns how long the Hub kept it after `sent`.
    async fn kept_for(sent: &[u8]) -> Duration {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let (_stop, stopping) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let hub = tokio::spawn(async move {
            connection(&http(), server, peer(), app(), stopping).await;
        });
        client.write_all(sent).await.expect("sent");
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("closed");
        hub.await.expect("no panic");
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_head_that_does_not_arrive_ends_the_connection() {
        let silent = kept_for(b"").await;
        assert!(
            silent >= HEAD_TIMEOUT && silent < HEAD_TIMEOUT + SOON,
            "{silent:?}"
        );
        let unfinished = kept_for(b"GET / HTTP/1.1\r\nHost: hub\r\n").await;
        assert!(
            unfinished >= HEAD_TIMEOUT && unfinished < HEAD_TIMEOUT + SOON,
            "{unfinished:?}"
        );
    }

    /// What the Hub sends on a new connection until it closes it, after the connection sent
    /// `request`; `None` when the connection is still open after `SOON`.
    async fn answer(addr: SocketAddr, request: &[u8]) -> Option<String> {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(request).await.expect("sent");
        let mut all = Vec::new();
        tokio::time::timeout(SOON, stream.read_to_end(&mut all))
            .await
            .ok()?
            .ok()?;
        Some(String::from_utf8_lossy(&all).into_owned())
    }

    /// The listener with `limit` places, its address, and what stops it. The time it gives requests
    /// to finish is long, so one that stops within `SOON` waited for nothing.
    async fn listening(
        limit: usize,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let grace = Duration::from_secs(60);
        let hub = tokio::spawn(run(listener, None, app(), limit, grace, async move {
            stopped.await.ok();
        }));
        (addr, stop, hub)
    }

    #[tokio::test]
    async fn connections_over_the_limit_are_closed_as_they_are_accepted() {
        let (addr, _stop, _hub) = listening(2).await;
        // Two connections that say nothing hold the two places
        let first = TcpStream::connect(addr).await.expect("connect");
        let _second = TcpStream::connect(addr).await.expect("connect");
        assert_eq!(answer(addr, b"").await.as_deref(), Some(""), "closed");
        // A place that is free again goes to the next connection
        drop(first);
        let request = b"GET / HTTP/1.1\r\nHost: hub\r\n\r\n";
        let answered = async {
            loop {
                match answer(addr, request).await {
                    Some(answer) if answer.starts_with("HTTP/1.1 200 ") => break,
                    _ => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        };
        tokio::time::timeout(SOON, answered)
            .await
            .expect("answered once a place is free");
    }

    #[tokio::test]
    async fn stopping_does_not_wait_for_a_connection_that_says_nothing() {
        let (addr, stop, hub) = listening(2).await;
        let mut silent = TcpStream::connect(addr).await.expect("connect");
        // The Hub has taken the connection before it stops
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(()).expect("the Hub is running");
        tokio::time::timeout(SOON, hub)
            .await
            .expect("the Hub stops")
            .expect("no panic");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(SOON, silent.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "the connection is closed");
    }
}
