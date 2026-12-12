//! The limit on open files (architecture.md section 13.2). Service managers start a service with a
//! soft limit sized for programs built around `select()`, 256 under launchd and 1024 under systemd,
//! below what nett's bounds hold at once; each nett service raises it to the hard limit when it
//! starts, as Go's runtime does for every Go program (go1.27.5 `src/syscall/rlimit.go`).

use std::fmt;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Descriptors a service keeps for itself besides those its bounds count: its runtime, listening and
/// local sockets, the mesh interface and the files it reads.
pub const RESERVE: u64 = 128;

/// What the nett daemon's bounds hold at once: a served or forwarded connection holds two
/// descriptors (from the mesh and on to its destination), a served port and a smart gateway's
/// forwarding port listen on IPv4 and IPv6, a UDP flow through the gateway holds its socket, and a
/// transport target holds its loopback port and its connection.
pub const DAEMON: u64 = 2 * crate::forward::MAX_CONNECTIONS as u64
    + 2 * (nett_trust::payload::MAX_SERVED_PORTS as u64 + 1)
    + crate::forward::MAX_FLOWS as u64
    + 2 * crate::loopback::MAX_PORTS as u64
    + RESERVE;

/// A soft limit below what a service's bounds hold at once: only a hard limit that low keeps it
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortfall {
    pub limit: u64,
    pub need: u64,
}

impl fmt::Display for Shortfall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the limit on open files is {}, below the {} this service's bounds hold at once; \
             raise the hard limit its service manager sets (LimitNOFILE= under systemd)",
            self.limit, self.need
        )
    }
}

/// Raises the soft limit on open files to the hard limit, and on macOS to at most
/// `kern.maxfilesperproc`, since older releases refuse a soft limit above it, as Go caps it
/// (go1.27.5 `src/syscall/rlimit_darwin.go`). Logs the change, and returns the shortfall when the
/// limit stays below `need`.
pub fn raise_for(need: u64) -> Option<Shortfall> {
    let before = getrlimit(Resource::Nofile);
    let target = before.maximum;
    #[cfg(target_os = "macos")]
    let target = match crate::sys::max_files_per_proc() {
        Ok(most) => Some(target.map_or(most, |t| t.min(most))),
        Err(_) => target,
    };
    if below(before.current, target)
        && let Err(error) = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: target,
                maximum: before.maximum,
            },
        )
    {
        // The shortfall below says whether it matters
        tracing::debug!(%error, "raising the limit on open files");
    }
    let now = getrlimit(Resource::Nofile).current;
    if now != before.current {
        tracing::info!(
            from = %Shown(before.current),
            to = %Shown(now),
            "raised the limit on open files"
        );
    }
    now.filter(|&limit| limit < need)
        .map(|limit| Shortfall { limit, need })
}

/// Whether limit `a` is below limit `b`, `None` being unlimited.
fn below(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a < b,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// A limit as the log shows it.
struct Shown(Option<u64>);

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(limit) => write!(f, "{limit}"),
            None => f.write_str("unlimited"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use nett_trust::payload::ServedPort;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::forward::MAX_CONNECTIONS;
    use crate::serve::Served;

    /// The soft limit launchd starts a service with.
    const LAUNCHD_SOFT_LIMIT: u64 = 256;
    /// Set in the child process that runs
    /// [`forwards_every_connection_its_bound_allows_after_starting_with_launchds_limit`].
    const CHILD: &str = "NETT_OPEN_FILES_CHILD";

    /// The soft limit in force, `None` when unlimited.
    fn limit() -> Option<u64> {
        getrlimit(Resource::Nofile).current
    }

    /// Sets the soft limit, keeping the hard one.
    fn set_soft_limit(current: u64) -> rustix::io::Result<()> {
        let maximum = getrlimit(Resource::Nofile).maximum;
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(current),
                maximum,
            },
        )
    }

    #[test]
    fn limits_compare_with_unlimited_above_any_number() {
        assert!(below(Some(256), Some(1024)));
        assert!(below(Some(256), None));
        assert!(!below(Some(1024), Some(1024)));
        assert!(!below(None, None));
        assert!(!below(None, Some(1024)));
    }

    #[test]
    fn a_shortfall_names_the_limit_the_need_and_what_to_raise() {
        let text = Shortfall {
            limit: 1024,
            need: 2176,
        }
        .to_string();
        assert!(text.contains("1024") && text.contains("2176") && text.contains("LimitNOFILE"));
    }

    /// The daemon on macOS ran out of descriptors under launchd's soft limit long before the served
    /// connections its bound allows, and reset each connection beyond that unread. A child process of this
    /// test starts with that limit, as the service does, raises it, and forwards as many connections
    /// at once as the bound allows, each answered. The limit is the whole process's, so the child
    /// holds it apart from the other tests.
    #[test]
    fn a_service_started_with_launchds_limit_forwards_every_connection_its_bound_allows() {
        let me = std::env::current_exe().expect("test binary");
        let out = std::process::Command::new(me)
            .args([
                "--ignored",
                "--exact",
                "open_files::tests::forwards_every_connection_its_bound_allows_after_starting_with_launchds_limit",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("running the child");
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Child half of [`a_service_started_with_launchds_limit_forwards_every_connection_its_bound_allows`].
    #[test]
    #[ignore = "started by a_service_started_with_launchds_limit_forwards_every_connection_its_bound_allows"]
    fn forwards_every_connection_its_bound_allows_after_starting_with_launchds_limit() {
        assert!(std::env::var_os(CHILD).is_some(), "run by its parent test");
        set_soft_limit(LAUNCHD_SOFT_LIMIT).expect("starting with launchd's limit");
        // This process also holds the clients and the service's end: two more per connection
        let need = DAEMON + 2 * MAX_CONNECTIONS as u64;
        assert_eq!(raise_for(need), None, "limit {:?}", limit());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            // A service on loopback that answers each connection's first byte once
            let service = TcpListener::bind("127.0.0.1:0").await.expect("service");
            let port = service.local_addr().expect("addr").port();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = service.accept().await {
                    tokio::spawn(async move {
                        let mut byte = [0u8; 1];
                        if stream.read_exact(&mut byte).await.is_ok() {
                            let _ = stream.write_all(&byte).await;
                        }
                        // Held open until the client closes, as a page's slow downloads are
                        let _ = stream.read(&mut byte).await;
                    });
                }
            });
            let front = std::net::TcpListener::bind("127.0.0.1:0").expect("front");
            let front_addr: SocketAddr = front.local_addr().expect("addr");
            let mut served = Served::new(tokio::runtime::Handle::current());
            served
                .start(
                    ServedPort::tcp(port),
                    vec![front],
                    &["127.0.0.0/8".parse().expect("prefix")],
                )
                .expect("started");

            let mut clients = Vec::with_capacity(MAX_CONNECTIONS);
            for i in 0..MAX_CONNECTIONS {
                let mut client = TcpStream::connect(front_addr)
                    .await
                    .unwrap_or_else(|e| panic!("connection {i}: {e}"));
                let byte = u8::try_from(i % 256).expect("a byte");
                client.write_all(&[byte]).await.expect("request");
                clients.push((client, byte));
            }
            for (i, (client, byte)) in clients.iter_mut().enumerate() {
                let mut reply = [0u8; 1];
                let read =
                    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
                        .await;
                assert!(
                    matches!(read, Ok(Ok(_))) && reply[0] == *byte,
                    "connection {i} of {MAX_CONNECTIONS} held at once: {read:?}"
                );
            }
        });
    }
}
