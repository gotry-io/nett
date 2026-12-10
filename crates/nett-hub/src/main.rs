//! `nett-hub`: the mesh control plane, with no UI (ADR 0024, design/hub.md). Commands are in hub.md
//! section 8: `serve` runs the service, `init` prints a one-time link code, and `reset` invalidates
//! the link with the site.

// The output macros (out!, outln!, err!, errln!), which do not panic when the reader has gone
#[macro_use]
extern crate nett_core;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use lexopt::ValueExt as _;
use nett_hub::{db, hub, now, random, sha256, tls};
use nett_mesh::key::PrivateKey;
use nett_proto::token::{Bytes32, LinkCode};

/// Validity period of the link code (auth.md section 4.1).
const LINK_VALIDITY_SECS: i64 = 3600;
const DEFAULT_DATA: &str = "/var/lib/nett-hub";
const DEFAULT_LISTEN: &str = "127.0.0.1:8480";
const KEY_FILE: &str = "hub.key";
const DB_FILE: &str = "hub.db";
/// The database as it was before the Hub's new version started, until that version settles
/// (design/release.md section 7).
const DB_BEFORE_UPGRADE: &str = "hub.db.previous";
/// The Hub's own program in its data directory (ADR 0026).
const PROGRAM: &str = "nett-hub";
/// A new version has settled once a node's session started, or after this long.
const SETTLED: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// Where the Hub learns about new releases (design/release.md section 7).
const DEFAULT_RELEASES: &str = "https://nett.gotry.io/release.json";
const RELEASES_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
const RELEASES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// A program of the release the Hub could not fetch is fetched again after this long, then after
/// twice as long each time up to `RETRY_MAX` (design/release.md section 7).
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(60);
const RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(3600);

const USAGE: &str = "usage: nett-hub <command> [--data <dir>]

  serve [--listen <address:port>] [--tls-cert <cert.pem> --tls-key <key.pem>]
        [--releases <https URL> | <file> | off]
                       run the Hub; it listens on 127.0.0.1:8480 behind a reverse proxy by default.
                       Machines upgrade to the release described at --releases (default
                       https://nett.gotry.io/release.json, checked every 6 hours); off turns that off
  init --url https://<host> [--tls-cert <cert.pem>]
                       print a one-time link code for `nett site link`, valid for an hour
  reset                forget the linked site and its machines; the Hub identity key stays
  restore <hub-backup.enc>
                       rebuild the Hub in an empty data directory from the encrypted backup a
                       machine keeps; asks for the nett-backup-… line from the site directory
  openapi              print the OpenAPI document of the Hub API

The data directory defaults to /var/lib/nett-hub.";

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    nett_node::launch::keep_name();
    logs().with_writer(std::io::stderr).init();
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            errln!("nett-hub: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The Hub's log format; systemd collects standard error into the journal.
fn logs() -> tracing_subscriber::fmt::SubscriberBuilder<
    tracing_subscriber::fmt::format::DefaultFields,
    tracing_subscriber::fmt::format::Format,
    tracing_subscriber::filter::LevelFilter,
> {
    tracing_subscriber::fmt().with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
}

fn run() -> anyhow::Result<()> {
    let mut parser = lexopt::Parser::from_env();
    let mut words = Vec::new();
    let mut data = PathBuf::from(DEFAULT_DATA);
    let (mut listen, mut url, mut cert, mut key) = (None, None, None, None);
    let mut releases = DEFAULT_RELEASES.to_owned();
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Value(v) => words.push(v.string()?),
            lexopt::Arg::Long("data") => data = PathBuf::from(parser.value()?),
            lexopt::Arg::Long("listen") => listen = Some(parser.value()?.string()?),
            lexopt::Arg::Long("url") => url = Some(parser.value()?.string()?),
            lexopt::Arg::Long("tls-cert") => cert = Some(PathBuf::from(parser.value()?)),
            lexopt::Arg::Long("tls-key") => key = Some(PathBuf::from(parser.value()?)),
            lexopt::Arg::Long("releases") => releases = parser.value()?.string()?,
            lexopt::Arg::Long("help") | lexopt::Arg::Short('h') => {
                outln!("{USAGE}");
                return Ok(());
            }
            other => return Err(other.unexpected().into()),
        }
    }
    if words.first().is_some_and(|w| w != "openapi") {
        run_newest(&data, words.first().is_some_and(|w| w == "serve"));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    match words.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["serve"] => {
            let listen: SocketAddr = listen
                .as_deref()
                .unwrap_or(DEFAULT_LISTEN)
                .parse()
                .context("--listen")?;
            let tls = match (cert, key) {
                (Some(c), Some(k)) => Some((c, k)),
                (None, None) => None,
                _ => bail!("--tls-cert and --tls-key go together"),
            };
            if let Some(short) = nett_mesh::open_files::raise_for(nett_hub::OPEN_FILES) {
                tracing::error!("{short}");
            }
            runtime.block_on(serve(&data, listen, tls, &releases))
        }
        ["init"] => {
            let url = url.context("--url https://<host> is needed: machines and the site connect there")?;
            runtime.block_on(init(&data, &url, cert.as_deref()))
        }
        ["openapi"] => {
            out!("{}", nett_hub::openapi::json()?);
            Ok(())
        }
        ["restore", file] => runtime.block_on(restore(&data, Path::new(file))),
        ["reset"] => runtime.block_on(async {
            let db = db::Db::open(&data.join(DB_FILE)).await?;
            db.reset().await?;
            outln!("Forgot the linked site and its machines. Run `nett-hub init --url …` for a new link code.");
            anyhow::Ok(())
        }),
        _ => bail!(USAGE),
    }
}

/// The Hub's program in its data directory, which it upgrades to, when this build has a Hub
/// target and release keys.
fn staged(data: &Path) -> Option<nett_node::launch::Staged> {
    Some(nett_node::launch::Staged {
        keys: nett_trust::release::ReleaseKeys::built_in().ok()?,
        target: nett_trust::release::hub_target()?,
        current: env!("CARGO_PKG_VERSION").parse().ok()?,
        dir: data.to_path_buf(),
        name: PROGRAM,
    })
}

/// The installed program's check (ADR 0026): runs the newer verified version in the data
/// directory in this process, and continues with this one when there is none or it does not
/// start. At the start of the service it counts the starts of a new version and goes back from one
/// that does not settle, with the database it found.
fn run_newest(data: &Path, start: bool) {
    let Some(staged) = staged(data) else {
        return;
    };
    let rollback = || {
        let before = data.join(DB_BEFORE_UPGRADE);
        if !before.exists() {
            return;
        }
        for leftover in ["hub.db-wal", "hub.db-shm"] {
            std::fs::remove_file(data.join(leftover)).ok();
        }
        match std::fs::rename(&before, data.join(DB_FILE)) {
            Ok(()) => tracing::info!("restored the database from before the upgrade"),
            Err(e) => tracing::error!(error = %e, "restoring the database from before the upgrade"),
        }
    };
    if let nett_node::launch::Check::Newer { version, file } = staged.check(start, &rollback) {
        #[cfg(target_os = "linux")]
        {
            tracing::info!(%version, "running the newer version in the data directory");
            let error = nett_node::launch::exec(&file);
            tracing::error!(%version, %error, "running the newer version; this one continues");
            if start {
                staged.refuse(version, &format!("it does not run: {error}"), &rollback);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (version, file);
    }
}

/// Upgrades after the Hub has stopped (design/release.md section 7): keeps a copy of the database
/// for a rollback, places the new program and runs the installed program's check on it in this
/// process. Returns only when that fails.
async fn upgrade(hub: &hub::Hub, data: &Path, upgrade: hub::SelfUpgrade) -> anyhow::Result<()> {
    let staged = hub
        .upgrade
        .as_ref()
        .context("the Hub has no program of its own to upgrade")?;
    let before = data.join(DB_BEFORE_UPGRADE);
    std::fs::remove_file(&before).ok();
    hub.db
        .snapshot(&before)
        .await
        .context("copying the database before the upgrade")?;
    hub.db.close().await;
    staged
        .place(upgrade.version, &upgrade.minisig)
        .map_err(anyhow::Error::msg)?;
    tracing::info!(version = %upgrade.version, "Hub upgrading");
    let error = nett_node::launch::relaunch();
    Err(anyhow::Error::new(error).context(format!(
        "running {} after placing {}",
        nett_node::launch::installed().display(),
        upgrade.version
    )))
}

/// Rebuilds the Hub from a backup a machine keeps (design/hub.md section 8.2): opens it with the site's
/// backup key, then writes the Hub identity key and the database into an empty data directory.
async fn restore(data: &Path, file: &Path) -> anyhow::Result<()> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    if data.join(KEY_FILE).exists() || data.join(DB_FILE).exists() {
        bail!(
            "{} already holds a Hub; restore into an empty data directory",
            data.display()
        );
    }
    let sealed = nett_mesh::config::read_bounded(file, nett_trust::MAX_BACKUP_BYTES as u64)
        .with_context(|| format!("reading {}", file.display()))?
        .with_context(|| format!("{} does not exist", file.display()))?;
    if std::io::stdin().is_terminal() {
        err!("Backup key (the nett-backup-… line in backup.key of the site directory): ");
        std::io::stderr().flush().ok();
    }
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the backup key")?;
    let key = nett_trust::backup::BackupKey::from_line(&line)?;
    let plain = nett_trust::backup::open(&key, &sealed)?;
    let bundle: hub::BackupBundle =
        serde_json::from_slice(&plain).context("the backup holds no Hub")?;
    if bundle.v != 1 {
        bail!("backup format {} is newer than this nett-hub", bundle.v);
    }
    prepare_dir(data)?;
    PrivateKey::from_bytes(bundle.hub_key).save_new(&data.join(KEY_FILE))?;
    write_new(&data.join(DB_FILE), &bundle.db)?;
    let db = db::Db::open(&data.join(DB_FILE)).await?;
    let url = db.hub().await?.map(|h| h.url).unwrap_or_default();
    let (generation, machines) = match db.site().await? {
        Some((generation, json)) => (
            generation,
            nett_site::state::State::from_json(json.as_bytes())
                .map(|s| s.machines.len())
                .unwrap_or(0),
        ),
        None => (0, 0),
    };
    outln!(
        "Restored the Hub for {url} from a backup made at {}: {machines} machines, generation {generation}.
         Start `nett-hub serve --data {}` and point {url} at this host; the machines connect on their own.
         Then run any `nett site` command on the computer that holds the site: it pushes what changed since the backup.",
        nett_trust::encoding::Timestamp::from_unix_seconds(bundle.made_at),
        data.display()
    );
    Ok(())
}

fn prepare_dir(data: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data)
        .with_context(|| format!("creating {}", data.display()))
}

/// A new file with mode `0600`.
fn write_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// Data directory (`0700`) and the Hub identity key (`0600`, generated if absent).
fn prepare(data: &Path) -> anyhow::Result<PrivateKey> {
    prepare_dir(data)?;
    let path = data.join(KEY_FILE);
    if path.exists() {
        return Ok(PrivateKey::load(&path)?);
    }
    let key = PrivateKey::generate()?;
    key.save_new(&path)?;
    Ok(key)
}

fn fingerprint(cert: &Path) -> anyhow::Result<[u8; 32]> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let der = CertificateDer::from_pem_file(cert)
        .with_context(|| format!("reading {}", cert.display()))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, der.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

async fn init(data: &Path, url: &str, cert: Option<&Path>) -> anyhow::Result<()> {
    if !url.starts_with("https://") {
        bail!("--url must start with https://: machines verify the Hub's certificate");
    }
    let key = prepare(data)?;
    let db = db::Db::open(&data.join(DB_FILE)).await?;
    let secret =
        random::<32>().map_err(|_| anyhow::anyhow!("the system random number generator failed"))?;
    if !db
        .set_link(
            url.trim_end_matches('/'),
            &sha256(&secret),
            now() + LINK_VALIDITY_SECS,
        )
        .await?
    {
        bail!("this Hub is already linked to a site; `nett-hub reset` forgets it first");
    }
    let code = LinkCode {
        url: url.trim_end_matches('/').to_owned(),
        hub_key: Bytes32(*key.public_key().as_bytes()),
        secret: Bytes32(secret),
        tls_fingerprint: cert.map(fingerprint).transpose()?.map(Bytes32),
    };
    outln!(
        "Hub initialized. Link your site from the computer that holds it, within 1 hour:\n  nett site link {}",
        code.encode()
    );
    if cert.is_none() {
        // Behind a reverse proxy (design/hub.md section 8): only these two path prefixes are
        // forwarded, and the user's other configuration is left untouched
        let host = url.trim_start_matches("https://").trim_end_matches('/');
        outln!(
            "\nThe reverse proxy in front of the Hub forwards two paths to it, for example in Caddy:\n  \
             {host} {{\n      reverse_proxy /api/v1/* 127.0.0.1:8480\n      \
             reverse_proxy /node/v1/connect 127.0.0.1:8480\n  }}"
        );
    }
    Ok(())
}

/// Fetches the release manifest now and every 6 hours, and holds its programs; a failure keeps the
/// previous manifest. While a program is not held, both are fetched again sooner.
fn follow_releases(hub: std::sync::Arc<hub::Hub>, source: String) {
    if source == "off" {
        tracing::info!("upgrades are off");
        return;
    }
    tokio::spawn(async move {
        let mut retry = RETRY_FIRST;
        loop {
            let fetched = if source.starts_with("https://") {
                nett_node::http::get(
                    &source,
                    nett_trust::release::MAX_MANIFEST_BYTES,
                    RELEASES_TIMEOUT,
                )
                .await
                .map_err(|e| e.to_string())
            } else {
                nett_mesh::config::read_bounded(
                    Path::new(&source),
                    u64::try_from(nett_trust::release::MAX_MANIFEST_BYTES).unwrap_or(u64::MAX),
                )
                .map_err(|e| e.to_string())
                .and_then(|b| b.ok_or_else(|| "not a regular file".to_owned()))
            };
            let taken = match fetched {
                Ok(bytes) => hub.take_release(bytes).await,
                Err(e) => Err(e),
            };
            let wait = match taken {
                Ok(missing) if missing.is_empty() => {
                    tracing::debug!(%source, "release manifest checked");
                    retry = RETRY_FIRST;
                    RELEASES_EVERY
                }
                Ok(missing) => {
                    let wait = retry;
                    retry = (retry * 2).min(RETRY_MAX);
                    tracing::info!(%source, missing = missing.len(), wait_secs = wait.as_secs(), "programs of the release not held yet; fetching them again later");
                    wait
                }
                Err(e) => {
                    tracing::warn!(%source, error = %e, "fetching the release manifest");
                    RELEASES_EVERY
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

async fn serve(
    data: &Path,
    listen: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
    releases: &str,
) -> anyhow::Result<()> {
    let key = prepare(data)?;
    let db = db::Db::open(&data.join(DB_FILE)).await?;
    let url =
        db.hub().await?.map(|h| h.url).context(
            "the Hub is not initialized; run `nett-hub init --url https://<host>` first",
        )?;
    let release_keys = nett_trust::release::ReleaseKeys::built_in()
        .context("reading the release public keys built into nett-hub")?;
    let hub = hub::Hub::load(
        db,
        x25519_dalek::StaticSecret::from(*key.as_bytes()),
        url,
        Some(data.to_path_buf()),
        release_keys,
        staged(data),
    )
    .await
    .map_err(anyhow::Error::msg)?;
    settle(hub.clone(), data);
    let mut upgrade_ready = hub.upgrade_ready();
    follow_releases(hub.clone(), releases.to_owned());
    let acceptor = tls
        .map(|(cert, key)| tls::acceptor(&cert, &key))
        .transpose()?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    tracing::info!(%listen, tls = acceptor.is_some(), "Hub listening");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing the SIGTERM handler")?;
    let upgrading = std::sync::Arc::new(std::sync::Mutex::new(None));
    let shutdown = {
        let upgrading = upgrading.clone();
        async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
                Ok(upgrade) = upgrade_ready.wait_for(Option::is_some) => {
                    *upgrading.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        upgrade.clone();
                }
            }
            tracing::info!("Hub stopping");
        }
    };
    nett_hub::serve(listener, acceptor, hub.clone(), shutdown).await;
    let upgrade_to = upgrading
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    match upgrade_to {
        Some(to) => upgrade(&hub, data, to).await,
        None => Ok(()),
    }
}

/// A new version of the Hub has settled once a node's session started, or after `SETTLED`
/// (design/release.md section 7): its starts are no longer counted and the database copy from
/// before it goes.
fn settle(hub: std::sync::Arc<hub::Hub>, data: &Path) {
    let before = data.join(DB_BEFORE_UPGRADE);
    let Some(staged) = hub.upgrade.clone() else {
        return;
    };
    if staged.pending() != Some(staged.current) {
        std::fs::remove_file(&before).ok();
        return;
    }
    tokio::spawn(async move {
        tokio::select! {
            () = hub.first_session() => {}
            () = tokio::time::sleep(SETTLED) => {}
        }
        if staged.settled() {
            tracing::info!(version = %staged.current, "upgrade complete");
        }
        std::fs::remove_file(&before).ok();
    });
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("no test thread panics")
                .extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Logs are read in the journal and in log files, where terminal color codes are noise: the
    /// log formatter is built without color support, so no process writes them.
    #[test]
    fn logs_carry_no_terminal_color_codes() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = super::logs().with_writer(move || writer.clone()).finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(node_id = "node_1", "link lost");
        });
        let line = String::from_utf8(buffer.0.lock().expect("no test thread panics").clone())
            .expect("logs are UTF-8");
        assert!(
            line.contains("WARN") && line.contains("link lost"),
            "{line:?}"
        );
        assert!(!line.contains('\x1b'), "{line:?}");
    }
}
