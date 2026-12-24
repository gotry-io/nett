//! Following the project's releases (design/release.md section 7): the Hub fetches the release
//! manifest when it starts, every 6 hours and when `nett site upgrade` asks, and holds the
//! release's programs.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nett_node::fetch::FetchBackoff;
use nett_trust::release::MAX_MANIFEST_BYTES;

use crate::hub::Hub;

const EVERY: Duration = Duration::from_secs(6 * 3600);
const TIMEOUT: Duration = Duration::from_secs(30);
/// Characters kept of why a check did not get everything.
const MAX_PROBLEM: usize = 1024;

/// Follows the releases described at `source`, an `https://` URL or a file, for as long as the Hub
/// runs. A failed check keeps the release the Hub holds; while a program is not held, the manifest
/// and the program are fetched again sooner.
pub fn follow(hub: Arc<Hub>, source: String) {
    hub.release_checks.start();
    tokio::spawn(async move {
        let mut retry = FetchBackoff::default();
        loop {
            hub.release_checks.begin();
            let taken = match manifest(&source).await {
                Ok(bytes) => hub.take_release(bytes).await,
                Err(e) => Err(e),
            };
            let (wait, problem) = match taken {
                Ok(missing) => match missing.first() {
                    None => {
                        tracing::debug!(%source, "release manifest checked");
                        retry = FetchBackoff::default();
                        (EVERY, None)
                    }
                    Some(first) => {
                        let wait = retry.next_delay();
                        tracing::info!(%source, missing = missing.len(), wait_secs = wait.as_secs(), "programs of the release not held yet; fetching them again later");
                        let problem = match missing.len() {
                            1 => first.clone(),
                            n => format!("{first}, and {} more", n - 1),
                        };
                        (wait, Some(problem))
                    }
                },
                Err(e) => {
                    tracing::warn!(%source, error = %e, "fetching the release manifest");
                    (EVERY, Some(e))
                }
            };
            hub.release_checks.end(problem.as_deref().map(printable));
            hub.release_checks.asked(wait).await;
        }
    });
}

async fn manifest(source: &str) -> Result<Vec<u8>, String> {
    if source.starts_with("https://") {
        return nett_node::http::get(source, MAX_MANIFEST_BYTES, TIMEOUT)
            .await
            .map_err(|e| e.to_string());
    }
    nett_core::file::read_bounded(
        Path::new(source),
        u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(u64::MAX),
    )
    .map_err(|e| format!("{source}: {e}"))?
    .ok_or_else(|| format!("{source} is not there"))
}

/// A reason as a command shows it in the user's terminal: it can quote what the website sent.
fn printable(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_PROBLEM)
        .collect()
}
