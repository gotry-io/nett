//! Pending starts and failed releases for both installation strategies (ADR 0026).
//! The installed program and its replacement must be able to read each other's files.

use std::collections::BTreeMap;
use std::path::Path;

use nett_trust::release::Version;
use serde::{Deserialize, Serialize};

/// After this long without a session, both the Hub and a node count a new program as working.
pub const SETTLED: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// A new version that starts this many times without settling is rolled back.
pub(crate) const MAX_STARTS: u32 = 3;
/// Failed versions remembered so that they are not tried again.
const MAX_FAILED: usize = 16;

pub const STATE_FILE: &str = "upgrade.json";
pub const MARKER_FILE: &str = "upgrade-pending.json";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    /// Version → why it was not installed or was rolled back.
    #[serde(default)]
    failed: BTreeMap<String, String>,
}

/// The upgrade marker: a new version that has not settled yet, and how often it started.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Marker {
    pub(crate) version: String,
    pub(crate) previous: String,
    starts: u32,
}

/// The versions in `dir`'s `upgrade.json` that were not installed or were rolled back, with why.
fn failed(dir: &Path) -> BTreeMap<String, String> {
    std::fs::read(dir.join(STATE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<State>(&b).ok())
        .unwrap_or_default()
        .failed
}

/// Why this particular release must be skipped.
pub fn failure(dir: &Path, version: &str) -> Option<String> {
    failed(dir).remove(version)
}

/// The highest version that was not installed or was rolled back, with why.
pub fn last_failure(dir: &Path) -> Option<(Version, String)> {
    failed(dir)
        .into_iter()
        .filter_map(|(v, reason)| Some((v.parse().ok()?, reason)))
        .max_by_key(|(v, _)| *v)
}

pub(crate) fn record_failure(dir: &Path, version: Version, reason: &str) {
    let mut state = State {
        failed: failed(dir),
    };
    state.failed.insert(version.to_string(), reason.to_owned());
    while state.failed.len() > MAX_FAILED {
        let Some(oldest) = state.failed.keys().next().cloned() else {
            break;
        };
        state.failed.remove(&oldest);
    }
    if let Ok(json) = serde_json::to_vec_pretty(&state)
        && let Err(e) = crate::config::write_private(&dir.join(STATE_FILE), &json)
    {
        tracing::warn!(error = %e, "recording the failed upgrade");
    }
}

pub(crate) fn read_marker(dir: &Path) -> Option<Marker> {
    std::fs::read(dir.join(MARKER_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn write_marker(dir: &Path, marker: &Marker) -> Result<(), String> {
    let json = serde_json::to_vec(marker).map_err(|e| e.to_string())?;
    crate::config::write_private(&dir.join(MARKER_FILE), &json)
}

pub(crate) fn clear_marker(dir: &Path) {
    std::fs::remove_file(dir.join(MARKER_FILE)).ok();
}

/// Both installation strategies start counting once the verified program is in place.
pub(crate) fn mark_pending(dir: &Path, version: Version, previous: Version) -> Result<(), String> {
    write_marker(
        dir,
        &Marker {
            version: version.to_string(),
            previous: previous.to_string(),
            starts: 0,
        },
    )
}

impl Marker {
    /// Count the start before handing control to the new program. A failure to
    /// persist the count leaves it eligible, just as a missing marker does.
    pub(crate) fn count_start(&mut self, dir: &Path) -> bool {
        if self.starts >= MAX_STARTS {
            return false;
        }
        self.starts += 1;
        if let Err(e) = write_marker(dir, self) {
            tracing::warn!(error = %e, "counting the start of the new version");
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installer_reads_existing_pending_and_failed_upgrades() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path();
        std::fs::write(
            path.join("upgrade-pending.json"),
            br#"{"version":"0.10.0","previous":"0.9.0","starts":2}"#,
        )
        .expect("pending");
        let marker = read_marker(path).expect("upgrade");
        assert_eq!(marker.version, "0.10.0");
        assert_eq!(marker.previous, "0.9.0");
        assert_eq!(marker.starts, 2);
        std::fs::write(
            path.join("upgrade.json"),
            br#"{"failed":{"0.9.0":"earlier","0.10.0":"later"}}"#,
        )
        .expect("failed");
        assert_eq!(
            last_failure(path),
            Some(("0.10.0".parse().expect("version"), "later".to_owned()))
        );
    }
}
