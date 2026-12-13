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

/// Unknown fields are ignored: the program before an upgrade and the one after read each other's
/// file, and a release one of them cannot read would otherwise never count as failed.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// Version → why it was not installed or was rolled back.
    #[serde(default, deserialize_with = "failed_versions")]
    failed: BTreeMap<Version, String>,
}

/// A legacy file may contain a malformed key or another spelling of a version.
/// Keep every usable release and prefer its canonical spelling when both exist.
fn failed_versions<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<Version, String>, D::Error> {
    let mut failed = BTreeMap::new();
    for (key, reason) in BTreeMap::<String, String>::deserialize(input)? {
        if let Ok(version) = key.parse::<Version>() {
            if key == version.to_string() {
                failed.insert(version, reason);
            } else {
                failed.entry(version).or_insert(reason);
            }
        }
    }
    Ok(failed)
}

impl State {
    fn load(dir: &Path) -> std::io::Result<Self> {
        match std::fs::read(dir.join(STATE_FILE)) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    fn record(&mut self, version: Version, reason: &str) {
        // Make room first. A failure below the other versions must survive its own write.
        self.failed.remove(&version);
        while self.failed.len() >= MAX_FAILED {
            self.failed.pop_first();
        }
        self.failed.insert(version, reason.to_owned());
    }
}

/// The upgrade marker: a new version that has not settled yet, and how often it started.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Marker {
    pub(crate) version: String,
    pub(crate) previous: String,
    starts: u32,
}

/// Why this particular release must be skipped.
pub fn failure(dir: &Path, version: Version) -> Option<String> {
    State::load(dir).ok()?.failed.remove(&version)
}

/// The highest version that was not installed or was rolled back, with why.
pub fn last_failure(dir: &Path) -> Option<(Version, String)> {
    State::load(dir).ok()?.failed.pop_last()
}

pub(crate) fn record_failure(dir: &Path, version: Version, reason: &str) {
    // The failure being recorded is what keeps this release from being installed again after
    // every rollback, so it replaces a history that cannot be read
    let mut state = State::load(dir).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "replacing unreadable upgrade history");
        State::default()
    });
    state.record(version, reason);
    if let Ok(json) = serde_json::to_vec_pretty(&state)
        && let Err(e) = nett_core::file::write_private(&dir.join(STATE_FILE), &json)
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
    nett_core::file::write_private(&dir.join(MARKER_FILE), &json)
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

    fn release(major: u64) -> Version {
        Version {
            major,
            minor: 0,
            patch: 0,
        }
    }

    fn history(dir: &Path) -> BTreeMap<String, String> {
        let bytes = std::fs::read(dir.join("upgrade.json")).expect("history");
        let mut state: serde_json::Value = serde_json::from_slice(&bytes).expect("state");
        serde_json::from_value(state["failed"].take()).expect("version to reason")
    }

    #[test]
    fn a_legacy_spelling_cannot_hide_or_duplicate_a_failure() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(
            dir.path().join("upgrade.json"),
            br#"{"failed":{"01.0.0":"one","2.0.0":"canonical","02.0.0":"alias"}}"#,
        )
        .expect("history");
        assert_eq!(failure(dir.path(), release(1)).as_deref(), Some("one"));
        assert_eq!(
            failure(dir.path(), release(2)).as_deref(),
            Some("canonical")
        );
        record_failure(dir.path(), release(1), "again");
        let kept = history(dir.path());
        assert_eq!(kept.len(), 2);
        assert_eq!(kept["1.0.0"], "again");
        assert_eq!(kept["2.0.0"], "canonical");
    }

    #[test]
    fn failure_history_keeps_the_latest_attempt_and_the_highest_other_versions() {
        let dir = tempfile::tempdir().expect("dir");
        let dir = dir.path();
        for major in 1..=17 {
            record_failure(dir, release(major), "rollback");
        }
        let kept = history(dir);
        assert_eq!(kept.len(), 16);
        assert!((2..=17).all(|v| kept.contains_key(&release(v).to_string())));
        for major in [1, 1, 0, 12, 18, 9, 21, 3] {
            let version = release(major);
            let reason = format!("failed {major}");
            record_failure(dir, version, &reason);
            let kept = history(dir);
            assert_eq!(kept.len(), 16);
            assert_eq!(kept.get(&version.to_string()), Some(&reason));
        }
    }

    #[test]
    fn invalid_failure_keys_yield_to_numeric_releases() {
        let dir = tempfile::tempdir().expect("dir");
        let mut failed = serde_json::Map::new();
        for major in 1..=15 {
            failed.insert(release(major).to_string(), "known".into());
        }
        for key in ["", "1.2", "zzz"] {
            failed.insert(key.to_owned(), "invalid".into());
        }
        std::fs::write(
            dir.path().join("upgrade.json"),
            serde_json::json!({"failed": failed}).to_string(),
        )
        .expect("legacy");
        record_failure(dir.path(), release(16), "new");
        let kept = history(dir.path());
        assert_eq!(kept.len(), 16);
        assert!(kept.keys().all(|key| key.parse::<Version>().is_ok()));
    }

    #[test]
    fn recording_a_failure_replaces_unreadable_history() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("upgrade.json"), "{").expect("history");
        assert_eq!(failure(dir.path(), release(2)), None);
        record_failure(dir.path(), release(2), "new");
        assert_eq!(failure(dir.path(), release(2)).as_deref(), Some("new"));
    }

    #[test]
    fn files_written_by_another_version_are_read() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path();
        std::fs::write(
            path.join("upgrade.json"),
            br#"{"failed":{"2.0.0":"rolled back"},"attempts":{}}"#,
        )
        .expect("history");
        assert_eq!(failure(path, release(2)).as_deref(), Some("rolled back"));
        std::fs::write(
            path.join("upgrade-pending.json"),
            br#"{"version":"2.0.0","previous":"1.0.0","starts":3,"since":0}"#,
        )
        .expect("pending");
        let mut marker = read_marker(path).expect("pending upgrade");
        assert!(!marker.count_start(path), "its starts are used up");
    }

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
