//! Limits set on this machine (design/mesh.md section 12.2, ADR 0037): new connections from the mesh it
//! refuses whatever the signed access rules allow. They live in a file only `nett block` and
//! `nett unblock` write; nothing from the Hub and no signed artifact reaches them.

use std::fmt;
use std::path::Path;

use nett_core::file::{read_bounded, write_private};
use nett_trust::payload::PortRange;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The file in nett's directory (design/release.md section 8).
pub const LIMITS_FILE: &str = "limits.json";
/// Most port limits on one machine (hard rule 14).
pub const MAX_PORT_LIMITS: usize = 64;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const FORMAT_V1: u32 = 1;

/// What this machine refuses from the mesh.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Every new connection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    /// New connections to any address that is not this machine's own: it forwards nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub routes: bool,
    /// New connections to these ports, at any address.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "write_ports",
        deserialize_with = "read_ports"
    )]
    pub ports: Vec<PortRange>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    v: u32,
    #[serde(default)]
    limits: Limits,
}

impl Limits {
    /// Refuses everything: what an unreadable file stands for when the daemon starts.
    pub fn everything() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Reads the limits in nett's directory; none when there is no file.
    pub fn read(dir: &Path) -> Result<Self, String> {
        let path = dir.join(LIMITS_FILE);
        let Some(bytes) = read_bounded(&path, MAX_FILE_BYTES)
            .map_err(|e| format!("reading {}: {e}", path.display()))?
        else {
            return Ok(Self::default());
        };
        let file: LimitsFile = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parsing {}: {e}", path.display()))?;
        if file.v != FORMAT_V1 {
            return Err(format!(
                "{}: unsupported format version {}",
                path.display(),
                file.v
            ));
        }
        Ok(file.limits)
    }

    /// Writes the limits into nett's directory; without any, the file goes away.
    pub fn write(&self, dir: &Path) -> Result<(), String> {
        let path = dir.join(LIMITS_FILE);
        if self.is_empty() {
            return nett_core::file::remove(&path)
                .map_err(|e| format!("removing {}: {e}", path.display()));
        }
        let file = LimitsFile {
            v: FORMAT_V1,
            limits: self.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
        write_private(&path, &bytes)
    }
}

/// `22/tcp, routes`, or `everything`.
impl fmt::Display for Limits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.all {
            return f.write_str("everything");
        }
        let mut parts: Vec<String> = self.ports.iter().map(ToString::to_string).collect();
        if self.routes {
            parts.push("routes".to_owned());
        }
        f.write_str(&parts.join(", "))
    }
}

fn write_ports<S: Serializer>(ports: &[PortRange], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(ports.iter().map(ToString::to_string))
}

fn read_ports<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<PortRange>, D::Error> {
    use serde::de::Error as _;
    let texts = Vec::<String>::deserialize(deserializer)?;
    if texts.len() > MAX_PORT_LIMITS {
        return Err(D::Error::custom(format!(
            "more than {MAX_PORT_LIMITS} port limits"
        )));
    }
    texts
        .iter()
        .map(|t| t.parse().map_err(D::Error::custom))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(ports: &[&str], routes: bool) -> Limits {
        Limits {
            all: false,
            routes,
            ports: ports.iter().map(|p| p.parse().expect(p)).collect(),
        }
    }

    #[test]
    fn what_is_written_is_read_back_and_no_limits_leave_no_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(Limits::read(dir.path()).expect("no file").is_empty());
        let set = limits(&["22/tcp", "60000-61000/udp"], true);
        assert_eq!(set.to_string(), "22/tcp, 60000-61000/udp, routes");
        set.write(dir.path()).expect("written");
        assert_eq!(Limits::read(dir.path()).expect("read"), set);
        let path = dir.path().join(LIMITS_FILE);
        let mode = std::fs::metadata(&path).expect("file").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Limits::default().write(dir.path()).expect("removed");
        assert!(!path.exists());
    }

    #[test]
    fn a_file_that_does_not_say_what_it_limits_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        for text in [
            "",
            "{",
            r#"{"v":2,"limits":{}}"#,
            r#"{"v":1,"limits":{"port":["22/tcp"]}}"#,
            r#"{"v":1,"limits":{"ports":["0/tcp"]}}"#,
            r#"{"v":1,"limits":{"ports":["22"]}}"#,
        ] {
            std::fs::write(dir.path().join(LIMITS_FILE), text).expect("write");
            assert!(Limits::read(dir.path()).is_err(), "{text}");
        }
    }
}
