//! Requests and replies of the Hub's external API (design/hub.md section 4): the signing tool `nett
//! site` and the Hub share these types.

use serde::{Deserialize, Serialize};

use crate::token::Bytes32;

pub const LINK_PATH: &str = "/api/v1/link";
pub const SITE_PATH: &str = "/api/v1/site";
pub const STATUS_PATH: &str = "/api/v1/site/status";
/// Hub-side enrollment, leave and learned addresses (design/hub.md section 4); the reply is
/// `nett_site::updates::Updates`.
pub const UPDATES_PATH: &str = "/api/v1/site/updates";
/// A machine's recent events (design/hub.md section 8): `?node=<node ID>&limit=<1..=100>`.
pub const EVENTS_PATH: &str = "/api/v1/site/events";
pub const CONNECT_PATH: &str = "/node/v1/connect";
/// The live view's stream (design/top.md section 6): server-sent events `status` ([`LiveStatus`]),
/// `sample` ([`LiveSample`]) and `resync`.
pub const LINKS_STREAM_PATH: &str = "/api/v1/streams/links";

/// `POST /api/v1/link`: the random secret in the link code, plus the site's trust anchor list (JSON
/// as is).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkRequest {
    /// The one-time secret from the link code, base64url.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub secret: Bytes32,
    pub trust_anchors: serde_json::Value,
}

impl std::fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkRequest(..)")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkResponse {
    /// The site's `owner` token (auth.md section 6), which appears only here, once.
    pub token: String,
}

impl std::fmt::Debug for LinkResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkResponse(..)")
    }
}

/// Reply of `PUT /api/v1/site`: the generation after the Hub accepts it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PushResponse {
    pub generation: u64,
}

/// `GET /api/v1/site/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StatusResponse {
    pub hub_version: String,
    /// The Hub's last upgrade that was not installed or was rolled back, and why (design/release.md
    /// section 7); absent when it is on the latest release it could install.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_upgrade: Option<String>,
    /// The latest release the Hub holds, which `nett site upgrade` approves (design/release.md
    /// section 7); absent before the Hub has fetched one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    pub url: String,
    pub generation: u64,
    pub machines: Vec<MachineStatus>,
    /// The Hub's latest encrypted backup (design/hub.md section 8.2); absent before the site has a
    /// backup key or before any machine asked for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BackupStatus {
    /// When it was made (Unix seconds).
    pub made_at: i64,
    pub bytes: u64,
    /// The machines that hold this backup.
    pub held_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MachineStatus {
    pub name: String,
    pub node_id: String,
    pub address: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nett_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The generation and result the machine last acknowledged (`applied`, `rejected`, `pending`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The mesh's local status (design/status.md section 6), and the time it was reported
    /// (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_at: Option<i64>,
    /// The machine's answer to the release manifest (`applied`, `pending`, `rejected`) and its
    /// reason (design/release.md section 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_reason: Option<String>,
    /// When the machine last confirmed it holds the Hub's latest backup (Unix seconds): its copy
    /// holds the site as of then (design/hub.md section 8.2). Empty when it holds none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_at: Option<i64>,
}

/// API errors (design/api-resources.md section 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Problem {
    pub title: String,
    #[serde(default)]
    pub detail: String,
}

/// One event of a machine, newest first in `GET /api/v1/site/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Event {
    /// Unix seconds.
    pub at: i64,
    /// `connected`, `disconnected`, `joined`, `left`, `config`, `upgrade`.
    pub kind: String,
    pub detail: String,
}

/// A machine's status report on the live view's stream (`event: status`, design/top.md section 6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LiveStatus {
    pub name: String,
    pub node_id: String,
    /// When the Hub received it (Unix seconds).
    pub status_at: i64,
    /// The mesh's local status (design/status.md section 6).
    pub status: serde_json::Value,
}

/// A machine's sample on the live view's stream (`event: sample`, design/top.md section 6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LiveSample {
    pub name: String,
    pub node_id: String,
    /// The time on the machine's monotonic clock in milliseconds, for rates between two of its
    /// samples; it starts again when the machine's session with the Hub does.
    pub at_ms: u64,
    pub peers: Vec<LivePeer>,
}

/// One peer's counts and measurements in a [`LiveSample`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LivePeer {
    pub id: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
}
