//! Requests and replies of the Hub's external API (design/hub.md section 4): the signing tool `nett
//! site` and the Hub share these types.

use serde::{Deserialize, Serialize};

use crate::token::Bytes32;

pub const LINK_PATH: &str = "/api/v1/link";
/// A link code for a signing computer the trust anchor list names (design/hub.md section 3.1).
pub const SIGNER_LINK_PATH: &str = "/api/v1/signers/{id}/link";
/// The site state as a signing computer last pushed it (`GET`, [`SiteResponse`]), and a push
/// (`PUT`, [`PushRequest`]).
pub const SITE_PATH: &str = "/api/v1/site";
pub const STATUS_PATH: &str = "/api/v1/site/status";
/// Hub-side enrollment, leave and learned addresses (design/hub.md section 4); the reply is
/// `nett_site::updates::Updates`.
pub const UPDATES_PATH: &str = "/api/v1/site/updates";
/// A machine's recent events (design/hub.md section 8): `?node=<node ID>&limit=<1..=100>`.
pub const EVENTS_PATH: &str = "/api/v1/site/events";
/// Has the Hub check for a release now (`POST`, [`ReleaseCheck`], design/release.md section 7).
pub const RELEASE_CHECK_PATH: &str = "/api/v1/releases/actions/check";
pub const CONNECT_PATH: &str = "/node/v1/connect";
/// The live view's stream (design/top.md section 6): server-sent events `status` ([`LiveStatus`]),
/// `sample` ([`LiveSample`]) and `resync`.
pub const LINKS_STREAM_PATH: &str = "/api/v1/streams/links";

/// The path of [`SIGNER_LINK_PATH`] for one signer.
pub fn signer_link_path(signer_id: &str) -> String {
    SIGNER_LINK_PATH.replace("{id}", signer_id)
}

/// `POST /api/v1/link`: the random secret in the link code and, from the computer that links the
/// site, the site's trust anchor list (JSON as is). Another signing computer sends no list: the
/// Hub has one, which names it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkRequest {
    /// The one-time secret from the link code, base64url.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub secret: Bytes32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_anchors: Option<serde_json::Value>,
}

/// Reply of `POST /api/v1/signers/{id}/link`: the one-time secret of the signer's link code, and
/// when it expires (Unix seconds).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignerLinkResponse {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub secret: Bytes32,
    pub expires_at: i64,
}

impl std::fmt::Debug for SignerLinkResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignerLinkResponse(..)")
    }
}

/// Reply of `GET /api/v1/site` (design/hub.md section 4): the site state as a signing computer
/// pushed it, its signature and the revision it made. Without a signed push yet, the revision is
/// 0 and the other two are absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SiteResponse {
    /// The bytes of the state, which the signature covers, as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The `site_state` signed payload (auth.md section 10.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub signature: Option<serde_json::Value>,
    pub revision: u64,
    /// The Hub was restored from a backup and has taken no push since: it takes a computer's copy
    /// of a higher revision (design/hub.md section 8.2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restored: bool,
}

/// `PUT /api/v1/site`: the bytes of the site state, as text, and the `site_state` signed payload
/// over them and the revision they make.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PushRequest {
    pub state: String,
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub signature: serde_json::Value,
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

/// Reply of `POST /api/v1/releases/actions/check`: how far the check is. The release the Hub holds
/// after it is in [`StatusResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReleaseCheck {
    /// The check goes on: the same request again waits for it further.
    pub running: bool,
    /// The release whose programs the running check is fetching; absent before it has read the
    /// release manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetching: Option<ReleaseFetch>,
    /// Why the check that ended did not get everything: the release the Hub holds may not be the
    /// latest, or lacks programs, which the Hub fetches again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReleaseFetch {
    pub version: String,
    /// How many of the release's programs the check is through with.
    pub done: usize,
    pub programs: usize,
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
