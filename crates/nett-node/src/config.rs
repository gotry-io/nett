//! This machine's Hub configuration (design/hub.md section 7): written by `sudo nett install
//! <token>` and read by nett-node. It holds no secrets, but decides which Hub this machine connects
//! to, so it is root-only (`0600`).

use std::path::Path;

use nett_proto::token::{Bytes32, JoinToken};
use serde::{Deserialize, Serialize};

pub const HUB_FILE: &str = "hub.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    pub url: String,
    pub hub_key: Bytes32,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<Bytes32>,
}

impl HubConfig {
    /// Copy the connection fields only. The caller checks site membership before saving.
    pub fn from_token(token: &JoinToken) -> Self {
        Self {
            url: token.url.clone(),
            hub_key: token.hub_key,
            node_id: token.node_id.clone(),
            tls_fingerprint: token.tls_fingerprint,
        }
    }

    pub fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join(HUB_FILE);
        match nett_core::file::read_bounded(&path, 64 * 1024) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        nett_core::file::write_private(&dir.join(HUB_FILE), &json)
    }
}
