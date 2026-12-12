//! The step of `sudo nett install <token>` shared by both platforms (design/hub.md sections 3.5
//! and 7): checks the join token against this machine and writes the Hub configuration. H1 only
//! joins machines that are already members: the machine keeps its own keys, address and artifact
//! versions, and connects to the Hub with its identity key.
//!
//! The node ID in the token must be this machine's; the fingerprint of the trust anchor list must
//! equal the trust anchor pinned on this machine (the mesh's trust store first, then the
//! desired state file if there is none yet). So a token issued by a compromised Hub cannot switch
//! this machine to a site it does not recognize; switching to another Hub is likewise only possible
//! with root on this machine (section 8.1).

use std::path::Path;

use anyhow::{Context as _, bail};
use nett_core::file::read_bounded;
use nett_core::id::NodeId;
use nett_mesh::config::{DesiredMeshDoc, MAX_DESIRED_BYTES};
use nett_mesh::store::{Saved, TRUST_FILE};
use nett_node::config::HubConfig;
use nett_proto::token::JoinToken;
use nett_trust::anchors::TrustAnchorsDoc;

/// The container passes the token to `nett join` and removes it before starting the daemon.
pub const TOKEN_ENV: &str = "NETT_TOKEN";

/// Result of writing the Hub configuration.
#[derive(Debug, PartialEq, Eq)]
pub enum Joined {
    New(String),
    Switched { from: String, to: String },
    Unchanged,
}

/// This machine's node ID and pinned trust anchor.
fn membership(dir: &Path, state_dir: &Path) -> anyhow::Result<Option<(NodeId, TrustAnchorsDoc)>> {
    let trust = state_dir.join(TRUST_FILE);
    if let Some(bytes) = read_bounded(&trust, MAX_DESIRED_BYTES)
        .with_context(|| format!("reading {}", trust.display()))?
    {
        let saved: Saved = serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not valid", trust.display()))?;
        return Ok(Some((saved.node_id, saved.trust_anchors)));
    }
    let desired = dir.join(nett_mesh::config::DESIRED_FILE);
    let Some(bytes) = crate::desired::read(&desired)? else {
        return Ok(None);
    };
    let doc: DesiredMeshDoc = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not valid", desired.display()))?;
    Ok(Some((doc.node_id, doc.trust_anchors)))
}

/// Checks `token` and writes the Hub configuration into `dir`.
pub fn connect_member(dir: &Path, state_dir: &Path, token: &JoinToken) -> anyhow::Result<Joined> {
    if !dir.join(nett_mesh::key::IDENTITY_KEY_FILE).exists() {
        bail!(
            "this machine has no identity key in {}; joining new machines through the Hub comes later, \
             for now add it with `nett site add --keys`",
            dir.display()
        );
    }
    let Some((node_id, anchors)) = membership(dir, state_dir)? else {
        bail!(
            "this machine is not a member of the site yet (no desired state in {}); joining new machines \
             through the Hub comes later",
            dir.display()
        );
    };
    if node_id.as_str() != token.node_id {
        bail!(
            "the token is for node {}, but this machine is {node_id}; run `nett site invite` with this \
             machine's name",
            token.node_id
        );
    }
    let fingerprint = anchors
        .token_fingerprint()
        .map_err(|e| anyhow::anyhow!("this machine's trust anchors: {e}"))?;
    if fingerprint != token.anchors {
        bail!(
            "the token belongs to another site: its trust anchors differ from the ones this machine \
             holds. To move this machine to that site, `nett leave` first"
        );
    }
    let config = HubConfig::from_token(token);
    let old = HubConfig::load(dir).map_err(anyhow::Error::msg)?;
    if old.as_ref() == Some(&config) {
        return Ok(Joined::Unchanged);
    }
    config.save(dir).map_err(anyhow::Error::msg)?;
    Ok(match old {
        Some(old) => Joined::Switched {
            from: old.url,
            to: config.url,
        },
        None => Joined::New(config.url),
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use nett_proto::token::Bytes32;
    use nett_site::dir::{SiteDir, new_node_id};
    use nett_site::ops::MachineOptions;
    use nett_site::sign::sign;
    use nett_site::state::NodeKeys;
    use nett_trust::anchors::TrustAnchors;
    use nett_trust::encoding::Timestamp;
    use nett_trust::keys::X25519PublicKey;

    use super::*;

    /// A directory removed with everything in it when the returned guard is dropped; keep the
    /// guard for as long as the path is used.
    fn temp_dir(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("nett-cli-join-{name}-"))
            .tempdir()
            .expect("temp dir");
        let dir = tmp.path().to_path_buf();
        (tmp, dir)
    }

    /// A machine in a site: returns its desired state and the site's trust anchor.
    fn member(site_dir: &Path) -> (DesiredMeshDoc, TrustAnchorsDoc) {
        SiteDir::init(site_dir, "https://nett.invalid").expect("init");
        let site = SiteDir::open(site_dir).expect("open");
        let mut state = site.load().expect("load");
        state
            .add(
                "nas".parse().expect("name"),
                MachineOptions {
                    keys: Some(NodeKeys {
                        mesh: X25519PublicKey::from_bytes([1; 32]),
                        identity: X25519PublicKey::from_bytes([2; 32]),
                    }),
                    ..MachineOptions::default()
                },
                new_node_id().expect("id"),
            )
            .expect("add");
        sign(
            &mut state,
            &site.recovery().expect("key"),
            Timestamp::now(),
            &[],
        )
        .expect("sign");
        let doc = nett_site::compose::desired(&state, &"nas".parse().expect("name"))
            .expect("compose")
            .expect("signed");
        (doc, state.trust_anchors)
    }

    fn token(node_id: &str, anchors: &TrustAnchorsDoc, url: &str) -> JoinToken {
        JoinToken {
            url: url.into(),
            hub_key: Bytes32([5; 32]),
            node_id: node_id.into(),
            anchors: URL_SAFE_NO_PAD.encode(
                TrustAnchors::from_doc(anchors)
                    .expect("anchors")
                    .fingerprint(),
            ),
            tls_fingerprint: None,
            enroll: None,
        }
    }

    #[test]
    fn tokens_must_match_this_machine_and_its_site() {
        let (_root_tmp, root) = temp_dir("match");
        let (doc, anchors) = member(&root.join("site"));
        let (_, other_anchors) = member(&root.join("other-site"));
        let dir = root.join("etc");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&dir).expect("dir");
        let id = doc.node_id.to_string();

        // No identity key yet, not yet a member
        assert!(
            connect_member(
                &dir,
                &state_dir,
                &token(&id, &anchors, "https://hub.example.com")
            )
            .is_err()
        );
        std::fs::write(dir.join("identity.key"), b"placeholder").expect("key");
        assert!(
            connect_member(
                &dir,
                &state_dir,
                &token(&id, &anchors, "https://hub.example.com")
            )
            .is_err()
        );
        std::fs::write(
            dir.join("desired.json"),
            serde_json::to_vec(&doc).expect("json"),
        )
        .expect("desired");

        let other_id = new_node_id().expect("id").to_string();
        let e = connect_member(
            &dir,
            &state_dir,
            &token(&other_id, &anchors, "https://hub.example.com"),
        )
        .expect_err("another node");
        assert!(e.to_string().contains("token is for node"), "{e}");
        let e = connect_member(
            &dir,
            &state_dir,
            &token(&id, &other_anchors, "https://hub.example.com"),
        )
        .expect_err("another site");
        assert!(e.to_string().contains("another site"), "{e}");
        assert!(!dir.join("hub.json").exists());

        let t = token(&id, &anchors, "https://hub.example.com");
        assert_eq!(
            connect_member(&dir, &state_dir, &t).expect("joined"),
            Joined::New("https://hub.example.com".into())
        );
        assert_eq!(
            connect_member(&dir, &state_dir, &t).expect("again"),
            Joined::Unchanged
        );
        assert_eq!(
            connect_member(
                &dir,
                &state_dir,
                &token(&id, &anchors, "https://hub2.example.com")
            )
            .expect("switched"),
            Joined::Switched {
                from: "https://hub.example.com".into(),
                to: "https://hub2.example.com".into()
            }
        );

        // The trust store takes precedence over the desired state file: if the file is replaced by
        // another site's, the token is still checked against the pinned trust anchor
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let saved = Saved::new(doc.node_id.clone(), other_anchors.clone());
        std::fs::write(
            state_dir.join(TRUST_FILE),
            serde_json::to_vec(&saved).expect("json"),
        )
        .expect("trust");
        assert!(
            connect_member(
                &dir,
                &state_dir,
                &token(&id, &anchors, "https://hub.example.com")
            )
            .is_err()
        );
    }
}
