//! Signing computers (ADR 0036, design/site.md section 3.1): each has its own key, and only the
//! recovery key changes the trust anchor list that names them (design/auth.md section 11.2).

use nett_core::id::SignerId;
use nett_core::name::NodeName;
use nett_trust::anchors::{MAX_SIGNERS, SignerDoc, TrustAnchors, TrustAnchorsDoc};
use nett_trust::encoding::{Timestamp, decode_b64, encode_b64};
use nett_trust::keys::{Algorithm, AnchorKey};
use nett_trust::payload::PayloadDoc;
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{PayloadSigner, RecoveryKeyPair, SignerKey, SigningError};

use crate::SiteError;
use crate::sign::sign_again;
use crate::state::State;

/// Prefix of the line `nett site signer key` prints: the computer's public key.
pub const KEY_PREFIX: &str = "nett_sgk_";

/// The key a computer signs with: its own when the trust anchors name it, otherwise the recovery
/// key (design/site.md section 7).
pub enum SiteKey {
    Signer(SignerKey),
    Recovery(RecoveryKeyPair),
}

impl PayloadSigner for SiteKey {
    fn sign_payload(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        match self {
            Self::Signer(k) => k.sign_payload(payload),
            Self::Recovery(k) => k.sign_payload(payload),
        }
    }

    fn named_in(&self, anchors: &TrustAnchorsDoc) -> bool {
        match self {
            Self::Signer(k) => k.named_in(anchors),
            Self::Recovery(k) => k.named_in(anchors),
        }
    }
}

/// The line that adds a computer: its public key.
pub fn key_line(public_key: &str) -> String {
    format!("{KEY_PREFIX}{public_key}")
}

/// The public key in a line from [`key_line`], checked to be an ES256 key.
pub fn parse_key_line(line: &str) -> Result<String, SiteError> {
    let key = line.trim().strip_prefix(KEY_PREFIX).ok_or_else(|| {
        SiteError::invalid(format!(
            "a signing key line starts with {KEY_PREFIX}; `nett site signer key` prints it"
        ))
    })?;
    let bytes =
        decode_b64(key).map_err(|e| SiteError::invalid(format!("the signing key line: {e}")))?;
    AnchorKey::new(Algorithm::Es256, bytes.clone())
        .map_err(|e| SiteError::invalid(format!("the signing key line: {e}")))?;
    Ok(encode_b64(&bytes))
}

/// The signer the trust anchors name with this public key.
pub fn find_by_key<'a>(anchors: &'a TrustAnchorsDoc, public_key: &str) -> Option<&'a SignerDoc> {
    anchors.signers.iter().find(|s| s.public_key == public_key)
}

/// Adds a signing computer: a new trust anchor list, one version higher, signed by the recovery key.
pub fn add(
    state: &mut State,
    recovery: &RecoveryKeyPair,
    id: SignerId,
    name: NodeName,
    public_key: String,
) -> Result<(), SiteError> {
    let anchors = &state.trust_anchors;
    if anchors.signers.iter().any(|s| s.name == name) {
        return Err(SiteError::invalid(format!(
            "a signing computer is already named `{name}`"
        )));
    }
    if let Some(s) = find_by_key(anchors, &public_key) {
        return Err(SiteError::invalid(format!(
            "this key already signs, as `{}`",
            s.name
        )));
    }
    if anchors.signers.len() >= MAX_SIGNERS {
        return Err(SiteError::invalid(format!(
            "a site has at most {MAX_SIGNERS} signing computers"
        )));
    }
    let mut list = anchors.clone();
    list.signers.push(SignerDoc {
        id,
        name,
        alg: Algorithm::Es256,
        public_key,
    });
    update(state, recovery, list)
}

/// Removes a signing computer: a new trust anchor list without it, signed by the recovery key, and
/// every artifact it signed signed again with the recovery key and a higher version, so that the
/// machines take those in place of what only the removed key signed (design/auth.md section 11.2).
pub fn remove(
    state: &mut State,
    recovery: &RecoveryKeyPair,
    name: &NodeName,
    now: Timestamp,
) -> Result<SignerDoc, SiteError> {
    let mut list = state.trust_anchors.clone();
    let i = list
        .signers
        .iter()
        .position(|s| s.name == *name)
        .ok_or_else(|| SiteError::invalid(format!("no signing computer is named `{name}`")))?;
    let removed = list.signers.remove(i);
    update(state, recovery, list)?;
    sign_again(state, recovery, now, &removed.id)?;
    Ok(removed)
}

/// Replaces the trust anchor list with `list`, one version higher, and the update that makes it.
fn update(
    state: &mut State,
    recovery: &RecoveryKeyPair,
    mut list: TrustAnchorsDoc,
) -> Result<(), SiteError> {
    if !recovery.named_in(&state.trust_anchors) {
        return Err(SiteError::invalid(
            "this is not the recovery key of this site",
        ));
    }
    list.version = state.trust_anchors.version + 1;
    TrustAnchors::from_doc(&list)
        .map_err(|e| SiteError::invalid(format!("the new trust anchors: {e}")))?;
    let payload = PayloadDoc::TrustUpdate {
        v: 1,
        anchors: list.clone(),
    }
    .to_canonical()
    .map_err(SiteError::sign)?;
    state.trust_update = Some(recovery.sign(payload).map_err(SiteError::sign)?);
    state.trust_anchors = list;
    Ok(())
}
