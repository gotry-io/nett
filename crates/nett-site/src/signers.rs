//! Signing computers (ADR 0036, design/site.md section 3.1): each has its own key, and only the
//! recovery key changes the trust anchor list that names them (design/auth.md section 11.2).

use nett_core::id::SignerId;
use nett_core::name::NodeName;
use nett_trust::anchors::{MAX_SIGNERS, SignerDoc, TrustAnchors, TrustAnchorsDoc};
use nett_trust::encoding::{Timestamp, decode_b64, encode_b64};
use nett_trust::keys::{Algorithm, AnchorKey};
use nett_trust::payload::PayloadDoc;
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{PayloadSigner, RecoveryKeyPair, SignerKey, SignerKeyPair, SigningError};
use nett_trust::update::MAX_HANDOVERS;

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

/// The public key in a line from [`key_line`], checked to be a hybrid key.
pub fn parse_key_line(line: &str) -> Result<String, SiteError> {
    let key = line.trim().strip_prefix(KEY_PREFIX).ok_or_else(|| {
        SiteError::invalid(format!(
            "a signing key line starts with {KEY_PREFIX}; `nett site signer key` prints it"
        ))
    })?;
    let bytes =
        decode_b64(key).map_err(|e| SiteError::invalid(format!("the signing key line: {e}")))?;
    if AnchorKey::new(Algorithm::Es256, bytes.clone()).is_ok() {
        return Err(SiteError::invalid(
            "the signing key line is from a release before 0.20, with a key of the earlier kind; \
             with this release, `nett site signer key` on that computer prints a new one",
        ));
    }
    AnchorKey::new(Algorithm::Hybrid, bytes.clone())
        .map_err(|e| SiteError::invalid(format!("the signing key line: {e}")))?;
    Ok(encode_b64(&bytes))
}

/// The signer the trust anchors name with this public key.
pub fn find_by_key<'a>(anchors: &'a TrustAnchorsDoc, public_key: &str) -> Option<&'a SignerDoc> {
    anchors.signers.iter().find(|s| s.public_key == public_key)
}

/// Adds a signing computer, whose key is of the same kind as the recovery key: a new trust anchor
/// list, one version higher, signed by the recovery key.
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
        alg: list.recovery_key.alg,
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
    sign_again(state, recovery, now)?;
    Ok(removed)
}

/// This computer's key in the list a handover makes, when its present one is of the earlier kind.
pub struct NewSigner<'a> {
    /// The ID its present key has in the list.
    pub replaces: SignerId,
    pub id: SignerId,
    pub key: &'a SignerKeyPair,
}

/// Replaces the recovery key (design/site.md section 3.2): a trust anchor list with `next`, one
/// version higher, in an update that `present` and `next` sign, and every artifact signed again
/// with `next` and a higher version. Signing computers with keys of another kind than `next` leave
/// the list, except the one that gets `own` under the same name. The tokens of machines waiting to
/// join name the present list, so they expire.
pub fn replace_recovery_key(
    state: &mut State,
    present: &RecoveryKeyPair,
    next: &RecoveryKeyPair,
    own: Option<&NewSigner<'_>>,
    now: Timestamp,
) -> Result<(), SiteError> {
    let mut list = state.trust_anchors.clone();
    list.recovery_key = next.doc();
    if let Some(own) = own
        && let Some(signer) = list.signers.iter_mut().find(|s| s.id == own.replaces)
    {
        signer.id = own.id.clone();
        signer.alg = own.key.alg();
        signer.public_key = own.key.public_key();
    }
    list.signers.retain(|s| s.alg == list.recovery_key.alg);
    let payload = new_list(state, present, &mut list)?;
    let handover = present.hand_over(next, payload).map_err(SiteError::sign)?;
    state.trust_handovers.push(handover);
    let kept = state.trust_handovers.len().saturating_sub(MAX_HANDOVERS);
    state.trust_handovers.drain(..kept);
    state.trust_update = None;
    state.trust_anchors = list;
    for m in state.machines.values_mut() {
        if let Some(waiting) = &mut m.enrollment {
            waiting.expires_at = 0;
        }
    }
    sign_again(state, next, now)
}

/// Replaces the trust anchor list with `list`, one version higher, and the update that makes it.
fn update(
    state: &mut State,
    recovery: &RecoveryKeyPair,
    mut list: TrustAnchorsDoc,
) -> Result<(), SiteError> {
    let payload = new_list(state, recovery, &mut list)?;
    state.trust_update = Some(recovery.sign(payload).map_err(SiteError::sign)?);
    state.trust_anchors = list;
    Ok(())
}

/// Makes `list` the version after the site's, and returns the payload that says so, for the site's
/// recovery key to sign.
fn new_list(
    state: &State,
    recovery: &RecoveryKeyPair,
    list: &mut TrustAnchorsDoc,
) -> Result<Vec<u8>, SiteError> {
    if !recovery.named_in(&state.trust_anchors) {
        return Err(SiteError::invalid(
            "this is not the recovery key of this site",
        ));
    }
    list.version = state.trust_anchors.version + 1;
    TrustAnchors::from_doc(list)
        .map_err(|e| SiteError::invalid(format!("the new trust anchors: {e}")))?;
    PayloadDoc::TrustUpdate {
        v: 1,
        anchors: list.clone(),
    }
    .to_canonical()
    .map_err(SiteError::sign)
}
