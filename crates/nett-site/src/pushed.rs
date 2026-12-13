//! A site state as a signing computer pushes it (design/hub.md section 4): the bytes of the state
//! and a `site_state` payload over the revision it creates and their SHA-256, signed by that
//! computer's key. The Hub keeps both as they arrived; a computer verifies them before it starts
//! from the state.

use nett_trust::anchors::{TrustAnchors, TrustAnchorsDoc};
use nett_trust::encoding::Sha256Digest;
use nett_trust::payload::PayloadDoc;
use nett_trust::signed::{SignedPayload, Signer};
use nett_trust::update::accept_update;

use crate::SiteError;
use crate::state::State;

/// The signed payload over `bytes` as revision `revision`.
#[cfg(any(test, feature = "signing"))]
pub fn sign(
    bytes: &[u8],
    revision: u64,
    key: &(impl nett_trust::signing::PayloadSigner + ?Sized),
) -> Result<SignedPayload, SiteError> {
    let payload = PayloadDoc::SiteState {
        v: 1,
        revision,
        state: Sha256Digest::of(bytes),
    }
    .to_canonical()
    .map_err(SiteError::sign)?;
    key.sign_payload(payload).map_err(SiteError::sign)
}

/// A verified pushed state.
#[derive(Debug, Clone)]
pub struct Verified {
    pub state: State,
    pub revision: u64,
    pub signer: Signer,
}

/// Verifies `signature` over `bytes` against the trust anchors in the state itself, and parses the
/// state. Whoever relies on those anchors checks them first ([`follows`]).
pub fn verify(bytes: &[u8], signature: &SignedPayload) -> Result<Verified, SiteError> {
    let state = State::from_json(bytes)?;
    let anchors = TrustAnchors::from_doc(&state.trust_anchors)
        .map_err(|e| SiteError::invalid(format!("the site's trust anchors: {e}")))?;
    let verified = signature
        .verify(&anchors)
        .map_err(|e| SiteError::invalid(format!("the site state's signature: {e}")))?;
    let PayloadDoc::SiteState {
        revision,
        state: digest,
        ..
    } = verified.payload.doc()
    else {
        return Err(SiteError::invalid(
            "the site state's signature is over something else",
        ));
    };
    if *digest != Sha256Digest::of(bytes) {
        return Err(SiteError::invalid(
            "the site state does not match its signature",
        ));
    }
    Ok(Verified {
        revision: *revision,
        signer: verified.signer,
        state,
    })
}

/// Whether `new` may take the place of the trust anchors `held`: the same list, or one the update
/// in `state` made from it (design/auth.md section 11.2).
pub fn follows(held: &TrustAnchorsDoc, state: &State) -> Result<(), SiteError> {
    if *held == state.trust_anchors {
        return Ok(());
    }
    let update = state.trust_update.as_ref().ok_or_else(|| {
        SiteError::invalid(format!(
            "the site's trust anchors (version {}) differ from the ones held here (version {}) \
             without an update",
            state.trust_anchors.version, held.version
        ))
    })?;
    accept_update(held, &state.trust_anchors, update)
        .map(|_| ())
        .map_err(|e| SiteError::invalid(format!("the site's trust anchors: {e}")))
}
