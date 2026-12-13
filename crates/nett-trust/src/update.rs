//! Trust anchor updates (design/auth.md section 11.2): only the recovery key changes the list, and
//! the latest update is enough.

use crate::anchors::{AnchorsError, TrustAnchors, TrustAnchorsDoc};
use crate::payload::PayloadDoc;
use crate::signed::{PayloadSignature, SignedPayload};

/// Why a trust anchor update is refused (design/auth.md section 11.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("the new trust anchors are version {new}, not higher than version {held} held here")]
    NotHigher { held: u64, new: u64 },
    #[error("the new trust anchors have another recovery key")]
    RecoveryKeyChanged,
    #[error("the trust anchor update is not signed by the recovery key")]
    NotRecovery,
    #[error("the trust anchor update does not verify against the recovery key: {0}")]
    Signature(String),
    #[error("the trust anchor update is for another list")]
    OtherList,
    #[error(transparent)]
    Anchors(#[from] AnchorsError),
}

/// Accepts `new` in place of `held` when `update` is the trust anchor update that made it: a
/// higher version, the same recovery key, signed by it (design/auth.md section 11.2). The recovery
/// key never changes for a site, so the latest update is enough however many came before it.
pub fn accept_update(
    held: &TrustAnchorsDoc,
    new: &TrustAnchorsDoc,
    update: &SignedPayload,
) -> Result<TrustAnchors, UpdateError> {
    if new.version <= held.version {
        return Err(UpdateError::NotHigher {
            held: held.version,
            new: new.version,
        });
    }
    if new.recovery_key != held.recovery_key {
        return Err(UpdateError::RecoveryKeyChanged);
    }
    if !matches!(update.signature, PayloadSignature::Recovery { .. }) {
        return Err(UpdateError::NotRecovery);
    }
    let trusted = TrustAnchors::from_doc(held)?;
    let verified = update
        .verify(&trusted)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    match verified.payload.doc() {
        PayloadDoc::TrustUpdate { anchors, .. } if anchors == new => {}
        _ => return Err(UpdateError::OtherList),
    }
    Ok(TrustAnchors::from_doc(new)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchors::SignerDoc;
    use crate::keys::Algorithm;
    use crate::signing::{RecoveryKeyPair, SignerKeyPair};

    fn list(
        recovery: &RecoveryKeyPair,
        version: u64,
        signers: &[(&str, &SignerKeyPair)],
    ) -> TrustAnchorsDoc {
        TrustAnchorsDoc {
            v: 1,
            version,
            rp_id: "nett.invalid".into(),
            origin: "https://nett.invalid".into(),
            passkeys: vec![],
            signers: signers
                .iter()
                .enumerate()
                .map(|(i, (name, key))| SignerDoc {
                    id: format!("sgn_01J9Z3K8Q2T7V4X6Y8A0B2C4D{i}")
                        .parse()
                        .expect("id"),
                    name: name.parse().expect("name"),
                    alg: Algorithm::Es256,
                    public_key: key.public_key(),
                })
                .collect(),
            recovery_key: recovery.doc(),
        }
    }

    fn update(key: &RecoveryKeyPair, anchors: &TrustAnchorsDoc) -> SignedPayload {
        let doc = PayloadDoc::TrustUpdate {
            v: 1,
            anchors: anchors.clone(),
        };
        key.sign(doc.to_canonical().expect("canonical"))
            .expect("sign")
    }

    #[test]
    fn an_update_needs_a_higher_version_and_the_same_recovery_key() {
        let recovery = RecoveryKeyPair::generate().expect("key");
        let mac = SignerKeyPair::generate().expect("key");
        let held = list(&recovery, 1, &[]);
        let new = list(&recovery, 2, &[("mac", &mac)]);
        assert!(accept_update(&held, &new, &update(&recovery, &new)).is_ok());
        // Missed updates do not matter: the recovery key signs the latest alone
        let newer = list(&recovery, 5, &[("mac", &mac)]);
        assert!(accept_update(&held, &newer, &update(&recovery, &newer)).is_ok());

        assert_eq!(
            accept_update(&new, &held, &update(&recovery, &held)).err(),
            Some(UpdateError::NotHigher { held: 2, new: 1 })
        );
        assert!(matches!(
            accept_update(&new, &new, &update(&recovery, &new)),
            Err(UpdateError::NotHigher { .. })
        ));
        let thief = RecoveryKeyPair::generate().expect("key");
        let replaced = list(&thief, 3, &[]);
        assert_eq!(
            accept_update(&new, &replaced, &update(&thief, &replaced)).err(),
            Some(UpdateError::RecoveryKeyChanged)
        );
        assert!(matches!(
            accept_update(&held, &new, &update(&thief, &new)),
            Err(UpdateError::Signature(_))
        ));
        assert_eq!(
            accept_update(&held, &newer, &update(&recovery, &new)).err(),
            Some(UpdateError::OtherList)
        );
    }

    #[test]
    fn a_signer_cannot_sign_an_update() {
        let recovery = RecoveryKeyPair::generate().expect("key");
        let mac = SignerKeyPair::generate().expect("key");
        let held = list(&recovery, 2, &[("mac", &mac)]);
        let id = held.signers[0].id.clone();
        let thief = SignerKeyPair::generate().expect("key");
        let new = list(&recovery, 3, &[("mac", &mac), ("thief", &thief)]);
        let doc = PayloadDoc::TrustUpdate {
            v: 1,
            anchors: new.clone(),
        };
        let by_signer = mac
            .sign(&id, doc.to_canonical().expect("canonical"))
            .expect("sign");
        assert_eq!(
            accept_update(&held, &new, &by_signer).err(),
            Some(UpdateError::NotRecovery)
        );
    }
}
