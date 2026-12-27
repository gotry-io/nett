//! Trust anchor updates (design/auth.md section 11.2): only the recovery key changes the list, and
//! the latest update is enough. A handover replaces the recovery key itself, signed by the present
//! and the new one, and every handover since the list held here is needed.

use crate::anchors::{AnchorsError, TrustAnchors, TrustAnchorsDoc};
use crate::keys::KeyKind;
use crate::payload::{Payload, PayloadDoc};
use crate::signed::{PayloadSignature, SignedPayload};

/// The handovers a site keeps and a desired state carries (design/auth.md section 11.2).
pub const MAX_HANDOVERS: usize = 8;

/// Why a trust anchor update is refused (design/auth.md section 11.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("the new trust anchors are version {new}, not higher than version {held} held here")]
    NotHigher { held: u64, new: u64 },
    #[error("the new trust anchors have another recovery key, and no handover leads to it")]
    RecoveryKeyChanged,
    #[error("the new trust anchors come without the trust anchor update that made them")]
    Missing,
    #[error("the trust anchor update is not signed by the recovery key")]
    NotRecovery,
    #[error("the trust anchor update does not verify against the recovery key: {0}")]
    Signature(String),
    #[error("the trust anchor update is for another list")]
    OtherList,
    #[error("more than {MAX_HANDOVERS} handovers of the recovery key")]
    TooManyHandovers,
    #[error("a handover of the recovery key: {0}")]
    Handover(&'static str),
    #[error(transparent)]
    Anchors(#[from] AnchorsError),
}

/// Accepts `new` in place of `held` (design/auth.md section 11.2): the handovers that `held` leads
/// to are followed, oldest first, and then `update` is the trust anchor update that made `new`,
/// with a higher version, the same recovery key and signed by it. Between two handovers the latest
/// update is enough however many came before it, and none is needed when the last handover made
/// `new`.
pub fn accept_update(
    held: &TrustAnchorsDoc,
    new: &TrustAnchorsDoc,
    handovers: &[SignedPayload],
    update: Option<&SignedPayload>,
) -> Result<TrustAnchors, UpdateError> {
    let higher = |held: &TrustAnchorsDoc| {
        if new.version > held.version {
            return Ok(());
        }
        Err(UpdateError::NotHigher {
            held: held.version,
            new: new.version,
        })
    };
    higher(held)?;
    if handovers.len() > MAX_HANDOVERS {
        return Err(UpdateError::TooManyHandovers);
    }
    let mut current = held.clone();
    for handover in handovers {
        if let Some(next) = follow_handover(&current, handover)? {
            current = next;
        }
    }
    if current == *new {
        return Ok(TrustAnchors::from_doc(new)?);
    }
    higher(&current)?;
    if new.recovery_key != current.recovery_key {
        return Err(UpdateError::RecoveryKeyChanged);
    }
    let update = update.ok_or(UpdateError::Missing)?;
    if !matches!(update.signature, PayloadSignature::Recovery { .. }) {
        return Err(UpdateError::NotRecovery);
    }
    let verified = update
        .verify(&TrustAnchors::from_doc(&current)?)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    match verified.payload.doc() {
        PayloadDoc::TrustUpdate { anchors, .. } if anchors == new => {}
        _ => return Err(UpdateError::OtherList),
    }
    Ok(TrustAnchors::from_doc(new)?)
}

/// The list `handover` leads to from `held`, or nothing when it starts at another recovery key:
/// one that was replaced before `held`, for a verifier that has followed it already.
fn follow_handover(
    held: &TrustAnchorsDoc,
    handover: &SignedPayload,
) -> Result<Option<TrustAnchorsDoc>, UpdateError> {
    let PayloadSignature::Handover {
        signature,
        new_signature,
    } = &handover.signature
    else {
        return Err(UpdateError::Handover("signed by one key only"));
    };
    handover
        .check_length()
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    let trusted = TrustAnchors::from_doc(held)?;
    if !trusted
        .recovery_key()
        .verify_payload(&handover.payload, signature)
    {
        return Ok(None);
    }
    let payload =
        Payload::parse(&handover.payload).map_err(|e| UpdateError::Signature(e.to_string()))?;
    let PayloadDoc::TrustUpdate { anchors: next, .. } = payload.doc() else {
        return Err(UpdateError::Handover("not a trust anchor update"));
    };
    if next.version <= held.version {
        return Err(UpdateError::Handover(
            "its list is not of a higher version than the one it replaces",
        ));
    }
    if next.recovery_key == held.recovery_key {
        return Err(UpdateError::Handover("its list has the same recovery key"));
    }
    if held.kind() == KeyKind::Hybrid && next.kind() != KeyKind::Hybrid {
        return Err(UpdateError::Handover(
            "from hybrid keys to keys of the earlier kind",
        ));
    }
    let anchors = TrustAnchors::from_doc(next)?;
    if !anchors
        .recovery_key()
        .verify_payload(&handover.payload, new_signature)
    {
        return Err(UpdateError::Handover(
            "the new recovery key's signature does not verify",
        ));
    }
    Ok(Some(next.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::AdmissionMaterial;
    use crate::anchors::SignerDoc;
    use crate::keys::KeyKind;
    use crate::revocation::Revocations;
    use crate::signing::{EnrollmentKeyPair, RecoveryKeyPair, SignerKeyPair};

    /// What 0.20.0 wrote, made once and kept: its key files give the keys its trust anchors name,
    /// its handover leads to them, and its token's secret and its admission material still count.
    /// A machine keeps such a list and such artifacts, and a user keeps the key file offline.
    #[test]
    fn a_hybrid_site_of_0_20_is_still_read() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Written {
            recovery_key_file: String,
            signer_key_file: String,
            trust_anchors_before: TrustAnchorsDoc,
            trust_anchors: TrustAnchorsDoc,
            handover: SignedPayload,
            enrollment_secret: String,
            admission_material: AdmissionMaterial,
        }
        let w: Written = serde_json::from_str(include_str!("../tests/data/hybrid-0.20.0.json"))
            .expect("the file of 0.20.0");
        let recovery = RecoveryKeyPair::from_file(w.recovery_key_file.as_bytes()).expect("key");
        assert_eq!(recovery.doc(), w.trust_anchors.recovery_key);
        assert_eq!(&recovery.to_file()[..], w.recovery_key_file.as_bytes());
        let signer = SignerKeyPair::from_file(w.signer_key_file.as_bytes()).expect("key");
        assert_eq!(signer.public_key(), w.trust_anchors.signers[0].public_key);
        assert_eq!(&signer.to_file()[..], w.signer_key_file.as_bytes());

        accept_update(
            &w.trust_anchors_before,
            &w.trust_anchors,
            &[w.handover],
            None,
        )
        .expect("the handover");
        let anchors = TrustAnchors::from_doc(&w.trust_anchors).expect("anchors");
        crate::admission::admit(&w.admission_material, &anchors, &Revocations::default())
            .expect("admitted");
        let verified = w
            .admission_material
            .policy
            .verify(&anchors)
            .expect("policy");
        let (_, policy) = verified.payload.only_node_policy().expect("one policy");
        let secret = crate::encoding::decode_b64(&w.enrollment_secret).expect("base64url");
        let secret = secret.as_slice().try_into().expect("32 bytes");
        let enrollment = EnrollmentKeyPair::from_secret(secret, KeyKind::Hybrid).expect("key");
        assert_eq!(policy.enrollment_public_key, Some(enrollment.public_key()));
    }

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
                    alg: key.alg(),
                    public_key: key.public_key(),
                })
                .collect(),
            recovery_key: recovery.doc(),
        }
    }

    fn payload(anchors: &TrustAnchorsDoc) -> Vec<u8> {
        PayloadDoc::TrustUpdate {
            v: 1,
            anchors: anchors.clone(),
        }
        .to_canonical()
        .expect("canonical")
    }

    fn update(key: &RecoveryKeyPair, anchors: &TrustAnchorsDoc) -> SignedPayload {
        key.sign(payload(anchors)).expect("sign")
    }

    fn handover(
        old: &RecoveryKeyPair,
        new: &RecoveryKeyPair,
        anchors: &TrustAnchorsDoc,
    ) -> SignedPayload {
        old.hand_over(new, payload(anchors)).expect("sign")
    }

    fn earlier() -> RecoveryKeyPair {
        RecoveryKeyPair::generate_earlier().expect("key")
    }

    fn hybrid() -> RecoveryKeyPair {
        RecoveryKeyPair::generate().expect("key")
    }

    #[test]
    fn an_update_needs_a_higher_version_and_the_same_recovery_key() {
        for (recovery, mac, thief) in [
            (
                earlier(),
                SignerKeyPair::generate_earlier().expect("key"),
                earlier(),
            ),
            (hybrid(), SignerKeyPair::generate().expect("key"), hybrid()),
        ] {
            let held = list(&recovery, 1, &[]);
            let new = list(&recovery, 2, &[("mac", &mac)]);
            let to_new = update(&recovery, &new);
            assert!(accept_update(&held, &new, &[], Some(&to_new)).is_ok());
            // Missed updates do not matter: the recovery key signs the latest alone
            let newer = list(&recovery, 5, &[("mac", &mac)]);
            assert!(accept_update(&held, &newer, &[], Some(&update(&recovery, &newer))).is_ok());

            assert_eq!(
                accept_update(&held, &new, &[], None).err(),
                Some(UpdateError::Missing)
            );
            assert_eq!(
                accept_update(&new, &held, &[], Some(&update(&recovery, &held))).err(),
                Some(UpdateError::NotHigher { held: 2, new: 1 })
            );
            assert!(matches!(
                accept_update(&new, &new, &[], Some(&to_new)),
                Err(UpdateError::NotHigher { .. })
            ));
            let replaced = list(&thief, 3, &[]);
            assert_eq!(
                accept_update(&new, &replaced, &[], Some(&update(&thief, &replaced))).err(),
                Some(UpdateError::RecoveryKeyChanged)
            );
            assert!(matches!(
                accept_update(&held, &new, &[], Some(&update(&thief, &new))),
                Err(UpdateError::Signature(_))
            ));
            assert_eq!(
                accept_update(&held, &newer, &[], Some(&to_new)).err(),
                Some(UpdateError::OtherList)
            );
        }
    }

    #[test]
    fn a_signer_cannot_sign_an_update() {
        let recovery = earlier();
        let mac = SignerKeyPair::generate_earlier().expect("key");
        let held = list(&recovery, 2, &[("mac", &mac)]);
        let id = held.signers[0].id.clone();
        let thief = SignerKeyPair::generate_earlier().expect("key");
        let new = list(&recovery, 3, &[("mac", &mac), ("thief", &thief)]);
        let by_signer = mac.sign(&id, payload(&new)).expect("sign");
        assert_eq!(
            accept_update(&held, &new, &[], Some(&by_signer)).err(),
            Some(UpdateError::NotRecovery)
        );
    }

    #[test]
    fn a_handover_needs_the_present_and_the_new_recovery_key() {
        let (old, new_key, thief) = (earlier(), hybrid(), hybrid());
        let held = list(&old, 2, &[]);
        let new = list(&new_key, 3, &[]);
        let good = handover(&old, &new_key, &new);
        assert!(accept_update(&held, &new, std::slice::from_ref(&good), None).is_ok());

        // Without the present key's signature it leads nowhere
        assert_eq!(
            accept_update(&held, &new, &[handover(&thief, &new_key, &new)], None).err(),
            Some(UpdateError::RecoveryKeyChanged)
        );
        // Without the new key's, nothing shows that anyone holds it
        assert!(matches!(
            accept_update(&held, &new, &[handover(&old, &thief, &new)], None),
            Err(UpdateError::Handover(_))
        ));
        // One signature does not replace the key, whether of the present key or of the new one
        for key in [&old, &new_key] {
            assert!(matches!(
                accept_update(&held, &new, &[update(key, &new)], None),
                Err(UpdateError::Handover(_))
            ));
            assert_eq!(
                accept_update(&held, &new, &[], Some(&update(key, &new))).err(),
                Some(UpdateError::RecoveryKeyChanged)
            );
        }
        // Its list has to be a higher version with another key
        for (next, by) in [
            (list(&new_key, 2, &[]), &new_key),
            (list(&old, 3, &[]), &old),
        ] {
            assert!(matches!(
                accept_update(&held, &new, &[handover(&old, by, &next)], None),
                Err(UpdateError::Handover(_))
            ));
        }
        // Another payload that both signed is no handover, and a handover is no artifact
        let state = PayloadDoc::SiteState {
            v: 1,
            revision: 3,
            state: crate::encoding::Sha256Digest::of(b"state"),
        };
        let state = old
            .hand_over(&new_key, state.to_canonical().expect("canonical"))
            .expect("sign");
        assert!(matches!(
            accept_update(&held, &new, &[state], None),
            Err(UpdateError::Handover(_))
        ));
        for anchors in [&held, &new] {
            assert_eq!(
                good.verify(&TrustAnchors::from_doc(anchors).expect("anchors"))
                    .err(),
                Some(crate::signed::SignatureError::Handover)
            );
        }
    }

    #[test]
    fn missed_handovers_are_followed_in_order() {
        let keys = [earlier(), hybrid(), hybrid()];
        let lists = [
            list(&keys[0], 2, &[]),
            list(&keys[1], 4, &[]),
            list(&keys[2], 7, &[]),
        ];
        let handovers = [
            handover(&keys[0], &keys[1], &lists[1]),
            handover(&keys[1], &keys[2], &lists[2]),
        ];
        let latest = list(&keys[2], 9, &[]);
        let to_latest = update(&keys[2], &latest);
        // From the first key, from the one in between, and from the one the update is signed by
        for held in &lists {
            assert!(
                accept_update(held, &latest, &handovers, Some(&to_latest)).is_ok(),
                "from version {}",
                held.version
            );
        }
        assert!(accept_update(&lists[0], &lists[2], &handovers, None).is_ok());
        // An update before the first handover, which this verifier missed
        let before = list(&keys[0], 1, &[]);
        assert!(accept_update(&before, &latest, &handovers, Some(&to_latest)).is_ok());

        for incomplete in [&handovers[..1], &handovers[1..], &[]] {
            assert_eq!(
                accept_update(&lists[0], &latest, incomplete, Some(&to_latest)).err(),
                Some(UpdateError::RecoveryKeyChanged)
            );
        }
        let out_of_order = [handovers[1].clone(), handovers[0].clone()];
        assert!(accept_update(&lists[0], &latest, &out_of_order, Some(&to_latest)).is_err());
        let many = vec![handovers[0].clone(); MAX_HANDOVERS + 1];
        assert_eq!(
            accept_update(&lists[0], &latest, &many, Some(&to_latest)).err(),
            Some(UpdateError::TooManyHandovers)
        );
    }

    #[test]
    fn a_replaced_key_and_keys_of_the_earlier_kind_lead_nowhere() {
        let (old, new_key) = (earlier(), hybrid());
        let held = list(&new_key, 3, &[]);
        // Whoever has the replaced key signs a list or a handover to a key of their own
        let thief = hybrid();
        for own in [list(&old, 9, &[]), list(&thief, 9, &[])] {
            assert_eq!(
                accept_update(
                    &held,
                    &own,
                    &[handover(&old, &thief, &own)],
                    Some(&update(&old, &own))
                )
                .err(),
                Some(UpdateError::RecoveryKeyChanged)
            );
        }
        // Even the present key does not go back to keys that sign alone
        let back = list(&old, 9, &[]);
        assert_eq!(
            accept_update(&held, &back, &[handover(&new_key, &old, &back)], None).err(),
            Some(UpdateError::Handover(
                "from hybrid keys to keys of the earlier kind"
            ))
        );
    }
}
