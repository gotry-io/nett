//! Trust anchor list (design/auth.md section 11.1).

use nett_core::id::{PasskeyId, SignerId};
use nett_core::name::NodeName;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{CanonicalError, to_canonical};
use crate::encoding::Sha256Digest;
use crate::keys::{Algorithm, AnchorKey, KeyError, KeyKind};

/// Version of the list format.
const FORMAT_V1: u64 = 1;

/// Upper limit on the signing computers in one list (design/auth.md section 11.1).
pub const MAX_SIGNERS: usize = 16;

/// The document form of the trust anchor list, with fields matching design/auth.md section 11.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorsDoc {
    pub v: u64,
    pub version: u64,
    pub rp_id: String,
    pub origin: String,
    pub passkeys: Vec<PasskeyDoc>,
    /// Signing computers (ADR 0036); left out when there are none, so a list without them keeps
    /// its form and fingerprint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<SignerDoc>,
    pub recovery_key: RecoveryKeyDoc,
}

/// A signing computer: its key uses the algorithms of the recovery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerDoc {
    pub id: SignerId,
    pub name: NodeName,
    pub alg: Algorithm,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyDoc {
    pub id: PasskeyId,
    pub alg: Algorithm,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyDoc {
    pub alg: Algorithm,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnchorsError {
    #[error("trust anchors: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("trust anchors: invalid document: {0}")]
    Document(String),
    #[error("trust anchors: unsupported format version {0}")]
    Format(u64),
    #[error("trust anchors: origin must be https://<host>[:port] with a host under rp_id")]
    Origin,
    #[error("trust anchors: duplicate passkey id {0}")]
    DuplicatePasskey(PasskeyId),
    #[error("trust anchors: passkey {id}: {source}")]
    PasskeyKey { id: PasskeyId, source: KeyError },
    #[error("trust anchors: recovery key: {0}")]
    RecoveryKey(KeyError),
    #[error("trust anchors: more than {MAX_SIGNERS} signers")]
    TooManySigners,
    #[error("trust anchors: signer {0} appears twice")]
    DuplicateSigner(String),
    #[error("trust anchors: signer {id}: {source}")]
    SignerKey { id: SignerId, source: KeyError },
}

/// A validated trust anchor list.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    version: u64,
    origin: String,
    rp_id_hash: Sha256Digest,
    passkeys: Vec<(PasskeyId, AnchorKey)>,
    signers: Vec<(SignerId, AnchorKey)>,
    recovery_key: AnchorKey,
    recovery_key_id: Sha256Digest,
    fingerprint: [u8; 16],
}

impl TrustAnchorsDoc {
    /// Validate the anchor list and encode its canonical fingerprint for a join token
    /// (design/auth.md section 10.5).
    pub fn token_fingerprint(&self) -> Result<String, AnchorsError> {
        let anchors = TrustAnchors::from_doc(self)?;
        Ok(crate::encoding::encode_b64(&anchors.fingerprint()))
    }

    /// The kind of all keys in the list.
    pub fn kind(&self) -> KeyKind {
        self.recovery_key.alg.kind()
    }
}

impl TrustAnchors {
    pub fn from_value(value: &Value) -> Result<Self, AnchorsError> {
        let canonical = to_canonical(value)?;
        let doc = TrustAnchorsDoc::deserialize(value)
            .map_err(|e| AnchorsError::Document(e.to_string()))?;
        if doc.v != FORMAT_V1 {
            return Err(AnchorsError::Format(doc.v));
        }
        if !origin_matches_rp_id(&doc.origin, &doc.rp_id) {
            return Err(AnchorsError::Origin);
        }
        // One key that signs with one algorithm would make the others in the list as weak as it is
        let kind = doc.kind();
        let mut passkeys: Vec<(PasskeyId, AnchorKey)> = Vec::with_capacity(doc.passkeys.len());
        for pk in doc.passkeys {
            if kind == KeyKind::Hybrid {
                return Err(AnchorsError::PasskeyKey {
                    id: pk.id,
                    source: KeyError::PasskeyAmongHybrid,
                });
            }
            if passkeys.iter().any(|(id, _)| *id == pk.id) {
                return Err(AnchorsError::DuplicatePasskey(pk.id));
            }
            match AnchorKey::from_b64(pk.alg, &pk.public_key) {
                Ok(key) => passkeys.push((pk.id, key)),
                Err(source) => return Err(AnchorsError::PasskeyKey { id: pk.id, source }),
            }
        }
        if doc.signers.len() > MAX_SIGNERS {
            return Err(AnchorsError::TooManySigners);
        }
        let mut signers: Vec<(SignerId, AnchorKey)> = Vec::with_capacity(doc.signers.len());
        for (i, signer) in doc.signers.iter().enumerate() {
            if doc.signers[..i].iter().any(|o| o.id == signer.id) {
                return Err(AnchorsError::DuplicateSigner(signer.id.to_string()));
            }
            if doc.signers[..i].iter().any(|o| o.name == signer.name) {
                return Err(AnchorsError::DuplicateSigner(signer.name.to_string()));
            }
            if signer.alg != doc.recovery_key.alg {
                return Err(AnchorsError::SignerKey {
                    id: signer.id.clone(),
                    source: KeyError::SignerAlgorithm,
                });
            }
            let key = AnchorKey::from_b64(signer.alg, &signer.public_key).map_err(|source| {
                AnchorsError::SignerKey {
                    id: signer.id.clone(),
                    source,
                }
            })?;
            signers.push((signer.id.clone(), key));
        }
        if doc.recovery_key.alg == Algorithm::EdDsa {
            return Err(AnchorsError::RecoveryKey(KeyError::RecoveryAlgorithm));
        }
        let recovery_key = AnchorKey::from_b64(doc.recovery_key.alg, &doc.recovery_key.public_key)
            .map_err(AnchorsError::RecoveryKey)?;
        let mut fingerprint = [0u8; 16];
        fingerprint.copy_from_slice(&Sha256Digest::of(&canonical).0[..16]);
        Ok(Self {
            version: doc.version,
            origin: doc.origin,
            rp_id_hash: Sha256Digest::of(doc.rp_id.as_bytes()),
            passkeys,
            signers,
            recovery_key_id: Sha256Digest::of(recovery_key.as_bytes()),
            recovery_key,
            fingerprint,
        })
    }

    pub fn from_doc(doc: &TrustAnchorsDoc) -> Result<Self, AnchorsError> {
        let value = serde_json::to_value(doc).map_err(|e| AnchorsError::Document(e.to_string()))?;
        Self::from_value(&value)
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    /// The 128-bit fingerprint in the enrollment token: the first 16 bytes of the SHA-256 of the
    /// list's canonical form (design/auth.md section 10.5).
    pub fn fingerprint(&self) -> [u8; 16] {
        self.fingerprint
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn rp_id_hash(&self) -> &Sha256Digest {
        &self.rp_id_hash
    }

    pub(crate) fn passkey(&self, id: &PasskeyId) -> Option<&AnchorKey> {
        self.passkeys
            .iter()
            .find(|(pid, _)| pid == id)
            .map(|(_, k)| k)
    }

    pub(crate) fn recovery_key(&self) -> &AnchorKey {
        &self.recovery_key
    }

    /// The SHA-256 of the recovery key's bytes.
    pub fn recovery_key_id(&self) -> Sha256Digest {
        self.recovery_key_id
    }

    /// The kind of all keys in the list.
    pub fn kind(&self) -> KeyKind {
        self.recovery_key.alg().kind()
    }

    pub(crate) fn signer(&self, id: &SignerId) -> Option<&AnchorKey> {
        self.signers
            .iter()
            .find(|(sid, _)| sid == id)
            .map(|(_, k)| k)
    }
}

/// Passkey-bound RP ID: the hostname of the console address must equal the RP ID or be a subdomain
/// of it (the WebAuthn rule).
fn origin_matches_rp_id(origin: &str, rp_id: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return false,
        None => authority,
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    host_ok
        && !rp_id.is_empty()
        && (host == rp_id
            || host
                .strip_suffix(rp_id)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p256_point() -> String {
        let mut point = vec![0x04];
        point.extend_from_slice(&[7u8; 64]);
        crate::encoding::encode_b64(&point)
    }

    fn doc() -> Value {
        json!({
            "v": 1,
            "version": 3,
            "rp_id": "hub.example.com",
            "origin": "https://hub.example.com",
            "passkeys": [{ "id": "pk_01J9Z3K8Q2T7V4X6Y8A0B2C4D6", "alg": "EdDSA", "public_key": crate::encoding::encode_b64(&[1u8; 32]) }],
            "recovery_key": { "alg": "ES256", "public_key": p256_point() }
        })
    }

    #[test]
    fn parses_and_fingerprints_the_canonical_form() {
        let anchors = TrustAnchors::from_value(&doc()).expect("valid anchors");
        assert_eq!(anchors.version(), 3);
        let canonical = to_canonical(&doc()).expect("canonical");
        assert_eq!(
            anchors.fingerprint()[..],
            Sha256Digest::of(&canonical).0[..16]
        );
    }

    #[test]
    fn token_fingerprint_is_unpadded_base64url_of_the_canonical_digest() {
        let anchors: TrustAnchorsDoc = serde_json::from_value(doc()).expect("document");
        assert_eq!(
            anchors.token_fingerprint().expect("anchors"),
            "zg29ErBdrc78omB-D6Ccwg"
        );
    }

    #[test]
    fn rejects_unknown_fields_and_formats() {
        let mut v = doc();
        v["extra"] = json!(1);
        assert!(matches!(
            TrustAnchors::from_value(&v),
            Err(AnchorsError::Document(_))
        ));
        let mut v = doc();
        v["v"] = json!(2);
        assert_eq!(
            TrustAnchors::from_value(&v).err(),
            Some(AnchorsError::Format(2))
        );
    }

    #[test]
    fn recovery_key_must_sign_payloads() {
        let mut v = doc();
        v["recovery_key"] =
            json!({ "alg": "EdDSA", "public_key": crate::encoding::encode_b64(&[1u8; 32]) });
        assert!(matches!(
            TrustAnchors::from_value(&v),
            Err(AnchorsError::RecoveryKey(_))
        ));
    }

    #[test]
    fn rejects_duplicate_passkeys() {
        let mut v = doc();
        let pk = v["passkeys"][0].clone();
        v["passkeys"] = json!([pk.clone(), pk]);
        assert!(matches!(
            TrustAnchors::from_value(&v),
            Err(AnchorsError::DuplicatePasskey(_))
        ));
    }

    #[test]
    fn origin_must_sit_under_rp_id() {
        for (origin, rp_id, ok) in [
            ("https://hub.example.com", "hub.example.com", true),
            ("https://hub.example.com:8443", "example.com", true),
            ("http://hub.example.com", "hub.example.com", false),
            ("https://evilexample.com", "example.com", false),
            ("https://hub.example.com/", "hub.example.com", false),
            ("https://hub.example.com:", "hub.example.com", false),
            ("https://HUB.example.com", "hub.example.com", false),
        ] {
            assert_eq!(origin_matches_rp_id(origin, rp_id), ok, "{origin} {rp_id}");
        }
    }

    mod signers {
        use super::super::*;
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
                        alg: key.alg(),
                        public_key: key.public_key(),
                    })
                    .collect(),
                recovery_key: recovery.doc(),
            }
        }

        #[test]
        fn a_list_without_signers_keeps_its_form() {
            let recovery = RecoveryKeyPair::generate().expect("key");
            let value = serde_json::to_value(list(&recovery, 1, &[])).expect("json");
            assert!(value.get("signers").is_none());
        }

        #[test]
        fn all_keys_in_a_list_are_of_one_kind() {
            let earlier = RecoveryKeyPair::generate_earlier().expect("key");
            let hybrid = RecoveryKeyPair::generate().expect("key");
            let earlier_signer = SignerKeyPair::generate_earlier().expect("key");
            let hybrid_signer = SignerKeyPair::generate().expect("key");
            for (recovery, signer, kind) in [
                (&earlier, &earlier_signer, KeyKind::Earlier),
                (&hybrid, &hybrid_signer, KeyKind::Hybrid),
            ] {
                let doc = list(recovery, 2, &[("mac", signer)]);
                assert_eq!(doc.kind(), kind);
                assert_eq!(
                    TrustAnchors::from_doc(&doc).map(|a| a.kind()).ok(),
                    Some(kind)
                );
            }
            for (recovery, signer) in [(&hybrid, &earlier_signer), (&earlier, &hybrid_signer)] {
                assert!(matches!(
                    TrustAnchors::from_doc(&list(recovery, 2, &[("mac", signer)])),
                    Err(AnchorsError::SignerKey {
                        source: KeyError::SignerAlgorithm,
                        ..
                    })
                ));
            }

            // A passkey makes one signature
            let mut with_passkey = list(&hybrid, 2, &[]);
            with_passkey.passkeys = vec![PasskeyDoc {
                id: "pk_01J9Z3K8Q2T7V4X6Y8A0B2C4D6".parse().expect("id"),
                alg: Algorithm::EdDsa,
                public_key: crate::encoding::encode_b64(&[1u8; 32]),
            }];
            assert!(matches!(
                TrustAnchors::from_doc(&with_passkey),
                Err(AnchorsError::PasskeyKey {
                    source: KeyError::PasskeyAmongHybrid,
                    ..
                })
            ));
            with_passkey.recovery_key = earlier.doc();
            assert!(TrustAnchors::from_doc(&with_passkey).is_ok());
        }

        #[test]
        fn a_hybrid_key_has_both_its_halves() {
            let doc = RecoveryKeyPair::generate().expect("key").doc();
            assert_eq!(
                serde_json::to_value(doc.alg).expect("json"),
                "ES384+SLH-DSA-SHA2-128s"
            );
            let bytes = crate::encoding::decode_b64(&doc.public_key).expect("base64url");
            assert_eq!(bytes.len(), 97 + 32);
            for len in [97, 65, 128, 130] {
                let mut other = bytes.clone();
                other.resize(len, 0);
                assert!(matches!(
                    AnchorKey::new(Algorithm::Hybrid, other),
                    Err(KeyError::Length { .. })
                ));
            }
        }

        #[test]
        fn signers_are_unique_and_bounded() {
            let recovery = RecoveryKeyPair::generate_earlier().expect("key");
            let a = SignerKeyPair::generate_earlier().expect("key");
            let b = SignerKeyPair::generate_earlier().expect("key");
            assert!(
                TrustAnchors::from_doc(&list(&recovery, 2, &[("mac", &a), ("laptop", &b)])).is_ok()
            );
            let same_name = list(&recovery, 2, &[("mac", &a), ("mac", &b)]);
            assert!(matches!(
                TrustAnchors::from_doc(&same_name),
                Err(AnchorsError::DuplicateSigner(_))
            ));
            let mut same_id = list(&recovery, 2, &[("mac", &a), ("laptop", &b)]);
            same_id.signers[1].id = same_id.signers[0].id.clone();
            assert!(matches!(
                TrustAnchors::from_doc(&same_id),
                Err(AnchorsError::DuplicateSigner(_))
            ));
            let mut eddsa = list(&recovery, 2, &[("mac", &a)]);
            eddsa.signers[0].alg = Algorithm::EdDsa;
            eddsa.signers[0].public_key = crate::encoding::encode_b64(&[1u8; 32]);
            assert!(matches!(
                TrustAnchors::from_doc(&eddsa),
                Err(AnchorsError::SignerKey { .. })
            ));
            let keys: Vec<SignerKeyPair> = (0..=MAX_SIGNERS)
                .map(|_| SignerKeyPair::generate_earlier().expect("key"))
                .collect();
            let names: Vec<String> = (0..=MAX_SIGNERS).map(|i| format!("pc{i}")).collect();
            let mut many = list(&recovery, 2, &[]);
            for (i, (key, name)) in keys.iter().zip(&names).enumerate() {
                many.signers.push(SignerDoc {
                    id: format!("sgn_01J9Z3K8Q2T7V4X6Y8A0B2C{i:03}")
                        .parse()
                        .expect("id"),
                    name: name.parse().expect("name"),
                    alg: key.alg(),
                    public_key: key.public_key(),
                });
            }
            assert_eq!(
                TrustAnchors::from_doc(&many).err(),
                Some(AnchorsError::TooManySigners)
            );
        }

        #[test]
        fn a_signer_in_the_list_signs_and_one_outside_it_does_not() {
            let recovery = RecoveryKeyPair::generate().expect("key");
            let mac = SignerKeyPair::generate().expect("key");
            let doc = list(&recovery, 2, &[("mac", &mac)]);
            let anchors = TrustAnchors::from_doc(&doc).expect("anchors");
            let id = doc.signers[0].id.clone();
            let payload = crate::payload::PayloadDoc::SiteState {
                v: 1,
                revision: 3,
                state: Sha256Digest::of(b"state"),
            }
            .to_canonical()
            .expect("canonical");
            let signed = mac.sign(&id, payload.clone()).expect("sign");
            let verified = signed.verify(&anchors).expect("verified");
            assert_eq!(
                verified.signer,
                crate::signed::Signer::SigningKey(id.clone())
            );
            assert!(verified.signer.named_in(&anchors));

            let without = TrustAnchors::from_doc(&list(&recovery, 3, &[])).expect("anchors");
            assert!(matches!(
                signed.verify(&without),
                Err(crate::signed::SignatureError::UnknownSigner(_))
            ));
            let other = SignerKeyPair::generate().expect("key");
            assert!(matches!(
                other.sign(&id, payload).expect("sign").verify(&anchors),
                Err(crate::signed::SignatureError::BadSignature)
            ));
        }
    }
}
