//! Generating signatures (`signing` feature): the signing tool signs with its signing key or the
//! recovery key, and a
//! new machine signs the admission proof at enrollment with the enrollment private key from the
//! token; lab tools and tests use them to construct material. The mesh only verifies
//! signatures.

use nett_core::id::{PasskeyId, SignerId};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair as _,
};
use zeroize::Zeroizing;

use crate::admission::{AdmissionProof, AdmissionProofDoc};
use crate::anchors::{PasskeyDoc, RecoveryKeyDoc, TrustAnchorsDoc};
use crate::canonical::CanonicalError;
use crate::encoding::{Sha256Digest, encode_b64};
use crate::keys::{Algorithm, Ed25519PublicKey};
use crate::signed::{PayloadSignature, SignedPayload};

#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    #[error("key generation or signing failed")]
    Crypto,
    #[error("private key is not valid PKCS#8 for this algorithm")]
    KeyFormat,
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
}

impl From<ring::error::Unspecified> for SigningError {
    fn from(_: ring::error::Unspecified) -> Self {
        Self::Crypto
    }
}

/// A key that signs artifacts on the user's computer: the recovery key or a signing computer's key
/// (ADR 0036).
pub trait PayloadSigner {
    fn sign_payload(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError>;
    /// Whether `anchors` names this key, so that nodes accept what it signs.
    fn named_in(&self, anchors: &TrustAnchorsDoc) -> bool;
}

impl PayloadSigner for RecoveryKeyPair {
    fn sign_payload(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        self.sign(payload)
    }

    fn named_in(&self, anchors: &TrustAnchorsDoc) -> bool {
        self.doc() == anchors.recovery_key
    }
}

/// A signing computer's key together with its ID in the trust anchors.
pub struct SignerKey {
    pub id: SignerId,
    pub key: SignerKeyPair,
}

impl PayloadSigner for SignerKey {
    fn sign_payload(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        self.key.sign(&self.id, payload)
    }

    fn named_in(&self, anchors: &TrustAnchorsDoc) -> bool {
        let public_key = self.key.public_key();
        anchors
            .signers
            .iter()
            .any(|s| s.id == self.id && s.public_key == public_key)
    }
}

/// Recovery key (ECDSA P-256), with the same signature format as WebCrypto (64-byte `r ‖ s`).
pub struct RecoveryKeyPair {
    pkcs8: Zeroizing<Vec<u8>>,
    key: EcdsaKeyPair,
}

impl RecoveryKeyPair {
    pub fn generate() -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SigningError> {
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| SigningError::KeyFormat)?;
        Ok(Self {
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            key,
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn doc(&self) -> RecoveryKeyDoc {
        RecoveryKeyDoc {
            alg: Algorithm::Es256,
            public_key: encode_b64(self.key.public_key().as_ref()),
        }
    }

    pub fn sign(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        let sig = self.key.sign(&SystemRandom::new(), &payload)?;
        let signature: [u8; 64] = sig.as_ref().try_into().map_err(|_| SigningError::Crypto)?;
        Ok(SignedPayload {
            payload,
            signature: PayloadSignature::Recovery { signature },
        })
    }
}

enum PasskeyInner {
    Es256(EcdsaKeyPair),
    EdDsa(Ed25519KeyPair),
}

/// A signing computer's key (ADR 0036): ECDSA P-256 like the recovery key, with the same
/// signature format, created on that computer and kept there.
pub struct SignerKeyPair {
    pkcs8: Zeroizing<Vec<u8>>,
    key: EcdsaKeyPair,
}

impl SignerKeyPair {
    pub fn generate() -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, SigningError> {
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            &SystemRandom::new(),
        )
        .map_err(|_| SigningError::KeyFormat)?;
        Ok(Self {
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
            key,
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The uncompressed SEC1 point, as the trust anchor list writes it.
    pub fn public_key(&self) -> String {
        encode_b64(self.key.public_key().as_ref())
    }

    pub fn sign(&self, id: &SignerId, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        let sig = self.key.sign(&SystemRandom::new(), &payload)?;
        let signature: [u8; 64] = sig.as_ref().try_into().map_err(|_| SigningError::Crypto)?;
        Ok(SignedPayload {
            payload,
            signature: PayloadSignature::Signer {
                signer_id: id.clone(),
                signature,
            },
        })
    }
}

/// A simulated passkey: generates assertions in the WebAuthn format, used to test the verification
/// path.
pub struct PasskeyKeyPair {
    id: PasskeyId,
    inner: PasskeyInner,
}

impl PasskeyKeyPair {
    pub fn generate(id: PasskeyId, alg: Algorithm) -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let inner = match alg {
            Algorithm::Es256 => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)?;
                PasskeyInner::Es256(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                        .map_err(|_| SigningError::KeyFormat)?,
                )
            }
            Algorithm::EdDsa => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
                PasskeyInner::EdDsa(
                    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                        .map_err(|_| SigningError::KeyFormat)?,
                )
            }
        };
        Ok(Self { id, inner })
    }

    pub fn doc(&self) -> PasskeyDoc {
        let (alg, public_key) = match &self.inner {
            PasskeyInner::Es256(k) => (Algorithm::Es256, k.public_key().as_ref().to_vec()),
            PasskeyInner::EdDsa(k) => (Algorithm::EdDsa, k.public_key().as_ref().to_vec()),
        };
        PasskeyDoc {
            id: self.id.clone(),
            alg,
            public_key: encode_b64(&public_key),
        }
    }

    /// Generates a WebAuthn assertion; `flags` is the flags byte of `authenticatorData`.
    pub fn sign(
        &self,
        payload: Vec<u8>,
        rp_id: &str,
        origin: &str,
        flags: u8,
    ) -> Result<SignedPayload, SigningError> {
        let mut authenticator_data = Sha256Digest::of(rp_id.as_bytes()).0.to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&0u32.to_be_bytes());
        let challenge = encode_b64(&Sha256Digest::of(&payload).0);
        let client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        });
        let client_data_json =
            serde_json::to_vec(&client).map_err(|e| CanonicalError::Syntax(e.to_string()))?;
        let mut message = authenticator_data.clone();
        message.extend_from_slice(&Sha256Digest::of(&client_data_json).0);
        let signature = match &self.inner {
            PasskeyInner::Es256(k) => k.sign(&SystemRandom::new(), &message)?.as_ref().to_vec(),
            PasskeyInner::EdDsa(k) => k.sign(&message).as_ref().to_vec(),
        };
        Ok(SignedPayload {
            payload,
            signature: PayloadSignature::Webauthn {
                passkey_id: self.id.clone(),
                authenticator_data,
                client_data_json,
                signature,
            },
        })
    }
}

/// Enrollment signing key (Ed25519). The private key is handed to the new machine as a 32-byte seed
/// (enrollment token, design/auth.md section 8.1).
pub struct EnrollmentKeyPair {
    seed: Zeroizing<[u8; 32]>,
    key: Ed25519KeyPair,
}

impl EnrollmentKeyPair {
    pub fn generate() -> Result<Self, SigningError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(seed.as_mut())?;
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SigningError> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| SigningError::Crypto)?;
        Ok(Self {
            seed: Zeroizing::new(*seed),
            key,
        })
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(self.key.public_key().as_ref());
        Ed25519PublicKey::from_bytes(bytes)
    }

    pub fn sign_proof(&self, doc: &AdmissionProofDoc) -> Result<AdmissionProof, SigningError> {
        self.sign_bytes(doc.to_canonical()?)
    }

    /// Signs arbitrary bytes, used to construct malformed admission proofs (negative tests).
    pub fn sign_bytes(&self, payload: Vec<u8>) -> Result<AdmissionProof, SigningError> {
        let mut signature = [0u8; 64];
        signature.copy_from_slice(self.key.sign(&payload).as_ref());
        Ok(AdmissionProof { payload, signature })
    }
}

/// A pair of release keys, one of each kind, generated on the spot for tests and lab builds that
/// sign their own programs. Official releases are signed with minisign in the release workflow
/// (ADR 0020); this signs the same way.
pub struct ReleaseKeyPair {
    key: Ed25519KeyPair,
    slh_dsa: slh_dsa::SigningKey<slh_dsa::Sha2_128s>,
    id: [u8; 8],
}

impl ReleaseKeyPair {
    pub fn generate() -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
        let key =
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| SigningError::KeyFormat)?;
        let mut seeds = [[0u8; 16]; 3];
        for seed in &mut seeds {
            rng.fill(seed)?;
        }
        let slh_dsa = slh_dsa::SigningKey::slh_keygen_internal(&seeds[0], &seeds[1], &seeds[2]);
        let mut id = [0u8; 8];
        rng.fill(&mut id)?;
        Ok(Self { key, slh_dsa, id })
    }

    /// The public keys in minisign's form, one line each, as `NETT_RELEASE_PUBLIC_KEYS` takes them.
    pub fn public_keys(&self) -> String {
        use base64::Engine as _;
        let line = |alg: &[u8; 2], key: &[u8]| {
            base64::engine::general_purpose::STANDARD.encode([&alg[..], &self.id, key].concat())
        };
        format!(
            "{}\n{}\n",
            line(b"Ed", self.key.public_key().as_ref()),
            line(b"SL", &self.slh_dsa.as_ref().to_bytes())
        )
    }

    /// The signatures of `program` as the release of `version` for `target`.
    pub fn sign_program(
        &self,
        version: crate::release::Version,
        target: &str,
        program: &[u8],
    ) -> crate::release::Signatures {
        self.sign(program, &crate::release::trusted_comment(version, target))
    }

    /// The signatures of `data`, with `comment` as the trusted comment of both.
    pub fn sign(&self, data: &[u8], comment: &str) -> crate::release::Signatures {
        let mut digest = crate::release::ProgramDigest::new();
        digest.update(data);
        let digests = digest.finish();
        crate::release::Signatures {
            minisig: self.minisig(&digests, comment),
            minisig2: self.minisig2(&digests, comment),
        }
    }

    fn minisig2(&self, digests: &crate::release::Digests, comment: &str) -> String {
        use base64::Engine as _;
        let message = [&digests.sha256[..], comment.as_bytes()].concat();
        let signature = self
            .slh_dsa
            .try_sign_with_context(&message, crate::release::MINISIGN_CONTEXT, None)
            .expect("the context is shorter than 256 bytes");
        format!(
            "untrusted comment: signature\n{}\ntrusted comment: {comment}\n",
            base64::engine::general_purpose::STANDARD
                .encode([&b"SL"[..], &self.id, &signature.to_bytes()].concat())
        )
    }

    fn minisig(&self, digests: &crate::release::Digests, comment: &str) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let signature = self.key.sign(&digests.blake2b);
        let mut sig = b"ED".to_vec();
        sig.extend_from_slice(&self.id);
        sig.extend_from_slice(signature.as_ref());
        let mut global = signature.as_ref().to_vec();
        global.extend_from_slice(comment.as_bytes());
        format!(
            "untrusted comment: signature\n{}\ntrusted comment: {comment}\n{}\n",
            b64.encode(sig),
            b64.encode(self.key.sign(&global).as_ref())
        )
    }

    /// A release manifest offering `program` as `version` for `target`, at `url`.
    pub fn manifest(
        &self,
        version: crate::release::Version,
        target: &str,
        url: &str,
        program: &[u8],
    ) -> Vec<u8> {
        let sha256: String = ring::digest::digest(&ring::digest::SHA256, program)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        serde_json::json!({
            "version": version.to_string(),
            "programs": { target: {
                "url": url,
                "sha256": sha256,
                "minisig": self.sign_program(version, target, program).minisig,
            }}
        })
        .to_string()
        .into_bytes()
    }
}
