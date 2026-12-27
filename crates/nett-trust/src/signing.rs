//! Generating signatures (`signing` feature): the signing tool signs with its signing key or the
//! recovery key, and a new machine signs the admission proof at enrollment with the enrollment
//! private keys from the token; lab tools and tests use them to construct material. The mesh only
//! verifies signatures.

use nett_core::id::{PasskeyId, SignerId};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair,
    KeyPair as _,
};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use crate::admission::{AdmissionProof, AdmissionProofDoc};
use crate::anchors::{PasskeyDoc, RecoveryKeyDoc, TrustAnchorsDoc};
use crate::canonical::CanonicalError;
use crate::derive::derive;
use crate::encoding::{Sha256Digest, decode_b64, encode_b64};
use crate::keys::{
    Algorithm, EnrollmentPublicKey, KeyKind, PAYLOAD_CONTEXT, PROOF_CONTEXT, in_context,
};
use crate::signed::{PayloadSignature, SignedPayload};

type SlhDsaKey = slh_dsa::SigningKey<Sha2_128s>;

/// The three seeds an SLH-DSA-SHA2-128s key pair is made from, 16 bytes each (FIPS 205 section
/// 9.1): `SK.seed`, `SK.prf` and `PK.seed`.
const SLH_DSA_SEEDS_LEN: usize = 48;

#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    #[error("key generation or signing failed")]
    Crypto,
    #[error("the private key is not valid PKCS#8 for this algorithm")]
    KeyFormat,
    #[error(
        "not such a key: it is one line starting with `{0}`, or a PKCS#8 file if it is of the \
         earlier kind"
    )]
    KeyLine(&'static str),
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

/// The key pair of a recovery key or a signer.
struct SiteKeyPair {
    pkcs8: Zeroizing<Vec<u8>>,
    /// P-384 of a hybrid key, and P-256 of one of the earlier kind, with the signature format of
    /// WebCrypto (`r ‖ s`).
    ecdsa: EcdsaKeyPair,
    /// The other half of a hybrid key, which signs together with the first (ADR 0040), and what it
    /// is made from.
    slh_dsa: Option<(Zeroizing<[u8; SLH_DSA_SEEDS_LEN]>, SlhDsaKey)>,
}

fn generate_ecdsa(alg: &'static EcdsaSigningAlgorithm) -> Result<Zeroizing<Vec<u8>>, SigningError> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new())?;
    Ok(Zeroizing::new(pkcs8.as_ref().to_vec()))
}

fn ecdsa(alg: &'static EcdsaSigningAlgorithm, pkcs8: &[u8]) -> Result<EcdsaKeyPair, SigningError> {
    EcdsaKeyPair::from_pkcs8(alg, pkcs8, &SystemRandom::new()).map_err(|_| SigningError::KeyFormat)
}

fn slh_dsa_key(seeds: &[u8; SLH_DSA_SEEDS_LEN]) -> SlhDsaKey {
    let (sk_seed, rest) = seeds.split_at(16);
    let (sk_prf, pk_seed) = rest.split_at(16);
    SlhDsaKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
}

/// The SLH-DSA half of a hybrid signature, with fresh randomness as FIPS 205 recommends: two
/// signatures of one message differ.
fn sign_slh_dsa(key: &SlhDsaKey, context: &[u8], message: &[u8]) -> Result<Vec<u8>, SigningError> {
    let mut random = [0u8; 16];
    SystemRandom::new().fill(&mut random)?;
    Ok(key
        .try_sign_with_context(message, context, Some(&random))
        .map_err(|_| SigningError::Crypto)?
        .to_bytes()
        .to_vec())
}

impl SiteKeyPair {
    fn generate() -> Result<Self, SigningError> {
        let mut seeds = Zeroizing::new([0u8; SLH_DSA_SEEDS_LEN]);
        SystemRandom::new().fill(&mut seeds[..])?;
        Self::hybrid(generate_ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING)?, seeds)
    }

    fn generate_earlier() -> Result<Self, SigningError> {
        Self::earlier(generate_ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING)?)
    }

    fn hybrid(
        pkcs8: Zeroizing<Vec<u8>>,
        seeds: Zeroizing<[u8; SLH_DSA_SEEDS_LEN]>,
    ) -> Result<Self, SigningError> {
        let slh_dsa = slh_dsa_key(&seeds);
        Ok(Self {
            ecdsa: ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)?,
            pkcs8,
            slh_dsa: Some((seeds, slh_dsa)),
        })
    }

    fn earlier(pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, SigningError> {
        Ok(Self {
            ecdsa: ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)?,
            pkcs8,
            slh_dsa: None,
        })
    }

    /// Reads what [`Self::to_file`] wrote (design/auth.md section 10.5).
    fn from_file(prefix: &'static str, content: &[u8]) -> Result<Self, SigningError> {
        let error = || SigningError::KeyLine(prefix);
        let Some(encoded) = std::str::from_utf8(content)
            .ok()
            .and_then(|text| text.trim().strip_prefix(prefix))
        else {
            return Self::earlier(Zeroizing::new(content.to_vec())).map_err(|_| error());
        };
        let bytes = Zeroizing::new(decode_b64(encoded).map_err(|_| error())?);
        let (pkcs8, seeds) = bytes
            .split_last_chunk::<SLH_DSA_SEEDS_LEN>()
            .ok_or_else(error)?;
        Self::hybrid(Zeroizing::new(pkcs8.to_vec()), Zeroizing::new(*seeds)).map_err(|_| error())
    }

    fn to_file(&self, prefix: &str) -> Zeroizing<Vec<u8>> {
        let Some((seeds, _)) = &self.slh_dsa else {
            return self.pkcs8.clone();
        };
        let private = Zeroizing::new([&self.pkcs8[..], &seeds[..]].concat());
        let encoded = Zeroizing::new(encode_b64(&private));
        Zeroizing::new([prefix, &encoded, "\n"].concat().into_bytes())
    }

    fn alg(&self) -> Algorithm {
        match self.slh_dsa {
            Some(_) => Algorithm::Hybrid,
            None => Algorithm::Es256,
        }
    }

    /// The public key as the trust anchor list writes it.
    fn public_key(&self) -> String {
        let mut key = self.ecdsa.public_key().as_ref().to_vec();
        if let Some((_, slh_dsa)) = &self.slh_dsa {
            key.extend(slh_dsa.as_ref().to_bytes());
        }
        encode_b64(&key)
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        let rng = SystemRandom::new();
        let Some((_, slh_dsa)) = &self.slh_dsa else {
            return Ok(self.ecdsa.sign(&rng, payload)?.as_ref().to_vec());
        };
        let message = in_context(PAYLOAD_CONTEXT, payload);
        let mut signature = self.ecdsa.sign(&rng, &message)?.as_ref().to_vec();
        signature.extend(sign_slh_dsa(slh_dsa, PAYLOAD_CONTEXT, payload)?);
        Ok(signature)
    }
}

/// The site's recovery key.
pub struct RecoveryKeyPair(SiteKeyPair);

impl RecoveryKeyPair {
    const PREFIX: &str = "nett-recovery-";

    pub fn generate() -> Result<Self, SigningError> {
        SiteKeyPair::generate().map(Self)
    }

    /// A key of the kind that sites made before 0.20 have, for tests.
    pub fn generate_earlier() -> Result<Self, SigningError> {
        SiteKeyPair::generate_earlier().map(Self)
    }

    /// Reads a `recovery.key`, or a `recovery.pk8` of the earlier kind.
    pub fn from_file(content: &[u8]) -> Result<Self, SigningError> {
        SiteKeyPair::from_file(Self::PREFIX, content).map(Self)
    }

    /// The content of the file that keeps the key.
    pub fn to_file(&self) -> Zeroizing<Vec<u8>> {
        self.0.to_file(Self::PREFIX)
    }

    pub fn kind(&self) -> KeyKind {
        self.0.alg().kind()
    }

    pub fn doc(&self) -> RecoveryKeyDoc {
        RecoveryKeyDoc {
            alg: self.0.alg(),
            public_key: self.0.public_key(),
        }
    }

    pub fn sign(&self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        let signature = self.0.sign(&payload)?;
        Ok(SignedPayload {
            payload,
            signature: PayloadSignature::Recovery { signature },
        })
    }

    /// Signs the trust anchor update that replaces this key with `new` (design/auth.md section
    /// 11.2).
    pub fn hand_over(&self, new: &Self, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        let signature = self.0.sign(&payload)?;
        let new_signature = new.0.sign(&payload)?;
        Ok(SignedPayload {
            payload,
            signature: PayloadSignature::Handover {
                signature,
                new_signature,
            },
        })
    }
}

enum PasskeyInner {
    Es256(EcdsaKeyPair),
    EdDsa(Ed25519KeyPair),
}

/// A signing computer's key (ADR 0036): like the recovery key, created on that computer and kept
/// there.
pub struct SignerKeyPair(SiteKeyPair);

impl SignerKeyPair {
    const PREFIX: &str = "nett-signer-";

    pub fn generate() -> Result<Self, SigningError> {
        SiteKeyPair::generate().map(Self)
    }

    /// A key of the kind that sites made before 0.20 have, for tests.
    pub fn generate_earlier() -> Result<Self, SigningError> {
        SiteKeyPair::generate_earlier().map(Self)
    }

    /// Reads a `signer.key`, or a `signer.pk8` of the earlier kind.
    pub fn from_file(content: &[u8]) -> Result<Self, SigningError> {
        SiteKeyPair::from_file(Self::PREFIX, content).map(Self)
    }

    /// The content of the file that keeps the key.
    pub fn to_file(&self) -> Zeroizing<Vec<u8>> {
        self.0.to_file(Self::PREFIX)
    }

    pub fn alg(&self) -> Algorithm {
        self.0.alg()
    }

    /// The public key as the trust anchor list writes it.
    pub fn public_key(&self) -> String {
        self.0.public_key()
    }

    pub fn sign(&self, id: &SignerId, payload: Vec<u8>) -> Result<SignedPayload, SigningError> {
        let signature = self.0.sign(&payload)?;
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
            // No authenticator makes both signatures
            Algorithm::Hybrid => return Err(SigningError::Crypto),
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

/// The enrollment private keys of one machine. They are handed to it as one 32-byte secret in the
/// enrollment token (design/auth.md section 8.1), and the token says of which kind they are: the
/// machine signs its admission proof before it sees the trust anchor list.
pub struct EnrollmentKeyPair {
    secret: Zeroizing<[u8; 32]>,
    ed25519: Ed25519KeyPair,
    slh_dsa: Option<SlhDsaKey>,
}

impl EnrollmentKeyPair {
    pub fn generate(kind: KeyKind) -> Result<Self, SigningError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(secret.as_mut())?;
        Self::from_secret(&secret, kind)
    }

    /// The keys the secret of a token stands for: keys derived from it for each algorithm, or in
    /// the earlier kind the Ed25519 key whose seed it is.
    pub fn from_secret(secret: &[u8; 32], kind: KeyKind) -> Result<Self, SigningError> {
        const SALT: &[u8] = b"nett enrollment key v2";
        let mut ed25519 = Zeroizing::new(*secret);
        let slh_dsa = match kind {
            KeyKind::Earlier => None,
            KeyKind::Hybrid => {
                derive(SALT, secret, b"ed25519", &mut ed25519[..]);
                let mut seeds = Zeroizing::new([0u8; SLH_DSA_SEEDS_LEN]);
                derive(SALT, secret, b"slh-dsa-sha2-128s", &mut seeds[..]);
                Some(slh_dsa_key(&seeds))
            }
        };
        Ok(Self {
            secret: Zeroizing::new(*secret),
            ed25519: Ed25519KeyPair::from_seed_unchecked(&ed25519[..])
                .map_err(|_| SigningError::Crypto)?,
            slh_dsa,
        })
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn public_key(&self) -> EnrollmentPublicKey {
        let mut ed25519 = [0u8; 32];
        ed25519.copy_from_slice(self.ed25519.public_key().as_ref());
        match &self.slh_dsa {
            None => EnrollmentPublicKey::earlier(ed25519),
            Some(key) => EnrollmentPublicKey::hybrid(ed25519, key.as_ref().to_bytes().into()),
        }
    }

    pub fn sign_proof(&self, doc: &AdmissionProofDoc) -> Result<AdmissionProof, SigningError> {
        self.sign_bytes(doc.to_canonical()?)
    }

    /// Signs arbitrary bytes, used to construct malformed admission proofs (negative tests).
    pub fn sign_bytes(&self, payload: Vec<u8>) -> Result<AdmissionProof, SigningError> {
        let signature = match &self.slh_dsa {
            None => self.ed25519.sign(&payload).as_ref().to_vec(),
            Some(key) => {
                let message = in_context(PROOF_CONTEXT, &payload);
                let mut signature = self.ed25519.sign(&message).as_ref().to_vec();
                signature.extend(sign_slh_dsa(key, PROOF_CONTEXT, &payload)?);
                signature
            }
        };
        Ok(AdmissionProof { payload, signature })
    }
}

/// A pair of release keys, one of each kind, generated on the spot for tests and lab builds that
/// sign their own programs. Official releases are signed with minisign in the release workflow
/// (ADR 0020); this signs the same way.
pub struct ReleaseKeyPair {
    key: Ed25519KeyPair,
    slh_dsa: SlhDsaKey,
    id: [u8; 8],
}

impl ReleaseKeyPair {
    pub fn generate() -> Result<Self, SigningError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)?;
        let key =
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| SigningError::KeyFormat)?;
        let mut seeds = Zeroizing::new([0u8; SLH_DSA_SEEDS_LEN]);
        rng.fill(&mut seeds[..])?;
        let slh_dsa = slh_dsa_key(&seeds);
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
