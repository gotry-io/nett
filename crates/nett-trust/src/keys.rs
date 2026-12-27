//! Public keys and signature verification (design/auth.md section 10.5). Verification only, no
//! signing: signing is done on the user's device.

use std::fmt;

use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519,
    UnparsedPublicKey, VerificationAlgorithm,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use slh_dsa::Sha2_128s;

use crate::encoding::{EncodingError, decode_b64, decode_b64_fixed, encode_b64};

/// Length of an uncompressed SEC1 point: `0x04 ‖ X ‖ Y`.
const P256_POINT_LEN: usize = 65;
const P384_POINT_LEN: usize = 97;
const ED25519_LEN: usize = 32;
/// The bytes of an SLH-DSA-SHA2-128s public key and signature (FIPS 205 table 2).
const SLH_DSA_KEY_LEN: usize = 32;
pub(crate) const SLH_DSA_SIGNATURE_LEN: usize = 7856;

/// What a hybrid recovery key's or signer's signature is for (design/auth.md section 10.5): no
/// signature made for one purpose holds for another.
pub(crate) const PAYLOAD_CONTEXT: &[u8] = b"nett site signature";
/// What hybrid enrollment keys sign for.
pub(crate) const PROOF_CONTEXT: &[u8] = b"nett admission proof";

/// The algorithms of the keys in the trust anchors (design/auth.md section 10.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA P-384 and SLH-DSA-SHA2-128s together: a signature needs both.
    #[serde(rename = "ES384+SLH-DSA-SHA2-128s")]
    Hybrid,
}

/// What it takes to forge a key's signature (ADR 0040). All keys a site signs with are of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// One classical algorithm: the keys of a site made before 0.20 until its user moves it.
    Earlier,
    /// A classical and a post-quantum algorithm, both of which have to be broken.
    Hybrid,
}

impl Algorithm {
    pub fn kind(self) -> KeyKind {
        match self {
            Self::Es256 | Self::EdDsa => KeyKind::Earlier,
            Self::Hybrid => KeyKind::Hybrid,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("public key encoding: {0}")]
    Encoding(#[from] EncodingError),
    #[error("{alg:?} public key must be {expected} bytes, got {actual}")]
    Length {
        alg: Algorithm,
        expected: usize,
        actual: usize,
    },
    #[error("an ECDSA public key must be an uncompressed SEC1 point")]
    NotUncompressed,
    #[error("the recovery key must be a hybrid key or use ES256")]
    RecoveryAlgorithm,
    #[error("a signer's key must use the same algorithms as the recovery key")]
    SignerAlgorithm,
    #[error("a list of hybrid keys has no passkeys: a passkey makes one signature")]
    PasskeyAmongHybrid,
}

/// A public key in the trust anchors: a passkey, a signer or the recovery key.
#[derive(Clone, PartialEq, Eq)]
pub struct AnchorKey {
    alg: Algorithm,
    bytes: Vec<u8>,
}

impl AnchorKey {
    pub fn new(alg: Algorithm, bytes: Vec<u8>) -> Result<Self, KeyError> {
        let expected = match alg {
            Algorithm::Es256 => P256_POINT_LEN,
            Algorithm::EdDsa => ED25519_LEN,
            Algorithm::Hybrid => P384_POINT_LEN + SLH_DSA_KEY_LEN,
        };
        if bytes.len() != expected {
            return Err(KeyError::Length {
                alg,
                expected,
                actual: bytes.len(),
            });
        }
        if alg != Algorithm::EdDsa && bytes[0] != 0x04 {
            return Err(KeyError::NotUncompressed);
        }
        Ok(Self { alg, bytes })
    }

    pub fn from_b64(alg: Algorithm, s: &str) -> Result<Self, KeyError> {
        Self::new(alg, decode_b64(s)?)
    }

    pub fn alg(&self) -> Algorithm {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies the signature of a WebAuthn assertion: ES256 is ASN.1 DER, EdDSA is 64 bytes.
    pub(crate) fn verify_webauthn(&self, message: &[u8], signature: &[u8]) -> bool {
        let alg: &dyn VerificationAlgorithm = match self.alg {
            Algorithm::Es256 => &ECDSA_P256_SHA256_ASN1,
            Algorithm::EdDsa => &ED25519,
            // No authenticator makes both signatures
            Algorithm::Hybrid => return false,
        };
        UnparsedPublicKey::new(alg, &self.bytes)
            .verify(message, signature)
            .is_ok()
    }

    /// Verifies a recovery key's or a signer's signature of a signed payload (design/auth.md
    /// section 10.5). Which algorithms it needs is decided by this key, never by the signature.
    pub(crate) fn verify_payload(&self, payload: &[u8], signature: &[u8]) -> bool {
        match self.alg {
            Algorithm::Es256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.bytes)
                .verify(payload, signature)
                .is_ok(),
            Algorithm::EdDsa => false,
            Algorithm::Hybrid => {
                let (p384, slh_dsa) = self.bytes.split_at(P384_POINT_LEN);
                verify_both(
                    &ECDSA_P384_SHA384_FIXED,
                    p384,
                    slh_dsa,
                    PAYLOAD_CONTEXT,
                    payload,
                    signature,
                )
            }
        }
    }
}

/// What the classical half of a hybrid key signs: the context, a zero byte and the message.
/// SLH-DSA has the context in its own definition (FIPS 205 section 10.2).
pub(crate) fn in_context(context: &[u8], message: &[u8]) -> Vec<u8> {
    [context, &[0], message].concat()
}

/// Verifies a signature of a hybrid key: the classical signature followed by the SLH-DSA one, and
/// both have to hold (ADR 0040 decision 1).
fn verify_both(
    classical: &'static dyn VerificationAlgorithm,
    classical_key: &[u8],
    slh_dsa_key: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Some((first, second)) = signature.split_last_chunk::<SLH_DSA_SIGNATURE_LEN>() else {
        return false;
    };
    // The classical one first, as it is the cheap one; ring checks its length
    UnparsedPublicKey::new(classical, classical_key)
        .verify(&in_context(context, message), first)
        .is_ok()
        && verify_slh_dsa(slh_dsa_key, context, message, second)
}

/// Verifies an SLH-DSA-SHA2-128s signature.
pub(crate) fn verify_slh_dsa(key: &[u8], context: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(key) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, context, &signature)
        .is_ok()
}

impl fmt::Debug for AnchorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnchorKey({:?}, {})", self.alg, encode_b64(&self.bytes))
    }
}

/// Enrollment public key: Ed25519 and SLH-DSA-SHA2-128s keys derived from one secret, or an Ed25519
/// key alone on a site with keys of the earlier kind (design/auth.md section 10.5). Its text is the
/// base64url of the keys one after the other.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnrollmentPublicKey {
    ed25519: [u8; ED25519_LEN],
    slh_dsa: Option<[u8; SLH_DSA_KEY_LEN]>,
}

impl EnrollmentPublicKey {
    pub const fn earlier(ed25519: [u8; ED25519_LEN]) -> Self {
        Self {
            ed25519,
            slh_dsa: None,
        }
    }

    pub const fn hybrid(ed25519: [u8; ED25519_LEN], slh_dsa: [u8; SLH_DSA_KEY_LEN]) -> Self {
        Self {
            ed25519,
            slh_dsa: Some(slh_dsa),
        }
    }

    pub fn kind(&self) -> KeyKind {
        match self.slh_dsa {
            None => KeyKind::Earlier,
            Some(_) => KeyKind::Hybrid,
        }
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match &self.slh_dsa {
            None => UnparsedPublicKey::new(&ED25519, &self.ed25519)
                .verify(message, signature)
                .is_ok(),
            Some(slh_dsa) => verify_both(
                &ED25519,
                &self.ed25519,
                slh_dsa,
                PROOF_CONTEXT,
                message,
                signature,
            ),
        }
    }
}

impl fmt::Display for EnrollmentPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let slh_dsa = self.slh_dsa.as_ref().map_or(&[][..], |key| key);
        f.write_str(&encode_b64(&[&self.ed25519, slh_dsa].concat()))
    }
}

impl std::str::FromStr for EnrollmentPublicKey {
    type Err = EncodingError;

    fn from_str(s: &str) -> Result<Self, EncodingError> {
        let bytes = decode_b64(s)?;
        let hybrid = EncodingError::Length {
            expected: ED25519_LEN + SLH_DSA_KEY_LEN,
            actual: bytes.len(),
        };
        let (ed25519, slh_dsa) = bytes.split_first_chunk().ok_or(hybrid.clone())?;
        if slh_dsa.is_empty() {
            return Ok(Self::earlier(*ed25519));
        }
        let slh_dsa = slh_dsa.try_into().map_err(|_| hybrid)?;
        Ok(Self::hybrid(*ed25519, slh_dsa))
    }
}

/// X25519 public key: a mesh public key (WireGuard) or a node identity public key (Noise).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct X25519PublicKey([u8; 32]);

impl X25519PublicKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for X25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_b64(&self.0))
    }
}

impl std::str::FromStr for X25519PublicKey {
    type Err = EncodingError;

    fn from_str(s: &str) -> Result<Self, EncodingError> {
        decode_b64_fixed(s).map(Self)
    }
}

/// The form of a public key in documents and logs is its text.
macro_rules! text_key_impls {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

text_key_impls!(EnrollmentPublicKey);
text_key_impls!(X25519PublicKey);
