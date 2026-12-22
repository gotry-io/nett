//! Encryption of the Hub's backups (design/hub.md section 8.2, ADR 0040): a backup is sealed to the
//! site's backup public key with an ephemeral X25519 key agreement and an ML-KEM-768 encapsulation
//! together, HKDF-SHA256 and ChaCha20-Poly1305. The Hub holds only the public key, so it can make
//! backups but not read them; the private key stays in the site directory.
//!
//! Format: `NETTBAK2 | ephemeral public key (32) | ML-KEM ciphertext (1088) | nonce (12) |
//! ciphertext and tag`. A site whose key is of the earlier kind, X25519 alone, gets and opens
//! `NETTBAK1`, which has no ML-KEM ciphertext, until it replaces the key.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nett_core::kem;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom as _, SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub use crate::MAX_BACKUP_BYTES as MAX_BACKUP;
use crate::encoding::{decode_b64, encode_b64};

const MAGIC_LEN: usize = 8;
const NONCE_LEN: usize = 12;
const X25519_LEN: usize = 32;

/// What differs between the two kinds of backup.
struct Format {
    magic: &'static [u8; MAGIC_LEN],
    /// HKDF's info for the key the backup is encrypted with.
    info: &'static [u8],
    /// The ML-KEM ciphertext's bytes, none in the earlier kind.
    ml_kem: usize,
}

const X25519_ALONE: Format = Format {
    magic: b"NETTBAK1",
    info: b"nett hub backup v1",
    ml_kem: 0,
};
const HYBRID: Format = Format {
    magic: b"NETTBAK2",
    info: b"nett hub backup v2",
    ml_kem: kem::CIPHERTEXT_LEN,
};

impl Format {
    /// The bytes before the nonce, which are authenticated with the backup.
    fn exchange(&self) -> usize {
        MAGIC_LEN + X25519_LEN + self.ml_kem
    }

    fn overhead(&self) -> usize {
        self.exchange() + NONCE_LEN + CHACHA20_POLY1305.tag_len()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("the system random number generator failed")]
    Random,
    #[error("the backup is larger than {MAX_BACKUP} bytes")]
    TooLarge,
    #[error("this is not a nett Hub backup")]
    Format,
    #[error(
        "the backup does not open with this key: it was sealed to another site's key or to one \
         replaced since, or the file is damaged"
    )]
    Open,
    #[error("a backup key is one line starting with `nett-backup2-` or `nett-backup-`")]
    KeyLine,
    #[error("not a backup public key")]
    PublicKey,
}

/// The kinds of backup key, by the start of the line that holds one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The 32 bytes are the X25519 private key.
    X25519Alone,
    /// X25519 and ML-KEM-768 private keys are derived from the 32 bytes.
    Hybrid,
}

impl Kind {
    const ALL: [Self; 2] = [Self::Hybrid, Self::X25519Alone];

    fn prefix(self) -> &'static str {
        match self {
            Self::X25519Alone => "nett-backup-",
            Self::Hybrid => "nett-backup2-",
        }
    }
}

/// The site's backup public key, which the Hub seals to: base64url, as every key in the site state,
/// of the X25519 key, followed by the ML-KEM-768 encapsulation key unless it is of the earlier kind.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupPublicKey {
    x25519: [u8; X25519_LEN],
    ml_kem: Option<Box<[u8; kem::ENCAPSULATION_KEY_LEN]>>,
}

impl BackupPublicKey {
    /// Whether breaking X25519 alone is not enough to open what is sealed to it.
    pub fn is_post_quantum(&self) -> bool {
        self.ml_kem.is_some()
    }

    fn format(&self) -> &'static Format {
        if self.is_post_quantum() {
            &HYBRID
        } else {
            &X25519_ALONE
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.x25519.to_vec();
        if let Some(ml_kem) = &self.ml_kem {
            bytes.extend_from_slice(&ml_kem[..]);
        }
        bytes
    }
}

impl std::fmt::Display for BackupPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&encode_b64(&self.to_bytes()))
    }
}

impl std::fmt::Debug for BackupPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BackupPublicKey({self})")
    }
}

impl std::str::FromStr for BackupPublicKey {
    type Err = BackupError;

    fn from_str(text: &str) -> Result<Self, BackupError> {
        let bytes = decode_b64(text).map_err(|_| BackupError::PublicKey)?;
        let (x25519, ml_kem) = bytes
            .split_first_chunk::<X25519_LEN>()
            .ok_or(BackupError::PublicKey)?;
        let ml_kem = if ml_kem.is_empty() {
            None
        } else {
            let key: Box<[u8; kem::ENCAPSULATION_KEY_LEN]> = ml_kem
                .to_vec()
                .into_boxed_slice()
                .try_into()
                .map_err(|_| BackupError::PublicKey)?;
            // One that ML-KEM refuses would fail every backup later
            if !kem::is_encapsulation_key(&key) {
                return Err(BackupError::PublicKey);
            }
            Some(key)
        };
        Ok(Self {
            x25519: *x25519,
            ml_kem,
        })
    }
}

impl serde::Serialize for BackupPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for BackupPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// The site's backup private key. `Debug` does not print it (hard rule 10).
pub struct BackupKey {
    kind: Kind,
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(<redacted>)")
    }
}

impl BackupKey {
    pub fn generate() -> Result<Self, BackupError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut secret[..])
            .map_err(|_| BackupError::Random)?;
        Ok(Self {
            kind: Kind::Hybrid,
            secret,
        })
    }

    /// The private keys, and the public key they belong to.
    fn keys(&self) -> (StaticSecret, Option<kem::DecapsulationKey>, BackupPublicKey) {
        let (x25519, ml_kem) = match self.kind {
            Kind::X25519Alone => (StaticSecret::from(*self.secret), None),
            Kind::Hybrid => {
                let mut x25519 = Zeroizing::new([0u8; 32]);
                derive(&self.secret[..], b"x25519", &mut x25519[..]);
                let mut seed = Zeroizing::new([0u8; 64]);
                derive(&self.secret[..], b"ml-kem-768", &mut seed[..]);
                (StaticSecret::from(*x25519), Some(kem::from_seed(seed)))
            }
        };
        let (ml_kem, encapsulation) = match ml_kem {
            Some((private, public)) => (Some(private), Some(Box::new(public))),
            None => (None, None),
        };
        let public = BackupPublicKey {
            x25519: PublicKey::from(&x25519).to_bytes(),
            ml_kem: encapsulation,
        };
        (x25519, ml_kem, public)
    }

    pub fn public_key(&self) -> BackupPublicKey {
        self.keys().2
    }

    /// The one line kept in the site directory and written down offline: `nett-backup2-` and the
    /// key in base64url.
    pub fn to_line(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}{}",
            self.kind.prefix(),
            URL_SAFE_NO_PAD.encode(&self.secret[..])
        ))
    }

    /// Reads the line back; surrounding whitespace is ignored.
    pub fn from_line(line: &str) -> Result<Self, BackupError> {
        let (kind, encoded) = Kind::ALL
            .into_iter()
            .find_map(|kind| Some((kind, line.trim().strip_prefix(kind.prefix())?)))
            .ok_or(BackupError::KeyLine)?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| BackupError::KeyLine)?,
        );
        let secret: [u8; 32] = bytes[..].try_into().map_err(|_| BackupError::KeyLine)?;
        Ok(Self {
            kind,
            secret: Zeroizing::new(secret),
        })
    }
}

/// The length HKDF is to fill.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// Fills `out` with the private key for `algorithm` that a backup key's 32 bytes stand for.
fn derive(secret: &[u8], algorithm: &[u8], out: &mut [u8]) {
    hkdf::Salt::new(hkdf::HKDF_SHA256, b"nett hub backup key v2")
        .extract(secret)
        .expand(&[algorithm], Length(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output of at most 64 bytes");
}

/// The key a backup is encrypted with. `exchange` is everything public in the exchange, both
/// ephemeral keys and the recipient's; as HKDF's salt, HMAC hashes it.
fn aead_key(format: &Format, secrets: &[u8], exchange: &[&[u8]]) -> LessSafeKey {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &exchange.concat())
        .extract(secrets)
        .expand(&[format.info], &CHACHA20_POLY1305)
        .and_then(|okm| okm.fill(&mut key[..]))
        .expect("HKDF output of 32 bytes for ChaCha20-Poly1305");
    LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &key[..]).expect("a 32-byte ChaCha20-Poly1305 key"),
    )
}

/// Seals `plaintext` to the backup public key.
pub fn seal(recipient: &BackupPublicKey, plaintext: &[u8]) -> Result<Vec<u8>, BackupError> {
    let format = recipient.format();
    if plaintext.len() + format.overhead() > MAX_BACKUP {
        return Err(BackupError::TooLarge);
    }
    let rng = SystemRandom::new();
    let mut secret = Zeroizing::new([0u8; 32]);
    rng.fill(&mut secret[..]).map_err(|_| BackupError::Random)?;
    let ephemeral = StaticSecret::from(*secret);
    let shared = ephemeral.diffie_hellman(&PublicKey::from(recipient.x25519));
    let mut secrets = Zeroizing::new(Vec::with_capacity(X25519_LEN + kem::SECRET_LEN));
    secrets.extend_from_slice(shared.as_bytes());

    let mut out = Vec::with_capacity(plaintext.len() + format.overhead());
    out.extend_from_slice(format.magic);
    out.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
    if let Some(ml_kem) = &recipient.ml_kem {
        let (ciphertext, secret) = kem::encapsulate(ml_kem).map_err(|e| match e {
            kem::KemError::Random => BackupError::Random,
            kem::KemError::Key => BackupError::PublicKey,
        })?;
        out.extend_from_slice(&ciphertext);
        secrets.extend_from_slice(&secret[..]);
    }
    let key = aead_key(
        format,
        &secrets,
        &[&out[MAGIC_LEN..], &recipient.to_bytes()],
    );
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut nonce).map_err(|_| BackupError::Random)?;
    let mut body = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&out[..]),
        &mut body,
    )
    .map_err(|_| BackupError::Format)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed backup with the backup private key.
pub fn open(key: &BackupKey, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if sealed.len() > MAX_BACKUP {
        return Err(BackupError::TooLarge);
    }
    let format = [&HYBRID, &X25519_ALONE]
        .into_iter()
        .find(|f| sealed.starts_with(f.magic) && sealed.len() >= f.overhead())
        .ok_or(BackupError::Format)?;
    let (x25519, ml_kem, public) = key.keys();
    if public.format().magic != format.magic {
        return Err(BackupError::Open);
    }
    let (exchange, rest) = sealed.split_at(format.exchange());
    let (nonce, body) = rest
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(BackupError::Format)?;
    let (ephemeral, ciphertext) = exchange[MAGIC_LEN..]
        .split_first_chunk::<X25519_LEN>()
        .ok_or(BackupError::Format)?;
    let mut secrets = Zeroizing::new(Vec::with_capacity(X25519_LEN + kem::SECRET_LEN));
    secrets.extend_from_slice(
        x25519
            .diffie_hellman(&PublicKey::from(*ephemeral))
            .as_bytes(),
    );
    if let Some(ml_kem) = ml_kem {
        let ciphertext = ciphertext.try_into().map_err(|_| BackupError::Format)?;
        secrets.extend_from_slice(&ml_kem.decapsulate(ciphertext)[..]);
    }
    let aead = aead_key(
        format,
        &secrets,
        &[&exchange[MAGIC_LEN..], &public.to_bytes()],
    );
    let mut body = Zeroizing::new(body.to_vec());
    let len = aead
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(exchange),
            &mut body,
        )
        .map_err(|_| BackupError::Open)?
        .len();
    body.truncate(len);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key of the kind before ADR 0040, and `database and identity` sealed to it by nett-hub
    /// 0.18.0.
    const EARLIER_KEY: &str = "nett-backup-BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    const EARLIER_BACKUP: &str = "TkVUVEJBSzH/m/XqNKMhDkhl0Jou+9Q2tWPHjtDSiiWNdC0K+tCfC2v8+cS6Oj3YQeSEJ7PQ4/KnLEpSMFEKIJOti+VRBa8gNDmfruGgfza7rj8LQVSjFL4=";

    fn earlier() -> BackupKey {
        BackupKey::from_line(EARLIER_KEY).expect("key")
    }

    #[test]
    fn a_backup_opens_only_with_its_key() {
        for key in [BackupKey::generate().expect("key"), earlier()] {
            let sealed = seal(&key.public_key(), b"database and identity").expect("sealed");
            assert_eq!(
                &open(&key, &sealed).expect("opened")[..],
                b"database and identity"
            );
            for other in [
                BackupKey::generate().expect("key"),
                BackupKey {
                    kind: Kind::X25519Alone,
                    secret: Zeroizing::new([9; 32]),
                },
            ] {
                assert!(matches!(open(&other, &sealed), Err(BackupError::Open)));
            }
            // Every part of the file counts: the ephemeral keys, the nonce, the content and its tag
            for at in [
                MAGIC_LEN,
                key.public_key().format().exchange() - 1,
                key.public_key().format().exchange(),
                sealed.len() - 1,
            ] {
                let mut damaged = sealed.clone();
                damaged[at] ^= 1;
                assert!(
                    matches!(open(&key, &damaged), Err(BackupError::Open)),
                    "byte {at}"
                );
            }
            assert!(matches!(
                open(&key, &sealed[..key.public_key().format().overhead() - 1]),
                Err(BackupError::Format)
            ));
            // Two backups of the same content differ: fresh ephemeral keys each time
            assert_ne!(
                sealed,
                seal(&key.public_key(), b"database and identity").expect("sealed")
            );
        }
        assert!(matches!(
            open(&earlier(), b"NETTBAK0"),
            Err(BackupError::Format)
        ));
    }

    /// Breaking one of the two exchanges is not enough: with the X25519 secret alone, or the
    /// ML-KEM secret alone, the key of the backup is another one.
    #[test]
    fn both_secrets_make_the_key() {
        let key = BackupKey::generate().expect("key");
        let sealed = seal(&key.public_key(), b"database").expect("sealed");
        let (exchange, rest) = sealed.split_at(HYBRID.exchange());
        let (nonce, body) = rest.split_first_chunk::<NONCE_LEN>().expect("nonce");
        let (ephemeral, ciphertext) = exchange[MAGIC_LEN..]
            .split_first_chunk::<X25519_LEN>()
            .expect("ephemeral");
        let (x25519, ml_kem, public) = key.keys();
        let shared = x25519.diffie_hellman(&PublicKey::from(*ephemeral));
        let secret = ml_kem
            .expect("hybrid")
            .decapsulate(ciphertext.try_into().expect("ciphertext"));
        let opens = |secrets: &[&[u8]]| {
            aead_key(
                &HYBRID,
                &secrets.concat(),
                &[&exchange[MAGIC_LEN..], &public.to_bytes()],
            )
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(exchange),
                &mut body.to_vec(),
            )
            .is_ok()
        };
        let zero = [0u8; 32];
        assert!(opens(&[shared.as_bytes(), &secret[..]]));
        for wrong in [
            [&shared.as_bytes()[..], &zero],
            [&zero, &secret[..]],
            [&shared.as_bytes()[..], &[]],
            [&[], &secret[..]],
        ] {
            assert!(!opens(&wrong));
        }
    }

    #[test]
    fn a_backup_of_an_earlier_release_still_opens() {
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(EARLIER_BACKUP)
            .expect("base64");
        assert_eq!(
            &open(&earlier(), &sealed).expect("opened")[..],
            b"database and identity"
        );
        assert!(!earlier().public_key().is_post_quantum());
        assert!(
            BackupKey::generate()
                .expect("key")
                .public_key()
                .is_post_quantum()
        );
    }

    #[test]
    fn the_key_line_round_trips_and_is_not_printed() {
        let key = BackupKey::generate().expect("key");
        let line = key.to_line();
        assert!(line.starts_with("nett-backup2-"));
        let back = BackupKey::from_line(&format!("  {}\n", *line)).expect("parsed");
        assert_eq!(back.public_key(), key.public_key());
        assert_eq!(*earlier().to_line(), EARLIER_KEY);
        for bad in ["nett-recovery-abc", "nett-backup2-", "nett-backup-abc", ""] {
            assert!(BackupKey::from_line(bad).is_err(), "{bad}");
        }
        assert_eq!(format!("{key:?}"), "BackupKey(<redacted>)");
    }

    /// The public key travels in the site state: both kinds, and nothing else.
    #[test]
    fn the_public_key_round_trips_in_the_site_state() {
        for key in [BackupKey::generate().expect("key"), earlier()] {
            let public = key.public_key();
            let json = serde_json::to_string(&public).expect("json");
            assert_eq!(
                serde_json::from_str::<BackupPublicKey>(&json).expect("parsed"),
                public
            );
        }
        // The earlier kind as releases before ADR 0040 write it, an X25519 key like any other
        assert_eq!(
            earlier().public_key().to_string(),
            crate::keys::X25519PublicKey::from_bytes(earlier().public_key().x25519).to_string()
        );
        for len in [0, 31, 33, 32 + kem::ENCAPSULATION_KEY_LEN - 1] {
            let text = encode_b64(&vec![1u8; len]);
            assert!(text.parse::<BackupPublicKey>().is_err(), "{len} bytes");
        }
        // Of the right length, and no ML-KEM key: its coefficients are above the modulus
        let text = encode_b64(&vec![0xffu8; 32 + kem::ENCAPSULATION_KEY_LEN]);
        assert!(text.parse::<BackupPublicKey>().is_err());
    }
}
