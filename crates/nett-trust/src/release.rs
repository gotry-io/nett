//! Release signatures and the release manifest (ADR 0020, design/release.md section 7).
//!
//! Release programs carry two minisign signatures by the project's release keys, Ed25519 and
//! SLH-DSA-SHA2-128s, and both must hold (ADR 0040). Nodes trust only these keys for upgrades:
//! neither the Hub nor the download location decides what gets installed. The keys are a build
//! parameter: `NETT_RELEASE_PUBLIC_KEYS` at build time replaces the project's keys in `keys/`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use slh_dsa::Sha2_128s;

use crate::encoding::Sha256Digest;

/// The release public keys built into this program: the project's primary and backup keys of both
/// kinds, or the keys given in `NETT_RELEASE_PUBLIC_KEYS` when it was built.
const BUILT_IN: &str = match option_env!("NETT_RELEASE_PUBLIC_KEYS") {
    Some(keys) => keys,
    None => concat!(
        include_str!("../../../keys/nett-release-primary.pub"),
        "\n",
        include_str!("../../../keys/nett-release-backup.pub"),
        "\n",
        include_str!("../../../keys/nett-release-primary-slh-dsa.pub"),
        "\n",
        include_str!("../../../keys/nett-release-backup-slh-dsa.pub"),
    ),
};

/// Largest release manifest accepted.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Largest program downloaded for an upgrade (a release program is about 5 MB).
pub const MAX_PROGRAM_BYTES: usize = 16 * 1024 * 1024;
/// Largest `.minisig2` accepted (one with nett's comments is about 11 KB).
pub const MAX_MINISIG2_BYTES: usize = 16 * 1024;
/// The bytes of an SLH-DSA-SHA2-128s signature (FIPS 205 table 2).
const SLH_DSA_SIGNATURE_LEN: usize = 7856;
/// The FIPS 205 context minisign signs with.
pub(crate) const MINISIGN_CONTEXT: &[u8] = b"minisign";

/// The two kinds of release signature; a program needs one of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    Ed25519,
    SlhDsa,
}

impl fmt::Display for SignatureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ed25519 => "Ed25519",
            Self::SlhDsa => "SLH-DSA",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("release key: {0}")]
    Key(String),
    #[error("the {kind} release signature cannot be read: {reason}")]
    Signature { kind: SignatureKind, reason: String },
    #[error("the {kind} release signature is from key {key}, which this build does not trust")]
    UnknownKey { kind: SignatureKind, key: String },
    #[error("the {0} release signature does not match the program")]
    BadSignature(SignatureKind),
    #[error("the comment of the {kind} release signature is `{found}`, expected `{expected}`")]
    Comment {
        kind: SignatureKind,
        found: String,
        expected: String,
    },
    #[error("the program's SHA-256 does not match the release manifest")]
    Digest,
    #[error("release manifest: {0}")]
    Manifest(String),
    #[error("`{0}` is not a release version such as 0.2.0")]
    Version(String),
}

/// A release version: `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl FromStr for Version {
    type Err = ReleaseError;

    fn from_str(s: &str) -> Result<Self, ReleaseError> {
        let bad = || ReleaseError::Version(s.to_owned());
        let mut parts = s.split('.');
        let mut next = || -> Result<u64, ReleaseError> {
            let part = parts.next().ok_or_else(bad)?;
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || part.len() > 9 {
                return Err(bad());
            }
            part.parse().map_err(|_| bad())
        };
        let version = Self {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Serialize for Version {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// One minisign public key; both kinds have an ID of 8 bytes and a key of 32.
#[derive(Clone, PartialEq, Eq)]
struct ReleaseKey {
    id: [u8; 8],
    key: [u8; 32],
}

/// The release public keys a node trusts, at least one of each kind.
#[derive(Clone)]
pub struct ReleaseKeys {
    ed25519: Vec<ReleaseKey>,
    slh_dsa: Vec<ReleaseKey>,
}

impl fmt::Debug for ReleaseKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids =
            |keys: &[ReleaseKey]| -> Vec<String> { keys.iter().map(|k| key_id(&k.id)).collect() };
        f.debug_struct("ReleaseKeys")
            .field("ed25519", &ids(&self.ed25519))
            .field("slh_dsa", &ids(&self.slh_dsa))
            .finish()
    }
}

/// The signatures of one program, as minisign writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signatures {
    /// The `.minisig` text, Ed25519.
    pub minisig: String,
    /// The `.minisig2` text, SLH-DSA-SHA2-128s.
    pub minisig2: String,
}

/// A key ID as minisign prints it.
fn key_id(id: &[u8; 8]) -> String {
    id.iter().rev().map(|b| format!("{b:02X}")).collect()
}

impl ReleaseKeys {
    /// The keys built into this program.
    pub fn built_in() -> Result<Self, ReleaseError> {
        Self::parse(BUILT_IN)
    }

    /// Minisign public keys, one base64 line each; `untrusted comment:` lines and blank lines are
    /// skipped. Keys of one kind alone are refused: they could verify only half of what a program
    /// needs.
    pub fn parse(text: &str) -> Result<Self, ReleaseError> {
        let mut keys = Self {
            ed25519: Vec::new(),
            slh_dsa: Vec::new(),
        };
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with("untrusted comment:") {
                continue;
            }
            let bytes = STANDARD
                .decode(line)
                .map_err(|e| ReleaseError::Key(e.to_string()))?;
            let (alg, rest) = bytes
                .split_first_chunk::<2>()
                .ok_or_else(|| ReleaseError::Key("too short".into()))?;
            let of_kind = match alg {
                b"Ed" => &mut keys.ed25519,
                b"SL" => &mut keys.slh_dsa,
                _ => {
                    return Err(ReleaseError::Key(
                        "neither an Ed25519 nor an SLH-DSA public key of minisign".into(),
                    ));
                }
            };
            if rest.len() != 40 {
                return Err(ReleaseError::Key("wrong length".into()));
            }
            let (id, key) = rest.split_at(8);
            of_kind.push(ReleaseKey {
                id: id
                    .try_into()
                    .map_err(|_| ReleaseError::Key("key ID".into()))?,
                key: key
                    .try_into()
                    .map_err(|_| ReleaseError::Key("key".into()))?,
            });
        }
        for (kind, of_kind) in [
            (SignatureKind::Ed25519, &keys.ed25519),
            (SignatureKind::SlhDsa, &keys.slh_dsa),
        ] {
            if of_kind.is_empty() {
                return Err(ReleaseError::Key(format!("no {kind} public key")));
            }
        }
        Ok(keys)
    }

    /// The key a signature of `kind` names.
    fn find(&self, kind: SignatureKind, id: &[u8; 8]) -> Result<&[u8; 32], ReleaseError> {
        match kind {
            SignatureKind::Ed25519 => &self.ed25519,
            SignatureKind::SlhDsa => &self.slh_dsa,
        }
        .iter()
        .find(|k| k.id == *id)
        .map(|k| &k.key)
        .ok_or_else(|| ReleaseError::UnknownKey {
            kind,
            key: key_id(id),
        })
    }

    /// Verifies what a `.minisig` says without the data, and returns it with its key: the key is
    /// known and signed the trusted comment.
    fn verify_comment(
        &self,
        minisig: &str,
    ) -> Result<(Minisig, UnparsedPublicKey<[u8; 32]>), ReleaseError> {
        const KIND: SignatureKind = SignatureKind::Ed25519;
        let sig = Minisig::parse(minisig)?;
        let public = UnparsedPublicKey::new(&ED25519, *self.find(KIND, &sig.key_id)?);
        let mut global = sig.signature.to_vec();
        global.extend_from_slice(sig.trusted_comment.as_bytes());
        public
            .verify(&global, &sig.global_signature)
            .map_err(|_| ReleaseError::BadSignature(KIND))?;
        Ok((sig, public))
    }

    /// Verifies a `.minisig` over data with `digests` and returns its trusted comment. Signatures
    /// are in the prehashed form minisign writes by default, so a program can be verified from
    /// digests computed while it arrives.
    fn verify_ed25519(&self, digests: &Digests, minisig: &str) -> Result<String, ReleaseError> {
        let (sig, public) = self.verify_comment(minisig)?;
        public
            .verify(&digests.blake2b, &sig.signature)
            .map_err(|_| ReleaseError::BadSignature(SignatureKind::Ed25519))?;
        Ok(sig.trusted_comment)
    }

    /// Verifies a `.minisig2` over data with this SHA-256 and returns its trusted comment. minisign
    /// signs the SHA-256 of the data followed by the comment.
    fn verify_slh_dsa(&self, sha256: &[u8; 32], minisig2: &str) -> Result<String, ReleaseError> {
        const KIND: SignatureKind = SignatureKind::SlhDsa;
        let sig = Minisig2::parse(minisig2)?;
        let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&self.find(KIND, &sig.key_id)?[..])
            .map_err(|_| ReleaseError::Key("not an SLH-DSA-SHA2-128s public key".into()))?;
        let signature = slh_dsa::Signature::<Sha2_128s>::try_from(&sig.signature[..])
            .map_err(|_| ReleaseError::BadSignature(KIND))?;
        let mut message = sha256.to_vec();
        message.extend_from_slice(sig.trusted_comment.as_bytes());
        key.try_verify_with_context(&message, MINISIGN_CONTEXT, &signature)
            .map_err(|_| ReleaseError::BadSignature(KIND))?;
        Ok(sig.trusted_comment)
    }

    /// Verifies both signatures of a program; `check` judges the trusted comment of each.
    fn verify_both<T>(
        &self,
        digests: &Digests,
        minisig: &str,
        minisig2: &str,
        check: impl Fn(SignatureKind, String) -> Result<T, ReleaseError>,
    ) -> Result<[T; 2], ReleaseError> {
        Ok([
            check(
                SignatureKind::Ed25519,
                self.verify_ed25519(digests, minisig)?,
            )?,
            check(
                SignatureKind::SlhDsa,
                self.verify_slh_dsa(&digests.sha256, minisig2)?,
            )?,
        ])
    }
}

/// The signature and the trusted comment of a signature file; both kinds begin with the same three
/// lines.
fn signature_lines<'a>(
    kind: SignatureKind,
    lines: &mut std::str::Lines<'a>,
) -> Result<(Vec<u8>, &'a str), ReleaseError> {
    let bad = |reason: &str| ReleaseError::Signature {
        kind,
        reason: reason.to_owned(),
    };
    let (Some(untrusted), Some(sig), Some(trusted)) = (lines.next(), lines.next(), lines.next())
    else {
        return Err(bad("lines are missing"));
    };
    if !untrusted.starts_with("untrusted comment:") {
        return Err(bad("missing the untrusted comment"));
    }
    let comment = trusted
        .strip_prefix("trusted comment: ")
        .ok_or_else(|| bad("missing the trusted comment"))?;
    let sig = STANDARD
        .decode(sig.trim())
        .map_err(|e| bad(&e.to_string()))?;
    Ok((sig, comment))
}

/// A parsed `.minisig` file, in the prehashed form.
struct Minisig {
    key_id: [u8; 8],
    signature: [u8; 64],
    trusted_comment: String,
    global_signature: [u8; 64],
}

impl Minisig {
    fn parse(text: &str) -> Result<Self, ReleaseError> {
        let bad = |reason: &str| ReleaseError::Signature {
            kind: SignatureKind::Ed25519,
            reason: reason.to_owned(),
        };
        let mut lines = text.lines();
        let (sig, comment) = signature_lines(SignatureKind::Ed25519, &mut lines)?;
        let trusted_comment = comment.to_owned();
        let global = lines.next().ok_or_else(|| bad("lines are missing"))?;
        let global = STANDARD
            .decode(global.trim())
            .map_err(|e| bad(&e.to_string()))?;
        if sig.len() != 74 || global.len() != 64 {
            return Err(bad("wrong length"));
        }
        match &sig[..2] {
            b"ED" => {}
            b"Ed" => return Err(bad("not prehashed; sign with minisign 0.11 or later")),
            _ => return Err(bad("not an Ed25519 signature")),
        }
        Ok(Self {
            key_id: sig[2..10].try_into().map_err(|_| bad("key ID"))?,
            signature: sig[10..74].try_into().map_err(|_| bad("signature"))?,
            trusted_comment,
            global_signature: global
                .as_slice()
                .try_into()
                .map_err(|_| bad("global signature"))?,
        })
    }
}

/// A parsed `.minisig2` file.
struct Minisig2 {
    key_id: [u8; 8],
    signature: Vec<u8>,
    trusted_comment: String,
}

impl Minisig2 {
    fn parse(text: &str) -> Result<Self, ReleaseError> {
        let bad = |reason: &str| ReleaseError::Signature {
            kind: SignatureKind::SlhDsa,
            reason: reason.to_owned(),
        };
        if text.len() > MAX_MINISIG2_BYTES {
            return Err(bad("too large"));
        }
        let (sig, comment) = signature_lines(SignatureKind::SlhDsa, &mut text.lines())?;
        let Some((b"SL", rest)) = sig.split_first_chunk::<2>() else {
            return Err(bad("not an SLH-DSA signature"));
        };
        let Some((key_id, signature)) = rest.split_first_chunk::<8>() else {
            return Err(bad("wrong length"));
        };
        if signature.len() != SLH_DSA_SIGNATURE_LEN {
            return Err(bad("wrong length"));
        }
        Ok(Self {
            key_id: *key_id,
            signature: signature.to_vec(),
            trusted_comment: comment.to_owned(),
        })
    }
}

/// The release manifest `release.json` (design/release.md section 7): the latest version and the
/// program for each target. It is not signed: every program is checked against its release
/// signatures before it is installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub programs: BTreeMap<String, Program>,
}

/// The bare program for one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// An `https://` URL.
    pub url: String,
    /// Lowercase hex.
    pub sha256: String,
    /// The `.minisig` text.
    pub minisig: String,
}

impl Program {
    /// Where the program's SLH-DSA signature is: beside it, as minisign names it.
    pub fn minisig2_url(&self) -> String {
        format!("{}.minisig2", self.url)
    }
}

impl Manifest {
    /// Parses and checks a manifest received from the network (hard rule 13).
    pub fn parse(bytes: &[u8]) -> Result<Self, ReleaseError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ReleaseError::Manifest("too large".into()));
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|e| ReleaseError::Manifest(e.to_string()))?;
        manifest.version()?;
        for (target, program) in &manifest.programs {
            // Target names become file names on the Hub (section 7)
            if target.is_empty()
                || target.len() > 64
                || !target
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            {
                return Err(ReleaseError::Manifest(format!(
                    "{target:?} is not a target name"
                )));
            }
            if !program.url.starts_with("https://") || program.url.len() > 2048 {
                return Err(ReleaseError::Manifest(format!(
                    "{target}: the URL must be https"
                )));
            }
            if program.sha256.len() != 64
                || !program
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(ReleaseError::Manifest(format!(
                    "{target}: the SHA-256 is not 64 lowercase hex digits"
                )));
            }
            Minisig::parse(&program.minisig)?;
        }
        Ok(manifest)
    }

    pub fn version(&self) -> Result<Version, ReleaseError> {
        self.version.parse()
    }
}

/// The signed comment of a release program: it binds the version and the target, so an older
/// signed program cannot be offered as a newer one.
pub fn trusted_comment(version: Version, target: &str) -> String {
    format!("nett v{version} nett-{version}-{target}")
}

/// The version a signed comment names for `target`, when it is a release program's comment
/// ([`trusted_comment`]).
pub fn signed_version(comment: &str, target: &str) -> Option<Version> {
    let (version, name) = comment.strip_prefix("nett v")?.split_once(' ')?;
    let version: Version = version.parse().ok()?;
    (name == format!("nett-{version}-{target}")).then_some(version)
}

/// Verifies a program held without its manifest, from its digests and signatures: returns the
/// version their signed comments name for `target` (ADR 0026).
pub fn verify_signed(
    keys: &ReleaseKeys,
    target: &str,
    digests: &Digests,
    signatures: &Signatures,
) -> Result<Version, ReleaseError> {
    let [version, other] = keys.verify_both(
        digests,
        &signatures.minisig,
        &signatures.minisig2,
        |kind, comment| {
            signed_version(&comment, target).ok_or_else(|| ReleaseError::Comment {
                kind,
                expected: format!("nett v<version> nett-<version>-{target}"),
                found: comment,
            })
        },
    )?;
    if version != other {
        return Err(ReleaseError::Comment {
            kind: SignatureKind::SlhDsa,
            expected: trusted_comment(version, target),
            found: trusted_comment(other, target),
        });
    }
    Ok(version)
}

/// The release target of the Hub built for this platform: the Hub's programs are the `hub-`
/// targets of the release (design/release.md section 2).
pub fn hub_target() -> Option<String> {
    current_target()
        .filter(|t| t.ends_with("-linux-musl"))
        .map(|t| format!("hub-{t}"))
}

/// The release target this program was built for, as release archives name it.
pub fn current_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-musl"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        _ => None,
    }
}

/// The digests a program is verified by, computed as it arrives so that it is never held whole
/// (design/release.md section 7).
pub struct ProgramDigest {
    sha256: ring::digest::Context,
    blake2b: blake2::Blake2b512,
    len: u64,
}

/// What [`ProgramDigest`] computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    pub sha256: [u8; 32],
    pub blake2b: [u8; 64],
}

impl Default for ProgramDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl ProgramDigest {
    pub fn new() -> Self {
        use blake2::digest::Digest as _;
        Self {
            sha256: ring::digest::Context::new(&ring::digest::SHA256),
            blake2b: blake2::Blake2b512::new(),
            len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        use blake2::digest::Digest as _;
        self.sha256.update(data);
        self.blake2b.update(data);
        self.len += data.len() as u64;
    }

    /// The bytes seen so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn finish(self) -> Digests {
        use blake2::digest::Digest as _;
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(self.sha256.finish().as_ref());
        let mut blake2b = [0; 64];
        blake2b.copy_from_slice(&self.blake2b.finalize());
        Digests { sha256, blake2b }
    }
}

/// Checks a downloaded program for `target`, from its digests, against the manifest: SHA-256, both
/// release signatures, and the signed comment of each for this version and target. `minisig2` is
/// the `.minisig2` text, which comes with the program rather than in the manifest.
pub fn verify_program(
    keys: &ReleaseKeys,
    version: Version,
    target: &str,
    program: &Program,
    minisig2: &str,
    digests: &Digests,
) -> Result<(), ReleaseError> {
    let hex: String = digests.sha256.iter().map(|b| format!("{b:02x}")).collect();
    if hex != program.sha256 {
        return Err(ReleaseError::Digest);
    }
    keys.verify_both(digests, &program.minisig, minisig2, |kind, comment| {
        names(kind, comment, version, target)
    })
    .map(|_| ())
}

/// Checks what the manifest's own signature says before the program is fetched: its key is one of
/// the release keys and signed the comment for this version and target. Every source delivers the
/// program this signature belongs to, so one that fails here holds nowhere.
pub fn verify_minisig_ahead(
    keys: &ReleaseKeys,
    version: Version,
    target: &str,
    program: &Program,
) -> Result<(), ReleaseError> {
    let (sig, _) = keys.verify_comment(&program.minisig)?;
    names(SignatureKind::Ed25519, sig.trusted_comment, version, target)
}

/// Checks the SLH-DSA signature of a program before it is fetched, by the SHA-256 the manifest
/// names: with one that does not hold there is nothing to fetch the program for.
pub fn verify_minisig2(
    keys: &ReleaseKeys,
    version: Version,
    target: &str,
    program: &Program,
    minisig2: &str,
) -> Result<(), ReleaseError> {
    let sha256: Sha256Digest = format!("sha256:{}", program.sha256)
        .parse()
        .map_err(|_| ReleaseError::Digest)?;
    let comment = keys.verify_slh_dsa(&sha256.0, minisig2)?;
    names(SignatureKind::SlhDsa, comment, version, target)
}

/// Whether a signed comment is the one for this version and target.
fn names(
    kind: SignatureKind,
    comment: String,
    version: Version,
    target: &str,
) -> Result<(), ReleaseError> {
    let expected = trusted_comment(version, target);
    if comment == expected {
        return Ok(());
    }
    Err(ReleaseError::Comment {
        kind,
        found: comment,
        expected,
    })
}

impl ReleaseError {
    /// The signature that did not hold, when that is the error.
    pub fn signature(&self) -> Option<SignatureKind> {
        match self {
            Self::Signature { kind, .. }
            | Self::UnknownKey { kind, .. }
            | Self::BadSignature(kind)
            | Self::Comment { kind, .. } => Some(*kind),
            Self::Key(_) | Self::Digest | Self::Manifest(_) | Self::Version(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::ReleaseKeyPair;

    const PRIMARY: &str = include_str!("../../../keys/nett-release-primary.pub");
    const BACKUP: &str = include_str!("../../../keys/nett-release-backup.pub");
    /// SHA256SUMS of v0.1.5 and its Ed25519 signature, as published on the releases page
    const SUMS: &[u8] = include_bytes!("../tests/data/SHA256SUMS");
    const SUMS_MINISIG: &str = include_str!("../tests/data/SHA256SUMS.minisig");
    /// The same file signed by minisign 2.0.1 with an SLH-DSA key made for this test
    const SUMS_MINISIG2: &str = include_str!("../tests/data/SHA256SUMS.minisig2");
    const MINISIGN2_KEY: &str = include_str!("../tests/data/minisign2.pub");

    fn pair() -> ReleaseKeyPair {
        ReleaseKeyPair::generate().expect("keys")
    }

    fn keys(text: &str) -> ReleaseKeys {
        ReleaseKeys::parse(text).expect("keys")
    }

    fn digests(data: &[u8]) -> Digests {
        let mut digest = ProgramDigest::new();
        digest.update(data);
        digest.finish()
    }

    /// The lines of `pair` for one kind of key.
    fn line(pair: &ReleaseKeyPair, kind: SignatureKind) -> String {
        let both = pair.public_keys();
        let index = usize::from(kind == SignatureKind::SlhDsa);
        both.lines().nth(index).expect("two lines").to_owned()
    }

    #[test]
    fn the_built_in_keys_refuse_a_development_key() {
        // A build made with NETT_RELEASE_PUBLIC_KEYS trusts a development key; an official build
        // trusts only the project's keys, so what such a key signs is never installed
        let data = b"a program signed by a development key";
        let signed = pair().sign(data, "nett v99.0.0 nett");
        let built_in = ReleaseKeys::built_in().expect("built-in keys");
        assert!(matches!(
            built_in.verify_ed25519(&digests(data), &signed.minisig),
            Err(ReleaseError::UnknownKey { .. })
        ));
        assert!(matches!(
            built_in.verify_slh_dsa(&digests(data).sha256, &signed.minisig2),
            Err(ReleaseError::UnknownKey { .. })
        ));
    }

    /// Keys of one kind could verify only half of what a program needs: a build that has only
    /// those trusts nothing, instead of one signature.
    #[test]
    fn keys_of_both_kinds_are_needed() {
        let pair = pair();
        for kind in [SignatureKind::Ed25519, SignatureKind::SlhDsa] {
            assert!(matches!(
                ReleaseKeys::parse(&line(&pair, kind)),
                Err(ReleaseError::Key(_))
            ));
        }
        assert!(ReleaseKeys::parse("").is_err());
        assert!(ReleaseKeys::parse(&pair.public_keys()).is_ok());
    }

    #[test]
    fn signatures_minisign_made_verify() {
        let trusted = keys(&format!("{PRIMARY}\n{BACKUP}\n{MINISIGN2_KEY}"));
        let sums = digests(SUMS);
        let mut tampered = SUMS.to_vec();
        tampered[0] ^= 1;
        let tampered = digests(&tampered);
        let comment = "nett v0.1.5 SHA256SUMS";

        assert_eq!(
            trusted.verify_ed25519(&sums, SUMS_MINISIG).as_deref(),
            Ok(comment)
        );
        assert_eq!(
            trusted.verify_ed25519(&tampered, SUMS_MINISIG),
            Err(ReleaseError::BadSignature(SignatureKind::Ed25519))
        );
        assert_eq!(
            trusted
                .verify_slh_dsa(&sums.sha256, SUMS_MINISIG2)
                .as_deref(),
            Ok(comment)
        );
        assert_eq!(
            trusted.verify_slh_dsa(&tampered.sha256, SUMS_MINISIG2),
            Err(ReleaseError::BadSignature(SignatureKind::SlhDsa))
        );
        // the comment is signed too, with each signature
        assert_eq!(
            trusted.verify_ed25519(&sums, &SUMS_MINISIG.replace("v0.1.5", "v0.1.6")),
            Err(ReleaseError::BadSignature(SignatureKind::Ed25519))
        );
        assert_eq!(
            trusted.verify_slh_dsa(&sums.sha256, &SUMS_MINISIG2.replace("v0.1.5", "v0.1.6")),
            Err(ReleaseError::BadSignature(SignatureKind::SlhDsa))
        );

        // the backup key alone does not accept what the primary key signed
        assert!(matches!(
            keys(&format!("{BACKUP}\n{MINISIGN2_KEY}")).verify_ed25519(&sums, SUMS_MINISIG),
            Err(ReleaseError::UnknownKey { .. })
        ));
        assert!(format!("{trusted:?}").contains("16CDF76C9920EED7"));
    }

    /// A program for `target` signed as `version`, with its manifest entry.
    fn program(
        pair: &ReleaseKeyPair,
        version: Version,
        target: &str,
        bytes: &[u8],
    ) -> (Program, Signatures) {
        let signed = pair.sign_program(version, target, bytes);
        let program = Program {
            url: "https://nett.example.com/dl/nett".into(),
            sha256: digests(bytes)
                .sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            minisig: signed.minisig.clone(),
        };
        (program, signed)
    }

    const TARGET: &str = "x86_64-unknown-linux-musl";

    fn version(text: &str) -> Version {
        text.parse().expect("version")
    }

    #[test]
    fn programs_need_the_digest_both_signatures_and_the_signed_comments() {
        let pair = pair();
        let trusted = keys(&pair.public_keys());
        let new = version("0.2.0");
        let bytes = b"the new program";
        let (entry, signed) = program(&pair, new, TARGET, bytes);
        let verify = |version, target, entry: &Program, minisig2: &str, digests: &Digests| {
            verify_program(&trusted, version, target, entry, minisig2, digests)
        };
        let whole = digests(bytes);
        assert_eq!(
            verify(new, TARGET, &entry, &signed.minisig2, &whole),
            Ok(())
        );
        // digests computed part by part, as the program arrives, verify the same
        let mut parts = ProgramDigest::new();
        for part in bytes.chunks(4) {
            parts.update(part);
        }
        assert_eq!(parts.len(), bytes.len() as u64);
        assert_eq!(parts.finish(), whole);
        // another program under the same manifest entry
        assert_eq!(
            verify(new, TARGET, &entry, &signed.minisig2, &digests(b"other")),
            Err(ReleaseError::Digest)
        );
        // an older signed program offered as this version, or for another target
        assert!(matches!(
            verify(version("0.3.0"), TARGET, &entry, &signed.minisig2, &whole),
            Err(ReleaseError::Comment { .. })
        ));
        assert!(matches!(
            verify(
                new,
                "aarch64-apple-darwin",
                &entry,
                &signed.minisig2,
                &whole
            ),
            Err(ReleaseError::Comment { .. })
        ));
        assert_eq!(
            entry.minisig2_url(),
            "https://nett.example.com/dl/nett.minisig2"
        );
    }

    /// Whichever of the two algorithms is broken, the other one keeps a program out: with one
    /// signature as it should be, nothing wrong with the other is accepted.
    #[test]
    fn one_good_signature_is_not_enough() {
        let (pair, stranger) = (pair(), pair());
        let trusted = keys(&pair.public_keys());
        let new = version("0.2.0");
        let bytes = b"the new program";
        let (_, good) = program(&pair, new, TARGET, bytes);
        let (_, foreign) = program(&stranger, new, TARGET, bytes);
        let (_, older) = program(&pair, version("0.1.0"), TARGET, bytes);
        let (_, other) = program(&pair, new, TARGET, b"another program");
        for (what, bad) in [
            ("missing", None),
            ("from an unknown key", Some(&foreign)),
            ("of another version", Some(&older)),
            ("of another program", Some(&other)),
        ] {
            for kind in [SignatureKind::Ed25519, SignatureKind::SlhDsa] {
                let mut signed = good.clone();
                match kind {
                    SignatureKind::Ed25519 => {
                        signed.minisig = bad.map_or_else(String::new, |b| b.minisig.clone());
                    }
                    SignatureKind::SlhDsa => {
                        signed.minisig2 = bad.map_or_else(String::new, |b| b.minisig2.clone());
                    }
                }
                let (mut entry, _) = program(&pair, new, TARGET, bytes);
                entry.minisig = signed.minisig.clone();
                let downloaded = verify_program(
                    &trusted,
                    new,
                    TARGET,
                    &entry,
                    &signed.minisig2,
                    &digests(bytes),
                );
                assert_eq!(
                    downloaded.expect_err(what).signature(),
                    Some(kind),
                    "{kind} {what}"
                );
                // Before the program is fetched: the manifest's own signature as far as it can be,
                // which another program's passes, and the SLH-DSA one
                let ahead = verify_minisig_ahead(&trusted, new, TARGET, &entry);
                assert_eq!(
                    ahead.is_err(),
                    kind == SignatureKind::Ed25519 && what != "of another program",
                    "{kind} {what}"
                );
                let ahead = verify_minisig2(&trusted, new, TARGET, &entry, &signed.minisig2);
                assert_eq!(
                    ahead.is_err(),
                    kind == SignatureKind::SlhDsa,
                    "{kind} {what}"
                );
                // the Hub and the container, which hold a program without its manifest
                let held = verify_signed(&trusted, TARGET, &digests(bytes), &signed);
                assert!(
                    held.expect_err(what).signature().is_some(),
                    "{kind} {what}, without a manifest"
                );
            }
        }
        // a signature of one kind in place of the other
        assert!(
            trusted
                .verify_slh_dsa(&digests(bytes).sha256, &good.minisig)
                .is_err()
        );
        assert!(
            trusted
                .verify_ed25519(&digests(bytes), &good.minisig2)
                .is_err()
        );
    }

    #[test]
    fn a_signature_over_the_data_itself_is_refused() {
        // minisign's legacy form, `Ed` instead of `ED`, cannot be checked from digests
        let pair = pair();
        let signed = pair.sign(b"program", "comment");
        let mut lines: Vec<String> = signed.minisig.lines().map(str::to_owned).collect();
        let mut sig = STANDARD.decode(&lines[1]).expect("base64");
        sig[1] = b'd';
        lines[1] = STANDARD.encode(sig);
        assert!(matches!(
            keys(&pair.public_keys()).verify_ed25519(&digests(b"program"), &lines.join("\n")),
            Err(ReleaseError::Signature { .. })
        ));
    }

    /// What arrives as a signature is untrusted: damaged ones are errors, and an endless one is not
    /// read.
    #[test]
    fn damaged_signature_files_are_errors() {
        let good = SUMS_MINISIG2;
        let lines: Vec<&str> = good.lines().collect();
        let short = STANDARD.encode(&STANDARD.decode(lines[1]).expect("base64")[..7000]);
        for text in [
            String::new(),
            lines[..2].join("\n"),
            good.replace("trusted comment: ", "comment: "),
            good.replace(lines[1], "not base64!"),
            good.replace(lines[1], &short),
            good.replace(lines[1], "U0w="),
            format!("{good}{}", "x".repeat(MAX_MINISIG2_BYTES)),
        ] {
            assert!(matches!(
                Minisig2::parse(&text),
                Err(ReleaseError::Signature { .. })
            ));
        }
    }

    #[test]
    fn manifests_and_versions_from_the_network_are_checked() {
        let minisig = pair().sign(b"p", "c").minisig;
        let good = |url: &str, sha256: &str| {
            serde_json::json!({
                "version": "0.2.0",
                "programs": { "x86_64-unknown-linux-musl": {
                    "url": url, "sha256": sha256, "minisig": minisig
                }}
            })
            .to_string()
        };
        let digest = "ab".repeat(32);
        let manifest = Manifest::parse(good("https://nett.example.com/p", &digest).as_bytes())
            .expect("manifest");
        assert_eq!(manifest.version().expect("v").to_string(), "0.2.0");
        assert!(Manifest::parse(good("http://nett.example.com/p", &digest).as_bytes()).is_err());
        assert!(Manifest::parse(good("file:///etc/passwd", &digest).as_bytes()).is_err());
        assert!(Manifest::parse(good("https://x/p", &"AB".repeat(32)).as_bytes()).is_err());
        assert!(Manifest::parse(&vec![b' '; MAX_MANIFEST_BYTES + 1]).is_err());
        assert!(Manifest::parse(br#"{"version":"0.2","programs":{}}"#).is_err());
        // a target name that is not one cannot name a file on the Hub
        for target in ["../../etc/x", "", "X86", "a/b"] {
            let renamed = good("https://nett.example.com/p", &digest)
                .replace("x86_64-unknown-linux-musl", target);
            assert!(Manifest::parse(renamed.as_bytes()).is_err(), "{target}");
        }

        let v = |s: &str| s.parse::<Version>();
        assert!(v("0.10.0").expect("v") > v("0.9.9").expect("v"));
        assert!(v("1.0.0").expect("v") > v("0.99.99").expect("v"));
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "v1.2.3",
            "1.2.3-rc1",
            "+1.2.3",
            "1..2",
        ] {
            assert!(v(bad).is_err(), "{bad}");
        }
        assert!(current_target().is_some(), "built for a release target");
    }

    /// A program held without its manifest (the Hub's and the container's, ADR 0026) is known by
    /// its signed comment alone: it names the version, and only for the right target.
    #[test]
    fn the_signed_comment_names_the_version_for_one_target() {
        let target = "hub-x86_64-unknown-linux-musl";
        let version: Version = "0.5.1".parse().expect("version");
        assert_eq!(
            signed_version(&trusted_comment(version, target), target),
            Some(version)
        );
        for other in [
            trusted_comment(version, "x86_64-unknown-linux-musl"),
            "nett v0.5.1 nett-0.5.2-hub-x86_64-unknown-linux-musl".to_owned(),
            "nett v0.5 nett-0.5-hub-x86_64-unknown-linux-musl".to_owned(),
            "nett 0.5.1 nett-0.5.1-hub-x86_64-unknown-linux-musl".to_owned(),
            String::new(),
        ] {
            assert_eq!(signed_version(&other, target), None, "{other}");
        }

        let pair = pair();
        let trusted = keys(&pair.public_keys());
        let program = b"program";
        let signed = pair.sign_program(version, target, program);
        let whole = digests(program);
        assert_eq!(
            verify_signed(&trusted, target, &whole, &signed),
            Ok(version)
        );
        assert!(matches!(
            verify_signed(&trusted, "hub-aarch64-unknown-linux-musl", &whole, &signed),
            Err(ReleaseError::Comment { .. })
        ));
        assert_eq!(
            verify_signed(&trusted, target, &digests(b"programs"), &signed),
            Err(ReleaseError::BadSignature(SignatureKind::Ed25519))
        );
    }
}
