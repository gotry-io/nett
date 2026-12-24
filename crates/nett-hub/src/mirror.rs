//! The Hub's copy of the programs of the current release (design/release.md section 7, ADR 0025),
//! which nodes fetch over their session. The Hub verifies each program the way nodes do and serves
//! only what holds; nodes verify again before installing, so the copy can withhold an upgrade but
//! cannot change what is installed.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use nett_node::fetch::{FetchError, ProgramFile};
use nett_trust::release::{
    Digests, MAX_MINISIG2_BYTES, MAX_PROGRAM_BYTES, Manifest, Program, ProgramDigest, ReleaseError,
    ReleaseKeys, SignatureKind, Version, verify_minisig_ahead, verify_minisig2, verify_program,
};

/// The directory under the Hub's data directory.
pub const DIR: &str = "releases";
/// Bytes read at a time when checking a program already on disk.
const READ_CHUNK: usize = 64 * 1024;

/// A verified program the Hub serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub path: PathBuf,
    pub size: u64,
    /// Its verified SLH-DSA signature, sent to nodes with it.
    pub minisig2: Arc<str>,
    /// The manifest's SHA-256 it was verified against.
    sha256: String,
}

/// The programs held for one version.
#[derive(Debug, Default)]
struct Current {
    version: Option<Version>,
    programs: HashMap<String, Held>,
    /// Programs one of whose signatures does not hold for the Hub's keys, by target. With the
    /// SHA-256 when it is the manifest's own signature, which holds for these bytes nowhere; the
    /// other lies beside the program and is fetched again with the next manifest.
    refused: HashMap<String, Option<String>>,
}

/// Why a program is not held.
enum NotHeld {
    /// Not fetched, or the bytes differ from the manifest: fetched again later.
    Unavailable(String),
    /// A signature of the program the manifest names does not hold.
    Refused { kind: SignatureKind, reason: String },
}

pub struct Mirror {
    dir: PathBuf,
    keys: ReleaseKeys,
    current: Mutex<Arc<Current>>,
}

impl Mirror {
    /// A mirror in `releases/` under the data directory, trusting `keys`.
    pub fn new(data: &Path, keys: ReleaseKeys) -> Self {
        Self {
            dir: data.join(DIR),
            keys,
            current: Mutex::new(Arc::new(Current::default())),
        }
    }

    fn current(&self) -> Arc<Current> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The verified program of `version` for `target`, when the Hub holds it.
    pub fn get(&self, version: &str, target: &str) -> Option<Held> {
        let current = self.current();
        if current.version?.to_string() != version {
            return None;
        }
        current.programs.get(target).cloned()
    }

    /// Whether the program of `version` for `target` matches its manifest but one of its
    /// signatures does not hold for the Hub's keys: the Hub cannot run it.
    pub fn refused(&self, version: &str, target: &str) -> bool {
        let current = self.current();
        current.version.is_some_and(|v| v.to_string() == version)
            && current.refused.contains_key(target)
    }

    /// Holds the programs of `manifest`: keeps those already held, checks one already on disk, and
    /// fetches the others from their URL. The programs of other versions are deleted. Returns why
    /// each program not held yet could not be, for fetching again later; a program whose signature
    /// does not hold is not among them, nodes fetch it from its URL and refuse it themselves.
    /// `progress` learns how many programs it is through with before it turns to the next.
    pub async fn update(&self, manifest: &Manifest, progress: impl Fn(usize)) -> Vec<String> {
        let version = match manifest.version() {
            Ok(v) => v,
            Err(e) => return vec![e.to_string()],
        };
        if let Err(e) = create_dir(&self.dir) {
            return vec![e];
        }
        let before = self.current();
        let same = before.version == Some(version);
        let mut programs = HashMap::new();
        let mut refused = HashMap::new();
        let mut missing = Vec::new();
        let mut keep: Vec<PathBuf> = Vec::new();
        for (done, (target, program)) in manifest.programs.iter().enumerate() {
            progress(done);
            if same
                && let Some(held) = before.programs.get(target)
                && held.sha256 == program.sha256
            {
                programs.insert(target.clone(), held.clone());
                continue;
            }
            if same
                && let Some(Some(sha256)) = before.refused.get(target)
                && *sha256 == program.sha256
            {
                refused.insert(target.clone(), Some(sha256.clone()));
                continue;
            }
            match self.hold(version, target, program).await {
                Ok(held) => {
                    tracing::info!(%version, %target, bytes = held.size, "holding the program of the release");
                    programs.insert(target.clone(), held);
                }
                Err(NotHeld::Refused { kind, reason }) => {
                    tracing::warn!(%version, %target, %reason, "the program of the release does not verify; the Hub does not serve it");
                    let lasting = kind == SignatureKind::Ed25519;
                    refused.insert(target.clone(), lasting.then(|| program.sha256.clone()));
                }
                Err(NotHeld::Unavailable(reason)) => {
                    tracing::warn!(%version, %target, %reason, "fetching the program of the release");
                    missing.push(format!("{target}: {reason}"));
                    // It may lie there already and lack only its signature
                    keep.push(self.path(version, target));
                }
            }
        }
        keep.extend(
            programs
                .values()
                .flat_map(|h| [h.path.clone(), minisig2_path(&h.path)]),
        );
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(Current {
            version: Some(version),
            programs,
            refused,
        });
        let dir = self.dir.clone();
        let _ = tokio::task::spawn_blocking(move || remove_others(&dir, &keep)).await;
        missing
    }

    fn path(&self, version: Version, target: &str) -> PathBuf {
        self.dir.join(format!("nett-{version}-{target}"))
    }

    /// The verified program of `version` for `target`, from disk or from its URL.
    async fn hold(
        &self,
        version: Version,
        target: &str,
        program: &Program,
    ) -> Result<Held, NotHeld> {
        let path = self.path(version, target);
        let beside = minisig2_path(&path);
        let held = |size: u64, minisig2: String| Held {
            path: path.clone(),
            size,
            minisig2: minisig2.into(),
            sha256: program.sha256.clone(),
        };
        let verify = |digests: &Digests, minisig2: &str| {
            verify_program(&self.keys, version, target, program, minisig2, digests)
        };
        let fetch_minisig2 = async || {
            nett_node::fetch::minisig2_from_url(program)
                .await
                .map_err(unavailable)
        };

        if let Some(on_disk) = digest_file(&path).await.map_err(NotHeld::Unavailable)? {
            // Without its signature when a release that knew one kind mirrored it. One on disk that
            // does not hold is fetched again, once
            let mut kept = read_minisig2(&beside).await;
            loop {
                let (minisig2, fetched) = match kept.take() {
                    Some(minisig2) => (minisig2, false),
                    None => (fetch_minisig2().await?, true),
                };
                match verify(&on_disk.digests, &minisig2) {
                    Ok(()) => {
                        if fetched {
                            write_minisig2(&beside, &minisig2).await?;
                        }
                        return Ok(held(on_disk.size, minisig2));
                    }
                    // Fetching the program gives other bytes
                    Err(ReleaseError::Digest) => break,
                    Err(e) if e.signature() == Some(SignatureKind::SlhDsa) && !fetched => {}
                    Err(e) => {
                        tokio::fs::remove_file(&path).await.ok();
                        return Err(not_verified(&e));
                    }
                }
            }
            tokio::fs::remove_file(&path).await.ok();
        }

        // The signatures first, the manifest's as far as it can be checked: a program without both
        // would be fetched for nothing
        verify_minisig_ahead(&self.keys, version, target, program).map_err(|e| not_verified(&e))?;
        let minisig2 = fetch_minisig2().await?;
        verify_minisig2(&self.keys, version, target, program, &minisig2)
            .map_err(|e| not_verified(&e))?;
        let part = self.dir.join(format!("nett-{version}-{target}.part"));
        let mut file = ProgramFile::create(&part).map_err(NotHeld::Unavailable)?;
        let fetched = nett_node::fetch::from_url(&program.url, &mut file).await;
        let size = file.len();
        let verified = fetched
            .map_err(unavailable)
            .and_then(|()| file.finish().map_err(NotHeld::Unavailable))
            .and_then(|digests| verify(&digests, &minisig2).map_err(|e| not_verified(&e)));
        if let Err(e) = verified {
            tokio::fs::remove_file(&part).await.ok();
            return Err(e);
        }
        write_minisig2(&beside, &minisig2).await?;
        tokio::fs::rename(&part, &path)
            .await
            .map_err(|e| NotHeld::Unavailable(format!("renaming {}: {e}", part.display())))?;
        Ok(held(size, minisig2))
    }
}

fn not_verified(e: &ReleaseError) -> NotHeld {
    let reason = e.to_string();
    match e.signature() {
        Some(kind) => NotHeld::Refused { kind, reason },
        None => NotHeld::Unavailable(reason),
    }
}

fn unavailable(e: FetchError) -> NotHeld {
    match e {
        FetchError::Unavailable(reason) | FetchError::Refused(reason) => {
            NotHeld::Unavailable(reason)
        }
    }
}

/// Where the SLH-DSA signature of the program at `path` is kept.
fn minisig2_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".minisig2");
    PathBuf::from(name)
}

/// The signature kept at `path`; `None` when there is none that can be read.
async fn read_minisig2(path: &Path) -> Option<String> {
    let path = path.to_path_buf();
    let bytes = tokio::task::spawn_blocking(move || {
        nett_core::file::read_bounded(&path, MAX_MINISIG2_BYTES as u64)
    })
    .await
    .ok()?
    .ok()??;
    String::from_utf8(bytes).ok()
}

async fn write_minisig2(path: &Path, text: &str) -> Result<(), NotHeld> {
    let (path, text) = (path.to_path_buf(), text.to_owned());
    tokio::task::spawn_blocking(move || nett_core::file::write_private(&path, text.as_bytes()))
        .await
        .map_err(|e| NotHeld::Unavailable(e.to_string()))?
        .map_err(|e| NotHeld::Unavailable(e.to_string()))
}

struct FileDigests {
    size: u64,
    digests: Digests,
}

/// The digests of a regular file at `path`, or `None` when there is none.
async fn digest_file(path: &Path) -> Result<Option<FileDigests>, String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("opening {}: {e}", path.display())),
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        if !meta.is_file() || meta.len() > MAX_PROGRAM_BYTES as u64 {
            return Ok(None);
        }
        let mut digest = ProgramDigest::new();
        let mut buf = vec![0u8; READ_CHUNK];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("reading {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            digest.update(&buf[..n]);
        }
        Ok(Some(FileDigests {
            size: digest.len(),
            digests: digest.finish(),
        }))
    })
    .await
    .map_err(|e| format!("checking a program on disk: {e}"))?
}

fn create_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))
}

/// Deletes everything in `dir` but `keep`: programs of other versions and unfinished downloads.
fn remove_others(dir: &Path, keep: &[PathBuf]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !keep.contains(&path)
            && let Err(e) = std::fs::remove_file(&path)
        {
            tracing::warn!(path = %path.display(), error = %e, "deleting a program the Hub no longer serves");
        }
    }
}

#[cfg(test)]
mod tests {
    use nett_trust::signing::ReleaseKeyPair;

    use super::*;

    const TARGET: &str = "x86_64-unknown-linux-musl";
    /// Nothing listens there: no program is fetched from the network in these tests
    const NOWHERE: &str = "https://127.0.0.1:9/nett";

    fn setup() -> (tempfile::TempDir, ReleaseKeyPair, Mirror) {
        let tmp = tempfile::Builder::new()
            .prefix("nett-hub-mirror-")
            .tempdir()
            .expect("temp dir");
        let pair = ReleaseKeyPair::generate().expect("key");
        let keys = ReleaseKeys::parse(&pair.public_keys()).expect("keys");
        let mirror = Mirror::new(tmp.path(), keys);
        (tmp, pair, mirror)
    }

    fn manifest(pair: &ReleaseKeyPair, version: &str, program: &[u8]) -> Manifest {
        let version: Version = version.parse().expect("version");
        Manifest::parse(&pair.manifest(version, TARGET, NOWHERE, program)).expect("manifest")
    }

    /// Puts the program and its `.minisig2`, signed by `pair`, where the mirror keeps them.
    fn keep(dir: &Path, pair: &ReleaseKeyPair, version: &str, program: &[u8]) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let path = dir.join(format!("nett-{version}-{TARGET}"));
        std::fs::write(&path, program).expect("write");
        let signed = pair.sign_program(version.parse().expect("version"), TARGET, program);
        std::fs::write(minisig2_path(&path), signed.minisig2).expect("write");
        path
    }

    /// A program on disk is served only when it verifies against the manifest; one that does not is
    /// deleted and, with its URL unreachable, reported as not held, to be fetched again later
    #[tokio::test]
    async fn only_verified_programs_are_served() {
        let (tmp, pair, mirror) = setup();
        let dir = tmp.path().join(DIR);
        let path = keep(&dir, &pair, "0.2.0", b"tampered");
        let missing = mirror
            .update(&manifest(&pair, "0.2.0", b"program"), |_| ())
            .await;
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(!path.exists(), "a program that does not verify is deleted");
        assert_eq!(mirror.get("0.2.0", TARGET), None);

        keep(&dir, &pair, "0.2.0", b"program");
        assert!(
            mirror
                .update(&manifest(&pair, "0.2.0", b"program"), |_| ())
                .await
                .is_empty()
        );
        let held = mirror.get("0.2.0", TARGET).expect("held");
        assert_eq!((held.path.as_path(), held.size), (path.as_path(), 7));
        assert_eq!(
            *held.minisig2,
            *std::fs::read_to_string(minisig2_path(&path)).expect("signature")
        );
        // Only by its exact version and target
        assert_eq!(mirror.get("0.2.1", TARGET), None);
        assert_eq!(mirror.get("0.2.0", "aarch64-apple-darwin"), None);

        // A newer release replaces it: the older program is deleted, the newer one not held yet
        let missing = mirror
            .update(&manifest(&pair, "0.3.0", b"newer"), |_| ())
            .await;
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert!(!path.exists() && !minisig2_path(&path).exists());
        assert_eq!(mirror.get("0.2.0", TARGET), None);
    }

    /// The program the manifest names, without an SLH-DSA signature that holds, is not served. The
    /// signature is missing beside one a release that knew one kind mirrored; one that does not
    /// hold on disk is fetched again. Both wait for the website here, and the program stays: only
    /// the signature is fetched.
    #[tokio::test]
    async fn a_program_without_its_second_signature_is_not_served() {
        let (tmp, pair, mirror) = setup();
        let dir = tmp.path().join(DIR);
        let manifest = manifest(&pair, "0.2.0", b"program");
        let path = keep(&dir, &pair, "0.2.0", b"program");
        std::fs::remove_file(minisig2_path(&path)).expect("remove");
        assert_eq!(mirror.update(&manifest, |_| ()).await.len(), 1);
        assert_eq!(mirror.get("0.2.0", TARGET), None);
        assert_eq!(std::fs::read(&path).expect("kept"), b"program");

        let stranger = ReleaseKeyPair::generate().expect("key");
        keep(&dir, &stranger, "0.2.0", b"program");
        assert_eq!(mirror.update(&manifest, |_| ()).await.len(), 1);
        assert_eq!(mirror.get("0.2.0", TARGET), None);
        assert!(!mirror.refused("0.2.0", TARGET));
        assert_eq!(std::fs::read(&path).expect("kept"), b"program");

        keep(&dir, &pair, "0.2.0", b"program");
        assert!(mirror.update(&manifest, |_| ()).await.is_empty());
        assert!(mirror.get("0.2.0", TARGET).is_some());
    }

    /// A program signed by a key the Hub does not trust is not served, even with the right SHA-256
    #[tokio::test]
    async fn a_program_signed_by_another_key_is_not_served() {
        let (tmp, _pair, mirror) = setup();
        let other = ReleaseKeyPair::generate().expect("key");
        keep(&tmp.path().join(DIR), &other, "0.2.0", b"program");
        // Not fetched again: the same bytes would not verify either
        let manifest = manifest(&other, "0.2.0", b"program");
        for _ in 0..2 {
            assert!(mirror.update(&manifest, |_| ()).await.is_empty());
            assert_eq!(mirror.get("0.2.0", TARGET), None);
        }
    }
}
