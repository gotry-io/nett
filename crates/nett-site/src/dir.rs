//! Site directory (design/site.md section 8): the recovery key `recovery.key`, this computer's
//! signing key `signer.key`, the site state `state.json` (with a Hub, this computer's copy, signed
//! as `state.sig`), and, without a Hub, each machine's desired state `nodes/<machine>/desired.json`.
//! The directory is `0700` and files are `0600`, written to a temporary file first and then
//! published; only one modifying command runs at a time.

use std::fs::File;
use std::net::Ipv6Addr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use nett_core::file::{WriteMode, read_bounded, write_atomic};
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_mesh::config::{DESIRED_FILE, DesiredMeshDoc, MAX_DESIRED_BYTES, MeshPrefixes};
use nett_trust::anchors::{SignerDoc, TrustAnchors, TrustAnchorsDoc};
use nett_trust::keys::KeyKind;
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{PayloadSigner as _, RecoveryKeyPair, SignerKey, SignerKeyPair};

use nett_trust::backup::{BackupKey, BackupPublicKey};

use crate::SiteError;
use crate::signers::{SiteKey, find_by_key};
use crate::state::State;

pub const STATE_FILE: &str = "state.json";
/// The signature of the copy in `state.json`, as the Hub holds it (design/hub.md section 4).
pub const STATE_SIG_FILE: &str = "state.sig";
pub const RECOVERY_FILE: &str = "recovery.key";
/// The key that is to replace it, until the site names it (design/site.md section 3.2).
const NEXT_RECOVERY_FILE: &str = "recovery.key.new";
/// This computer's signing key (ADR 0036).
pub const SIGNER_FILE: &str = "signer.key";
/// The same two of the earlier kind, on a site whose recovery key has not been replaced yet.
const EARLIER_RECOVERY_FILE: &str = "recovery.pk8";
const EARLIER_SIGNER_FILE: &str = "signer.pk8";
/// The private key the Hub's backups are sealed to (design/hub.md section 8.2).
pub const BACKUP_FILE: &str = "backup.key";
/// The key that is to replace it, until the Hub has accepted its public key, and the ones replaced
/// so far, a line each, the latest last.
const NEXT_BACKUP_FILE: &str = "backup.key.new";
pub const PREVIOUS_BACKUP_FILE: &str = "backup.key.previous";
/// Room for a thousand replaced keys.
const MAX_BACKUP_KEYS_FILE: u64 = 64 * 1024;
pub const NODES_DIR: &str = "nodes";
const LOCK_FILE: &str = ".lock";
/// How long a command waits for the site directory's lock.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// IPv4 prefix of the mesh (design/mesh.md section 3).
const MESH_IPV4: &str = "100.88.0.0/16";

/// An open site directory: holds its lock.
pub struct SiteDir {
    path: PathBuf,
    _lock: File,
}

impl SiteDir {
    /// Creates a site: a new recovery key, a trust anchor list containing only it, and the mesh
    /// prefixes (the IPv6 one is a random ULA `/48`).
    pub fn init(path: &Path, origin: &str) -> Result<(), SiteError> {
        let recovery = RecoveryKeyPair::generate().map_err(SiteError::sign)?;
        Self::init_with(path, origin, &recovery)
    }

    /// Creates a site with this recovery key: tests make one of the earlier kind.
    pub fn init_with(
        path: &Path,
        origin: &str,
        recovery: &RecoveryKeyPair,
    ) -> Result<(), SiteError> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| SiteError::io(format!("creating {}", path.display()), e))?;
        // Tightened even if the directory already exists: it holds the recovery key
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| SiteError::io(format!("setting permissions of {}", path.display()), e))?;
        for name in [STATE_FILE, RECOVERY_FILE, EARLIER_RECOVERY_FILE] {
            let file = path.join(name);
            match std::fs::symlink_metadata(&file) {
                Ok(_) => {
                    return Err(SiteError::invalid(format!(
                        "{} already exists; this directory already holds a site",
                        file.display()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(SiteError::io(format!("checking {}", file.display()), e)),
            }
        }
        let rp_id = origin
            .strip_prefix("https://")
            .filter(|h| !h.is_empty() && !h.contains('/'))
            .ok_or_else(|| {
                SiteError::invalid(format!(
                    "--origin must look like https://<host>, got {origin}"
                ))
            })?;
        let trust_anchors = TrustAnchorsDoc {
            v: 1,
            version: 1,
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            passkeys: vec![],
            signers: vec![],
            recovery_key: recovery.doc(),
        };
        TrustAnchors::from_doc(&trust_anchors)
            .map_err(|e| SiteError::invalid(format!("building the trust anchor list: {e}")))?;
        let prefixes = MeshPrefixes {
            ipv4: MESH_IPV4.parse().expect("built-in prefix"),
            ipv6: random_ula()?,
        };
        let file = match recovery.kind() {
            KeyKind::Hybrid => RECOVERY_FILE,
            KeyKind::Earlier => EARLIER_RECOVERY_FILE,
        };
        write_file(path, file, &recovery.to_file(), WriteMode::CreatePrivate)?;
        let state = State::new(trust_anchors, prefixes);
        write_file(
            path,
            STATE_FILE,
            &site_bytes(&state)?,
            WriteMode::CreatePrivate,
        )?;
        Ok(())
    }

    /// Opens the site directory and locks it: an error when another modifying command is running.
    pub fn open(path: &Path) -> Result<Self, SiteError> {
        if !path.join(STATE_FILE).exists() {
            return Err(SiteError::invalid(format!(
                "{} holds no site; `nett site init` creates one",
                path.display()
            )));
        }
        Self::lock(path)
    }

    /// Opens, and creates when missing, the directory of a computer that is to sign a site it does
    /// not hold yet (design/site.md section 3.1).
    pub fn open_for_signer(path: &Path) -> Result<Self, SiteError> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| SiteError::io(format!("creating {}", path.display()), e))?;
        // Tightened even if the directory already exists: it is to hold a signing key
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| SiteError::io(format!("setting permissions of {}", path.display()), e))?;
        Self::lock(path)
    }

    fn lock(path: &Path) -> Result<Self, SiteError> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path.join(LOCK_FILE))
            .map_err(|e| SiteError::io(format!("opening {}", path.join(LOCK_FILE).display()), e))?;
        // The lock can be held for a moment by something that is not another command (a child
        // process that inherited it before exec), so wait briefly before reporting a conflict
        let deadline = std::time::Instant::now() + LOCK_WAIT;
        loop {
            match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    return Err(SiteError::invalid(format!(
                        "another nett site command is changing {}; try again when it is done",
                        path.display()
                    )));
                }
                Err(e) => {
                    return Err(SiteError::io(
                        format!("locking {}", path.join(LOCK_FILE).display()),
                        e.into(),
                    ));
                }
            }
        }
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<State, SiteError> {
        let path = self.path.join(STATE_FILE);
        let bytes = read_bounded(&path, MAX_DESIRED_BYTES)
            .map_err(|e| SiteError::io(format!("reading {}", path.display()), e))?
            .ok_or_else(|| SiteError::invalid(format!("{} does not exist", path.display())))?;
        State::from_json(&bytes)
    }

    /// Saves the site state of a site without a Hub.
    pub fn save(&self, state: &State) -> Result<(), SiteError> {
        self.save_copy(&site_bytes(state)?, None)
    }

    /// The bytes of `state.json` and the signature of them, when it is a copy of what the Hub holds.
    pub fn load_copy(&self) -> Result<(Vec<u8>, Option<SignedPayload>), SiteError> {
        let path = self.path.join(STATE_FILE);
        let bytes = read_bounded(&path, MAX_DESIRED_BYTES)
            .map_err(|e| SiteError::io(format!("reading {}", path.display()), e))?
            .ok_or_else(|| SiteError::invalid(format!("{} does not exist", path.display())))?;
        let sig = self.path.join(STATE_SIG_FILE);
        let signature = read_bounded(&sig, 64 * 1024)
            .map_err(|e| SiteError::io(format!("reading {}", sig.display()), e))?
            .map(|b| serde_json::from_slice(&b))
            .transpose()
            .map_err(|e| SiteError::invalid(format!("{} is not valid: {e}", sig.display())))?;
        Ok((bytes, signature))
    }

    /// The revision of the copy: the one its signature names, 0 without one.
    pub fn copy_revision(&self) -> Result<u64, SiteError> {
        match self.load_copy()? {
            (bytes, Some(signature)) => Ok(crate::pushed::verify(&bytes, &signature)?.revision),
            (_, None) => Ok(0),
        }
    }

    /// Saves `bytes` as `state.json` and their signature as `state.sig`, or removes `state.sig`
    /// when there is none. The signature is written last: until it is, an older one does not match
    /// the new bytes, and the copy only counts as one without a revision.
    pub fn save_copy(
        &self,
        bytes: &[u8],
        signature: Option<&SignedPayload>,
    ) -> Result<(), SiteError> {
        State::from_json(bytes)?;
        write_file(&self.path, STATE_FILE, bytes, WriteMode::Replace(0o600))?;
        match signature {
            Some(signature) => write_file(
                &self.path,
                STATE_SIG_FILE,
                &serde_json::to_vec(signature).map_err(|e| SiteError::invalid(e.to_string()))?,
                WriteMode::Replace(0o600),
            ),
            None => nett_core::file::remove(&self.path.join(STATE_SIG_FILE))
                .map_err(|e| SiteError::io("removing state.sig", e)),
        }
    }

    /// This computer's signing key for a site with hybrid keys, when it has one.
    pub fn signer_key(&self) -> Result<Option<SignerKeyPair>, SiteError> {
        self.signer_key_in(SIGNER_FILE)
    }

    fn signer_key_in(&self, name: &str) -> Result<Option<SignerKeyPair>, SiteError> {
        let path = self.path.join(name);
        read_key(&path)?
            .map(|content| SignerKeyPair::from_file(&content))
            .transpose()
            .map_err(|e| SiteError::invalid(format!("{}: {e}", path.display())))
    }

    /// Creates this computer's signing key when it has none; returns the key and whether it was
    /// created. A second command creating it at the same moment reads the first one's key. A key of
    /// the earlier kind stays beside it for as long as the site names that one.
    pub fn ensure_signer_key(&self) -> Result<(SignerKeyPair, bool), SiteError> {
        if let Some(key) = self.signer_key()? {
            return Ok((key, false));
        }
        let key = SignerKeyPair::generate().map_err(SiteError::sign)?;
        match write_file(
            &self.path,
            SIGNER_FILE,
            &key.to_file(),
            WriteMode::CreatePrivate,
        ) {
            Ok(()) => Ok((key, true)),
            Err(_) if self.path.join(SIGNER_FILE).exists() => {
                let key = self.signer_key()?.ok_or_else(|| {
                    SiteError::invalid(format!("{SIGNER_FILE} disappeared while it was created"))
                })?;
                Ok((key, false))
            }
            Err(e) => Err(e),
        }
    }

    /// The signing computer `anchors` name that is this one, with its key.
    pub fn own_signer<'a>(
        &self,
        anchors: &'a TrustAnchorsDoc,
    ) -> Result<Option<(&'a SignerDoc, SignerKeyPair)>, SiteError> {
        for name in [SIGNER_FILE, EARLIER_SIGNER_FILE] {
            if let Some(key) = self.signer_key_in(name)?
                && let Some(doc) = find_by_key(anchors, &key.public_key())
            {
                return Ok(Some((doc, key)));
            }
        }
        Ok(None)
    }

    /// The key this computer signs with for a site whose trust anchors are `anchors`: its own when
    /// they name it, otherwise the recovery key (design/site.md section 7).
    pub fn key(&self, anchors: &TrustAnchorsDoc) -> Result<SiteKey, SiteError> {
        if let Some((doc, key)) = self.own_signer(anchors)? {
            return Ok(SiteKey::Signer(SignerKey {
                id: doc.id.clone(),
                key,
            }));
        }
        if let Some(key) = self.recovery(anchors)? {
            return Ok(SiteKey::Recovery(key));
        }
        Err(SiteError::invalid(format!(
            "{} holds neither a signing key the site names nor its recovery key, so this computer \
             cannot sign; `nett site signer key` starts adding it",
            self.path.display()
        )))
    }

    /// The recovery key `anchors` name, when it is in the directory: read only when signing, cleared
    /// from memory right after use.
    pub fn recovery(
        &self,
        anchors: &TrustAnchorsDoc,
    ) -> Result<Option<RecoveryKeyPair>, SiteError> {
        for name in [RECOVERY_FILE, NEXT_RECOVERY_FILE, EARLIER_RECOVERY_FILE] {
            let path = self.path.join(name);
            if path.exists() {
                let key = recovery_at(&path)?;
                if key.named_in(anchors) {
                    return Ok(Some(key));
                }
            }
        }
        Ok(None)
    }

    /// The key that is to replace the recovery key: created once and kept as `recovery.key.new`, so
    /// that a replacement started again goes on with the same key.
    pub fn next_recovery_key(&self) -> Result<RecoveryKeyPair, SiteError> {
        let path = self.path.join(NEXT_RECOVERY_FILE);
        if path.exists() {
            return recovery_at(&path);
        }
        let key = RecoveryKeyPair::generate().map_err(SiteError::sign)?;
        write_file(
            &self.path,
            NEXT_RECOVERY_FILE,
            &key.to_file(),
            WriteMode::CreatePrivate,
        )?;
        Ok(key)
    }

    /// Settles the key files after a handover, once the site here names the new recovery key
    /// (design/site.md section 3.2): `recovery.key.new` takes its place, and keys of the earlier
    /// kind, which count for nothing on a site with hybrid keys, are deleted. Returns whether a new
    /// recovery key took its place.
    pub fn settle_keys(&self, anchors: &TrustAnchorsDoc) -> Result<bool, SiteError> {
        let next = self.path.join(NEXT_RECOVERY_FILE);
        let settled = next.exists() && recovery_at(&next)?.named_in(anchors);
        if settled {
            let current = self.path.join(RECOVERY_FILE);
            std::fs::rename(&next, &current).map_err(|e| {
                SiteError::io(
                    format!("moving {} to {}", next.display(), current.display()),
                    e,
                )
            })?;
            sync_dir(&self.path)?;
        }
        if anchors.kind() == KeyKind::Hybrid {
            for name in [EARLIER_RECOVERY_FILE, EARLIER_SIGNER_FILE] {
                let path = self.path.join(name);
                nett_core::file::remove(&path)
                    .map_err(|e| SiteError::io(format!("deleting {}", path.display()), e))?;
            }
        }
        Ok(settled)
    }
}

/// The content of a key file; `None` when there is none.
fn read_key(path: &Path) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, SiteError> {
    Ok(read_bounded(path, 4096)
        .map_err(|e| SiteError::io(format!("reading {}", path.display()), e))?
        .map(zeroize::Zeroizing::new))
}

/// Puts the key from [`SiteDir::next_backup_key`] in place of the backup key of the site directory
/// `path`, once the Hub has accepted it, and adds the one that was there to the previous ones: it
/// may open the backups machines hold until they fetch the next one. Returns whether the directory
/// keeps previous keys.
pub fn replace_backup_key(path: &Path) -> Result<bool, SiteError> {
    let read = |name: &str| {
        let file = path.join(name);
        read_bounded(&file, MAX_BACKUP_KEYS_FILE)
            .map(|bytes| bytes.map(zeroize::Zeroizing::new))
            .map_err(|e| SiteError::io(format!("reading {}", file.display()), e))
    };
    let previous = read(PREVIOUS_BACKUP_FILE)?;
    let mut keep = previous.is_some();
    if let Some(replaced) = read(BACKUP_FILE)? {
        let mut keys = previous.unwrap_or_default();
        let line = replaced.trim_ascii();
        // A replacement that stopped halfway has added it already
        if !keys.split(|b| *b == b'\n').any(|known| known == line) {
            keys.extend_from_slice(line);
            keys.push(b'\n');
            let mode = WriteMode::Replace(0o600);
            write_file(path, PREVIOUS_BACKUP_FILE, &keys, mode)?;
        }
        keep = true;
    }
    let (next, current) = (path.join(NEXT_BACKUP_FILE), path.join(BACKUP_FILE));
    std::fs::rename(&next, &current).map_err(|e| {
        SiteError::io(
            format!("moving {} to {}", next.display(), current.display()),
            e,
        )
    })?;
    sync_dir(path)?;
    Ok(keep)
}

/// The recovery key in `path`: a file of a site directory or an offline copy of it.
pub fn recovery_at(path: &Path) -> Result<RecoveryKeyPair, SiteError> {
    let content = read_key(path)?
        .ok_or_else(|| SiteError::invalid(format!("{} does not exist", path.display())))?;
    RecoveryKeyPair::from_file(&content)
        .map_err(|e| SiteError::invalid(format!("{}: {e}", path.display())))
}

impl SiteDir {
    /// Makes sure the site has a backup key (design/hub.md section 8.2): when its state names none,
    /// records the public key of `backup.key`, creating it when there is none. A key the state names
    /// stays, whichever computer holds its private half: only `nett site backup-key` replaces it.
    /// Returns whether it was created.
    pub fn ensure_backup_key(&self, state: &mut State) -> Result<bool, SiteError> {
        if state.backup_key.is_some() {
            return Ok(false);
        }
        let (public, created) = self.backup_key_in(BACKUP_FILE)?;
        state.backup_key = Some(public);
        Ok(created)
    }

    /// Whether `backup.key` here is the key the site's state names.
    pub fn holds_backup_key(&self, state: &State) -> Result<bool, SiteError> {
        Ok(self.path.join(BACKUP_FILE).exists()
            && Some(self.backup_key_in(BACKUP_FILE)?.0) == state.backup_key)
    }

    /// The public key of the backup key in `name`, and whether it was created for this.
    fn backup_key_in(&self, name: &str) -> Result<(BackupPublicKey, bool), SiteError> {
        let path = self.path.join(name);
        let existing = read_bounded(&path, 1024)
            .map_err(|e| SiteError::io(format!("reading {}", path.display()), e))?;
        if let Some(bytes) = existing {
            let bytes = zeroize::Zeroizing::new(bytes);
            let line = zeroize::Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
            let key = BackupKey::from_line(&line)
                .map_err(|e| SiteError::invalid(format!("{}: {e}", path.display())))?;
            return Ok((key.public_key(), false));
        }
        let key = BackupKey::generate().map_err(|e| SiteError::invalid(e.to_string()))?;
        let mut line = key.to_line();
        line.push('\n');
        write_file(&self.path, name, line.as_bytes(), WriteMode::CreatePrivate)?;
        Ok((key.public_key(), true))
    }

    /// The public key of the key that is to replace the backup key: created once and kept as
    /// `backup.key.new`, so that a replacement started again goes on with the same key.
    pub fn next_backup_key(&self) -> Result<BackupPublicKey, SiteError> {
        Ok(self.backup_key_in(NEXT_BACKUP_FILE)?.0)
    }

    pub fn desired_path(&self, name: &NodeName) -> PathBuf {
        self.path
            .join(NODES_DIR)
            .join(name.to_string())
            .join(DESIRED_FILE)
    }

    /// Writes a machine's desired state; does not write when the content equals the existing one
    /// and returns `false`.
    pub fn write_desired(&self, name: &NodeName, doc: &DesiredMeshDoc) -> Result<bool, SiteError> {
        let bytes =
            serde_json::to_vec_pretty(doc).map_err(|e| SiteError::invalid(e.to_string()))?;
        let path = self.desired_path(name);
        if read_bounded(&path, MAX_DESIRED_BYTES)
            .ok()
            .flatten()
            .as_deref()
            == Some(&bytes[..])
        {
            return Ok(false);
        }
        let dir = path.parent().expect("the path has a parent");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| SiteError::io(format!("creating {}", dir.display()), e))?;
        write_file(dir, DESIRED_FILE, &bytes, WriteMode::Replace(0o600))?;
        Ok(true)
    }

    /// Removed machines no longer have a desired state file.
    pub fn remove_desired(&self, name: &NodeName) -> Result<(), SiteError> {
        let dir = self.path.join(NODES_DIR).join(name.to_string());
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SiteError::io(format!("removing {}", dir.display()), e)),
        }
    }
}

/// The bytes of the site state as `state.json` holds them and the Hub receives them.
pub fn site_bytes(state: &State) -> Result<Vec<u8>, SiteError> {
    let mut bytes =
        serde_json::to_vec_pretty(state).map_err(|e| SiteError::invalid(e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_file(dir: &Path, name: &str, bytes: &[u8], mode: WriteMode) -> Result<(), SiteError> {
    let target = dir.join(name);
    write_atomic(&target, bytes, mode)
        .map_err(|e| SiteError::io(format!("writing {}", target.display()), e))?;
    match mode {
        // A new key: the site and the Hub name it next, so it is to outlast a power cut from here on
        WriteMode::CreatePrivate => sync_dir(dir),
        WriteMode::Replace(_) => Ok(()),
    }
}

/// Makes the names created and replaced in `dir` so far outlast a power cut.
fn sync_dir(dir: &Path) -> Result<(), SiteError> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| SiteError::io(format!("syncing {}", dir.display()), e))
}

fn random_ula() -> Result<IpPrefix, SiteError> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut r = [0u8; 5];
    SystemRandom::new()
        .fill(&mut r)
        .map_err(|_| SiteError::invalid("the system random number generator failed"))?;
    let addr = Ipv6Addr::new(
        0xfd00 | u16::from(r[0]),
        u16::from_be_bytes([r[1], r[2]]),
        u16::from_be_bytes([r[3], r[4]]),
        0,
        0,
        0,
        0,
        0,
    );
    IpPrefix::new(addr.into(), 48).ok_or_else(|| SiteError::invalid("ULA prefix"))
}

/// A new relay key for the site (design/site.md section 4.1).
pub fn new_relay_key() -> Result<crate::state::RelayKey, SiteError> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| SiteError::invalid("the system random number generator failed"))?;
    Ok(crate::state::RelayKey(key))
}

/// A padding range for the obfuscated transport (design/obfuscation.md section 4): a minimum from 0
/// to 64 bytes and a maximum 64 to 256 bytes above it, so sites differ in their handshake lengths.
pub fn new_obfs_padding() -> Result<nett_mesh::config::ObfsPadding, SiteError> {
    let [a, b] = random_u16s()?;
    let min = a % 65;
    Ok(nett_mesh::config::ObfsPadding {
        min,
        max: min + 64 + b % 193,
    })
}

/// A port for a relay's obfuscated transport, drawn from 20000-59999 until `free` accepts it
/// (design/obfuscation.md section 4).
pub fn new_obfs_port(free: impl Fn(u16) -> bool) -> Result<u16, SiteError> {
    // A draw hits a taken port about once in a thousand
    for _ in 0..16 {
        let [a, _] = random_u16s()?;
        let port = 20_000 + a % 40_000;
        if free(port) {
            return Ok(port);
        }
    }
    Err(SiteError::invalid(
        "no free port for obfuscated UDP was found; give one with --obfs-port",
    ))
}

fn random_u16s() -> Result<[u16; 2], SiteError> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut b = [0u8; 4];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| SiteError::invalid("the system random number generator failed"))?;
    Ok([
        u16::from_be_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
    ])
}

/// Millisecond time plus 80 random bits: the parts of a new ID (ULID form).
fn id_parts() -> Result<(u64, [u8; 10]), SiteError> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut r = [0u8; 10];
    SystemRandom::new()
        .fill(&mut r)
        .map_err(|_| SiteError::invalid("the system random number generator failed"))?;
    let ms = nett_core::time::now_ms();
    Ok((ms, r))
}

/// Node ID of a new machine.
pub fn new_node_id() -> Result<nett_core::id::NodeId, SiteError> {
    let (ms, r) = id_parts()?;
    Ok(nett_core::id::NodeId::from_parts(ms, r))
}

pub fn new_signer_id() -> Result<nett_core::id::SignerId, SiteError> {
    let (ms, r) = id_parts()?;
    Ok(nett_core::id::SignerId::from_parts(ms, r))
}

/// IDs of a new device and its credential.
pub fn new_device_ids() -> Result<(nett_core::id::DeviceId, nett_core::id::CredentialId), SiteError>
{
    let (ms, r) = id_parts()?;
    let (ms2, r2) = id_parts()?;
    Ok((
        nett_core::id::DeviceId::from_parts(ms, r),
        nett_core::id::CredentialId::from_parts(ms2, r2),
    ))
}
