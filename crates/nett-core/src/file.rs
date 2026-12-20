//! Bounded reads and atomic publication of local files.
//! Reads follow symlinks. The privileged installer has its own open policy.

use std::io::Read as _;
use std::path::Path;

/// Reads a regular file of at most `max` bytes; `Ok(None)` when it does not exist.
pub fn read_bounded(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// How to publish fully written bytes in a directory controlled by the caller.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub enum WriteMode {
    /// Fail if any directory entry already has this name, including a dangling link.
    CreatePrivate,
    /// Atomically replace the named entry, setting the supplied access bits even under a umask.
    Replace(u32),
}

/// Stage in the destination directory. Never remove another writer's temporary file.
/// Callers that also require a durable directory entry must sync the directory after publication.
#[cfg(unix)]
pub fn write_atomic(path: &Path, bytes: &[u8], mode: WriteMode) -> std::io::Result<()> {
    use std::fs::{self, OpenOptions, Permissions};
    use std::hash::{BuildHasher as _, RandomState};
    use std::io::{Error, ErrorKind, Write as _};
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let (dir, name) = split(path)?;
    for _ in 0..128 {
        // Concurrent writers each get their own name; exclusive creation establishes ownership
        let nonce = RandomState::new().hash_one(std::process::id());
        let tmp = dir.join(format!(".{name}.{nonce:016x}.tmp"));
        // Exclusive creation rejects existing symlinks, including dangling ones.
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(bytes)?;
            let bits = match mode {
                WriteMode::CreatePrivate => 0o600,
                WriteMode::Replace(bits) => bits,
            };
            file.set_permissions(Permissions::from_mode(bits))?;
            file.sync_all()?;
            drop(file);
            match mode {
                WriteMode::CreatePrivate => fs::hard_link(&tmp, path),
                WriteMode::Replace(_) => fs::rename(&tmp, path),
            }
        })();
        // After a successful rename another writer may already own the temporary name.
        if result.is_err() || matches!(mode, WriteMode::CreatePrivate) {
            let _ = fs::remove_file(tmp);
        }
        return result;
    }
    Err(Error::new(
        ErrorKind::AlreadyExists,
        "no free temporary file name",
    ))
}

/// Removes `path` and what interrupted writes of it left beside it; a missing file is fine. The
/// temporary files carry the name of the file they were for, so removing a file nett placed leaves
/// nothing of it behind.
#[cfg(unix)]
pub fn remove(path: &Path) -> std::io::Result<()> {
    let (dir, name) = split(path)?;
    let missing_is_fine = |result: std::io::Result<()>| match result {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    missing_is_fine(std::fs::remove_file(path))?;
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let prefix = format!(".{name}.");
    for entry in entries {
        let entry = entry?;
        let staged = entry.file_name().to_str().is_some_and(|file| {
            file.strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(".tmp"))
                .is_some_and(|nonce| {
                    nonce.len() == 16 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
                })
        });
        if staged {
            missing_is_fine(std::fs::remove_file(entry.path()))?;
        }
    }
    Ok(())
}

/// The directory and name of a file path; a bare name is in the current directory.
#[cfg(unix)]
fn split(path: &Path) -> std::io::Result<(&Path, &str)> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path");
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    let dir = match path.parent() {
        Some(dir) if dir.as_os_str().is_empty() => Path::new("."),
        Some(dir) => dir,
        None => return Err(invalid()),
    };
    Ok((dir, name))
}

/// Replace a private state file with mode 0600 and report the destination on failure.
#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic(path, bytes, WriteMode::Replace(0o600))
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_one_creator_can_publish_a_private_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("key");
        let start = std::sync::Barrier::new(2);
        let winner = std::thread::scope(|scope| {
            let write = |byte| {
                start.wait();
                write_atomic(&path, &[byte; 8192], WriteMode::CreatePrivate)
            };
            let a = scope.spawn(move || write(1));
            let b = write(2);
            match (a.join().expect("writer"), b) {
                (Ok(()), Err(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => 1,
                (Err(e), Ok(())) if e.kind() == std::io::ErrorKind::AlreadyExists => 2,
                results => panic!("expected one successful creation: {results:?}"),
            }
        });
        let bytes = std::fs::read(&path).expect("published");
        assert!(bytes == [winner; 8192]);
        assert_eq!(
            std::fs::metadata(path).expect("key").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(dir.path()).expect("entries").count(), 1);
    }

    /// A private file takes nothing from what it replaces: not the wider mode of an older file,
    /// and a link in its place is itself replaced, leaving the file it led to as it was.
    #[cfg(unix)]
    #[test]
    fn a_private_file_takes_nothing_from_what_it_replaces() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("desired.json");
        let public = dir.path().join("public");
        let mode = |path: &Path| {
            let metadata = std::fs::symlink_metadata(path).expect("entry");
            assert!(metadata.is_file(), "{} is a file", path.display());
            metadata.permissions().mode() & 0o777
        };
        std::fs::write(&public, b"existing").expect("public file");
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::copy(&public, &path).expect("an older file with a wider mode");
        assert_eq!(mode(&path), 0o644);
        write_private(&path, b"secret").expect("replaced");
        assert_eq!(mode(&path), 0o600);

        std::fs::remove_file(&path).expect("removed");
        std::os::unix::fs::symlink(&public, &path).expect("linked");
        write_private(&path, b"secret").expect("the link replaced");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(std::fs::read(&path).expect("written"), b"secret");
        assert_eq!(std::fs::read(&public).expect("unrelated"), b"existing");
        assert_eq!(mode(&public), 0o644);
    }

    /// What a crashed writer left is not taken for the writer's own, and removing the file
    /// removes it, while other files stay.
    #[cfg(unix)]
    #[test]
    fn removing_a_file_also_removes_what_interrupted_writes_left() {
        let dir = tempfile::tempdir().expect("directory");
        let entry = |name: &str| dir.path().join(name);
        let left = entry(".upgrade.json.0123456789abcdef.tmp");
        std::fs::write(&left, b"crashed").expect("leftover");
        let path = entry("upgrade.json");
        write_private(&path, b"{}").expect("published");
        assert_eq!(std::fs::read(&path).expect("published"), b"{}");
        assert_eq!(std::fs::read(&left).expect("left alone"), b"crashed");
        let others = [
            ".other.json.0123456789abcdef.tmp",
            ".upgrade.json.tmp",
            "upgrade.json.bak",
        ];
        for name in others {
            std::fs::write(entry(name), b"other").expect("other file");
        }
        remove(&path).expect("removed");
        remove(&path).expect("already gone");
        assert!(!path.exists() && !left.exists());
        assert!(others.iter().all(|name| entry(name).exists()));
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_replacement_leaves_only_the_original_entry() {
        let dir = tempfile::tempdir().expect("directory");
        let target = dir.path().join("occupied");
        std::fs::create_dir(&target).expect("directory in the way");
        assert!(write_private(&target, b"secret").is_err());
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(dir.path()).expect("entries").count(), 1);
    }

    #[test]
    fn a_maximum_file_limit_still_reads_the_contents() {
        let file = tempfile::NamedTempFile::new().expect("temporary file");
        std::fs::write(file.path(), b"abc").expect("write");
        assert_eq!(
            read_bounded(file.path(), u64::MAX).expect("read"),
            Some(b"abc".to_vec())
        );
    }

    #[test]
    fn a_bounded_read_distinguishes_missing_large_and_non_regular_files() {
        let tmp = tempfile::tempdir().expect("temporary directory");
        let dir = tmp.path();
        let file = dir.join("desired.json");
        std::fs::write(&file, [b' '; 11]).expect("written");
        assert!(read_bounded(&file, 10).is_err());
        assert_eq!(
            read_bounded(&file, 11)
                .expect("small enough")
                .map(|b| b.len()),
            Some(11)
        );
        assert_eq!(
            read_bounded(&dir.join("missing"), 10).expect("no error"),
            None
        );
        assert!(read_bounded(dir, 10).is_err());
    }
}
