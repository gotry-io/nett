//! The installed program's check (ADR 0026, design/release.md section 7). The Hub and the container
//! cannot replace the program they are started from: the version they upgrade to waits in their
//! state directory with its release signatures, and the installed program runs it once it has
//! verified them. The check counts the starts of a new version and goes back to the previous one
//! when it does not settle. Nothing here trusts the state directory: the signatures decide.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use nett_trust::release::{
    MAX_MINISIG2_BYTES, MAX_PROGRAM_BYTES, ProgramDigest, ReleaseKeys, Signatures, Version,
    verify_signed,
};

use crate::upgrade_state::{MAX_STARTS, clear_marker, mark_pending, read_marker, record_failure};

/// The endings of the signature files beside a program, as minisign names them.
const MINISIG: &str = "minisig";
const MINISIG2: &str = "minisig2";
/// Largest `.minisig` read.
const MAX_MINISIG_BYTES: u64 = 4096;
const READ_CHUNK: usize = 64 * 1024;

/// A program that upgrades from its state directory.
pub struct Staged {
    pub keys: ReleaseKeys,
    /// Its release target.
    pub target: String,
    /// The version running now.
    pub current: Version,
    /// The state directory.
    pub dir: PathBuf,
    /// The program's file name there.
    pub name: &'static str,
}

/// What the check decided.
#[derive(Debug)]
pub enum Check {
    /// Continue with the program running now.
    Itself,
    /// Run this verified program.
    Newer { version: Version, file: File },
}

impl Staged {
    /// The program in the state directory.
    pub fn program(&self) -> PathBuf {
        self.dir.join(self.name)
    }

    /// Where the next version is written, verified, before [`Staged::place`].
    pub fn incoming(&self) -> PathBuf {
        self.dir.join(format!("{}.new", self.name))
    }

    fn previous(&self) -> PathBuf {
        self.dir.join(format!("{}.previous", self.name))
    }

    /// Moves the verified program waiting in [`Staged::incoming`] into place with its signatures,
    /// keeps the one it replaces as the previous version, and records the upgrade marker.
    pub fn place(&self, version: Version, signatures: &Signatures) -> Result<(), String> {
        let (incoming, program, previous) = (self.incoming(), self.program(), self.previous());
        for (ending, text) in [
            (MINISIG, &signatures.minisig),
            (MINISIG2, &signatures.minisig2),
        ] {
            nett_core::file::write_private(&signature(&incoming, ending), text.as_bytes())?;
        }
        let moving = |from: &Path, to: &Path, moved: std::io::Result<()>| {
            moved.map_err(|e| format!("moving {} to {}: {e}", from.display(), to.display()))
        };
        // A program moves away before its signatures and into place after them, so whoever reads the
        // directory meanwhile finds no program, or a program with its own signatures
        if program.exists() {
            moving(&program, &previous, std::fs::rename(&program, &previous))?;
            moving(&program, &previous, move_signatures(&program, &previous))?;
        }
        moving(&incoming, &program, move_signatures(&incoming, &program))?;
        moving(&incoming, &program, std::fs::rename(&incoming, &program))?;
        mark_pending(&self.dir, version, self.current)?;
        tracing::info!(%version, path = %program.display(), "placed the new version");
        Ok(())
    }

    /// The version a recorded upgrade marker names, when it has not settled yet.
    pub fn pending(&self) -> Option<Version> {
        read_marker(&self.dir).and_then(|m| m.version.parse().ok())
    }

    /// The version running now has settled: ends the counting of its starts. Returns whether it
    /// had not settled before.
    pub fn settled(&self) -> bool {
        if self.pending() == Some(self.current) {
            clear_marker(&self.dir);
            return true;
        }
        false
    }

    /// Selects the newest verified program. A service start also counts attempts and
    /// removes superseded programs. If a new version exhausts its starts without settling,
    /// the previous program is restored and `rollback` restores the state it changed.
    pub fn check(&self, start: bool, rollback: &dyn Fn()) -> Check {
        // The program, then at most the previous one, then this one
        for _ in 0..3 {
            let path = self.program();
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(path = %path.display(), error = %e, "opening the program in the state directory");
                    }
                    if start {
                        self.forget_marker();
                    }
                    return Check::Itself;
                }
            };
            if runs_from(&file) {
                return Check::Itself;
            }
            let version = match self.verify(&path, &file) {
                Ok(version) => version,
                Err(reason) if start => {
                    tracing::warn!(path = %path.display(), %reason, "the program in the state directory does not verify; going back to the one before it");
                    self.restore();
                    continue;
                }
                Err(_) => return Check::Itself,
            };
            if version <= self.current {
                if start {
                    self.remove_all();
                    self.forget_marker();
                }
                return Check::Itself;
            }
            if start
                && let Some(mut marker) = read_marker(&self.dir)
                && marker.version == version.to_string()
                && !marker.count_start(&self.dir)
            {
                let reason = format!(
                    "{} {version} started {MAX_STARTS} times without settling; back to {}",
                    self.name, marker.previous
                );
                tracing::warn!(%version, %reason, "rolling back the new version");
                record_failure(&self.dir, version, &reason);
                self.restore();
                rollback();
                continue;
            }
            return Check::Newer { version, file };
        }
        Check::Itself
    }

    /// A verified new version that could not be run at a start of the service: it is recorded
    /// and the one before it goes back in place, as after starts that did not settle.
    pub fn refuse(&self, version: Version, reason: &str, rollback: &dyn Fn()) {
        tracing::warn!(%version, %reason, "the new version does not run; going back to the one before");
        record_failure(&self.dir, version, reason);
        self.restore();
        rollback();
    }

    /// The release version of the program at `path`, from its signatures next to it.
    fn verify(&self, path: &Path, file: &File) -> Result<Version, String> {
        let mut digest = ProgramDigest::new();
        let mut reader = file.take(MAX_PROGRAM_BYTES as u64 + 1);
        let mut buf = vec![0u8; READ_CHUNK];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("reading {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            digest.update(&buf[..n]);
        }
        if digest.len() > MAX_PROGRAM_BYTES as u64 {
            return Err(format!("{} is too large", path.display()));
        }
        let read = |ending: &str, limit: u64| {
            let path = signature(path, ending);
            let mut text = String::new();
            File::open(&path)
                .and_then(|f| f.take(limit).read_to_string(&mut text))
                .map_err(|e| format!("reading {}: {e}", path.display()))?;
            Ok::<_, String>(text)
        };
        let signatures = Signatures {
            minisig: read(MINISIG, MAX_MINISIG_BYTES)?,
            minisig2: read(MINISIG2, MAX_MINISIG2_BYTES as u64)?,
        };
        verify_signed(&self.keys, &self.target, &digest.finish(), &signatures)
            .map_err(|e| e.to_string())
    }

    /// Puts the previous version back in place, or, without one, leaves the installed program. The
    /// version put back ran before, so nothing is counted for it.
    fn restore(&self) {
        clear_marker(&self.dir);
        let (program, previous) = (self.program(), self.previous());
        std::fs::remove_file(&program).ok();
        remove_signatures(&program);
        if previous.exists() {
            let moved = move_signatures(&previous, &program)
                .and_then(|()| std::fs::rename(&previous, &program));
            if let Err(e) = moved {
                tracing::warn!(error = %e, "restoring the previous version");
                std::fs::remove_file(&program).ok();
            }
        }
    }

    /// Deletes the programs in the state directory: the installed program supersedes them.
    fn remove_all(&self) {
        for path in [self.program(), self.previous(), self.incoming()] {
            remove_signatures(&path);
            if std::fs::remove_file(&path).is_ok() {
                tracing::info!(path = %path.display(), "removed a program older than the installed one");
            }
        }
    }

    /// A marker means something only while the version it names is in the state directory.
    fn forget_marker(&self) {
        if self.pending().is_some_and(|v| v > self.current) {
            clear_marker(&self.dir);
        }
    }
}

/// The signature file of a program with this ending.
fn signature(program: &Path, ending: &str) -> PathBuf {
    let mut name = program.as_os_str().to_owned();
    name.push(".");
    name.push(ending);
    PathBuf::from(name)
}

/// Moves the signature files of `from` beside `to`. One that `from` lacks is deleted there, so that
/// `to` never has another program's.
fn move_signatures(from: &Path, to: &Path) -> std::io::Result<()> {
    for ending in [MINISIG, MINISIG2] {
        let to = signature(to, ending);
        match std::fs::rename(signature(from, ending), &to) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::remove_file(&to).ok();
            }
            moved => moved?,
        }
    }
    Ok(())
}

fn remove_signatures(program: &Path) {
    for ending in [MINISIG, MINISIG2] {
        std::fs::remove_file(signature(program, ending)).ok();
    }
}

/// Whether this process runs `file`.
fn runs_from(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let exe = if cfg!(target_os = "linux") {
        std::fs::metadata("/proc/self/exe")
    } else {
        std::env::current_exe().and_then(std::fs::metadata)
    };
    match (exe, file.metadata()) {
        (Ok(exe), Ok(file)) => exe.dev() == file.dev() && exe.ino() == file.ino(),
        _ => false,
    }
}

/// The installed program: the first argument of a program the check runs (it passes its own path
/// there), this program otherwise.
pub fn installed() -> PathBuf {
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_default()
}

/// Names this process after the installed program. [`exec`] runs the verified file through
/// `/proc/self/fd/N`, and the kernel names a process after the last part of the path it started
/// from, which shows it as `N` in `ps`, `top` and the service manager. Called first thing, before
/// any thread copies the name.
#[cfg(target_os = "linux")]
pub fn keep_name() {
    name_after(&installed());
}

/// Names the calling thread, the process's when it is the main one, after `program`'s file name, as
/// much of it as the kernel keeps (15 bytes).
#[cfg(target_os = "linux")]
fn name_after(program: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Some(name) = program.file_name().map(OsStrExt::as_bytes) else {
        return;
    };
    if let Ok(name) = std::ffi::CString::new(&name[..name.len().min(15)]) {
        rustix::thread::set_name(&name).ok();
    }
}

/// Runs the verified `file` in this process with this process's arguments, through the open file
/// so that what runs is what was verified. Returns only when that fails.
#[cfg(target_os = "linux")]
pub fn exec(file: &File) -> std::io::Error {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let installed = installed();
    std::process::Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .arg0(&installed)
        .args(std::env::args_os().skip(1))
        .exec()
}

/// Runs the installed program again in this process with the same arguments: its check decides
/// which version runs. Returns only when that fails.
pub fn relaunch() -> std::io::Error {
    use std::os::unix::process::CommandExt as _;
    let installed = installed();
    std::process::Command::new(&installed)
        .arg0(&installed)
        .args(std::env::args_os().skip(1))
        .exec()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    /// A program run through its open file keeps the name of the installed program, not the file
    /// descriptor's number.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_run_through_its_file_keeps_its_name() {
        let named = |program: &'static str| {
            // On a thread of its own: the test harness's threads keep their names
            std::thread::spawn(move || {
                super::name_after(std::path::Path::new(program));
                std::fs::read_to_string("/proc/thread-self/comm").expect("comm")
            })
            .join()
            .expect("thread")
        };
        assert_eq!(named("/usr/local/bin/nett-hub"), "nett-hub\n");
        assert_eq!(
            named("/opt/a-program-with-a-long-name"),
            "a-program-with-\n"
        );
    }

    use nett_trust::signing::ReleaseKeyPair;

    use super::*;

    const TARGET: &str = "hub-x86_64-unknown-linux-musl";

    struct Dir {
        _tmp: tempfile::TempDir,
        pair: ReleaseKeyPair,
        staged: Staged,
    }

    fn dir(current: &str) -> Dir {
        let tmp = tempfile::Builder::new()
            .prefix("nett-launch-")
            .tempdir()
            .expect("temp dir");
        let pair = ReleaseKeyPair::generate().expect("key");
        let staged = Staged {
            keys: ReleaseKeys::parse(&pair.public_keys()).expect("keys"),
            target: TARGET.into(),
            current: current.parse().expect("version"),
            dir: tmp.path().to_path_buf(),
            name: "nett-hub",
        };
        Dir {
            _tmp: tmp,
            pair,
            staged,
        }
    }

    impl Dir {
        /// Places `bytes`, signed as `version` for `target`, as the next program.
        fn offer(&self, version: &str, target: &str, bytes: &[u8]) {
            let version: Version = version.parse().expect("version");
            std::fs::write(self.staged.incoming(), bytes).expect("write");
            let signatures = self.pair.sign_program(version, target, bytes);
            self.staged.place(version, &signatures).expect("place");
        }

        fn check(&self, start: bool) -> Option<Version> {
            match self.staged.check(start, &|| {}) {
                Check::Itself => None,
                Check::Newer { version, .. } => Some(version),
            }
        }

        fn has(&self, name: &str) -> bool {
            self.staged.dir.join(name).exists()
        }
    }

    fn v(s: &str) -> Option<Version> {
        Some(s.parse().expect("version"))
    }

    #[test]
    fn a_newer_signed_program_for_this_target_runs() {
        let d = dir("0.5.0");
        assert_eq!(d.check(true), None, "nothing placed yet");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        assert_eq!(d.check(false), v("0.5.1"));
        assert_eq!(d.check(true), v("0.5.1"));
        for name in ["nett-hub", "nett-hub.minisig", "nett-hub.minisig2"] {
            assert!(d.has(name), "{name}");
        }
        for name in [
            "nett-hub.new",
            "nett-hub.new.minisig",
            "nett-hub.new.minisig2",
        ] {
            assert!(!d.has(name), "{name}");
        }
    }

    #[test]
    fn a_program_that_does_not_verify_does_not_run() {
        // Another target's program
        let d = dir("0.5.0");
        d.offer("0.5.1", "x86_64-unknown-linux-musl", b"node program");
        assert_eq!(d.check(false), None);
        assert!(
            d.has("nett-hub"),
            "a command other than the service's start leaves it"
        );
        assert_eq!(d.check(true), None);
        assert!(!d.has("nett-hub"), "the service's start removes it");

        // Changed after it was signed, with the version before it back in its place
        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        d.offer("0.5.2", TARGET, b"program 0.5.2");
        std::fs::write(d.staged.program(), b"something else").expect("write");
        assert_eq!(d.check(true), v("0.5.1"));
        assert!(!d.has("nett-hub.previous"));

        // Signed by a key this program does not trust
        let d = dir("0.5.0");
        let other = ReleaseKeyPair::generate().expect("key");
        std::fs::write(d.staged.incoming(), b"program").expect("write");
        let version = "0.5.1".parse().expect("version");
        d.staged
            .place(version, &other.sign_program(version, TARGET, b"program"))
            .expect("place");
        assert_eq!(d.check(true), None);
        assert!(!d.has("nett-hub"));
    }

    /// Both signatures decide, each on its own: with one of them gone or of another program, the
    /// one before runs. A program placed by a release that knew one kind has no second one, and
    /// none of another program is left beside it.
    #[test]
    fn a_program_runs_only_with_both_its_signatures() {
        for ending in [MINISIG, MINISIG2] {
            let d = dir("0.5.0");
            d.offer("0.5.1", TARGET, b"program 0.5.1");
            d.offer("0.5.2", TARGET, b"program 0.5.2");
            std::fs::remove_file(signature(&d.staged.program(), ending)).expect("remove");
            assert_eq!(d.check(true), v("0.5.1"), "without .{ending}");

            d.offer("0.5.2", TARGET, b"program 0.5.2");
            std::fs::copy(
                signature(&d.staged.previous(), ending),
                signature(&d.staged.program(), ending),
            )
            .expect("copy");
            assert_eq!(d.check(true), v("0.5.1"), "with another .{ending}");
        }

        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        d.offer("0.5.2", TARGET, b"program 0.5.2");
        std::fs::remove_file(signature(&d.staged.program(), MINISIG2)).expect("remove");
        d.offer("0.5.3", TARGET, b"program 0.5.3");
        assert!(d.has("nett-hub.previous.minisig"));
        assert!(!d.has("nett-hub.previous.minisig2"));
    }

    #[test]
    fn an_installed_program_as_new_or_newer_wins() {
        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        d.offer("0.5.2", TARGET, b"program 0.5.2");
        let newer = Staged {
            current: "0.5.2".parse().expect("version"),
            keys: d.staged.keys.clone(),
            target: TARGET.into(),
            dir: d.staged.dir.clone(),
            name: "nett-hub",
        };
        assert!(matches!(newer.check(false, &|| {}), Check::Itself));
        assert!(d.has("nett-hub"), "only the service's start deletes");
        assert!(matches!(newer.check(true, &|| {}), Check::Itself));
        for name in [
            "nett-hub",
            "nett-hub.minisig",
            "nett-hub.minisig2",
            "nett-hub.previous",
            "nett-hub.previous.minisig",
            "nett-hub.previous.minisig2",
        ] {
            assert!(!d.has(name), "{name}");
        }
    }

    #[test]
    fn a_new_version_that_does_not_settle_goes_back_to_the_one_before() {
        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        d.offer("0.5.2", TARGET, b"program 0.5.2");
        let rolled_back = Cell::new(0);
        let check = || match d
            .staged
            .check(true, &|| rolled_back.set(rolled_back.get() + 1))
        {
            Check::Itself => None,
            Check::Newer { version, .. } => Some(version),
        };
        for _ in 0..MAX_STARTS {
            assert_eq!(check(), v("0.5.2"));
        }
        assert_eq!(check(), v("0.5.1"), "the fourth start runs the one before");
        assert_eq!(rolled_back.get(), 1);
        assert_eq!(
            d.staged.pending(),
            None,
            "the version before has settled already"
        );
        let failed =
            crate::upgrade_state::failure(&d.staged.dir, "0.5.2".parse().expect("version"))
                .expect("failed version");
        assert!(
            failed.contains("started 3 times without settling"),
            "{failed:?}"
        );
        assert_eq!(check(), v("0.5.1"), "and keeps running it");
        assert_eq!(
            std::fs::read(d.staged.program()).expect("read"),
            b"program 0.5.1"
        );
    }

    #[test]
    fn without_a_version_before_it_the_installed_program_runs_again() {
        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        for _ in 0..MAX_STARTS {
            assert_eq!(d.check(true), v("0.5.1"));
        }
        assert_eq!(d.check(true), None);
        assert!(!d.has("nett-hub") && !d.has("nett-hub.minisig"));
    }

    #[test]
    fn a_version_that_settles_is_no_longer_counted() {
        let d = dir("0.5.0");
        d.offer("0.5.1", TARGET, b"program 0.5.1");
        assert_eq!(d.check(true), v("0.5.1"));
        let running = Staged {
            current: "0.5.1".parse().expect("version"),
            keys: d.staged.keys.clone(),
            target: TARGET.into(),
            dir: d.staged.dir.clone(),
            name: "nett-hub",
        };
        assert_eq!(running.pending(), v("0.5.1"));
        assert!(running.settled());
        assert!(!running.settled(), "once");
        for _ in 0..MAX_STARTS + 2 {
            assert_eq!(d.check(true), v("0.5.1"));
        }
    }
}
