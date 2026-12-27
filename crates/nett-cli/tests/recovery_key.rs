//! `nett site recovery-key` on a site without a Hub (design/site.md section 3.2): what it says, and
//! which key files it leaves.

use std::path::Path;
use std::process::Command;

use nett_site::dir::SiteDir;
use nett_trust::keys::KeyKind;
use nett_trust::signing::RecoveryKeyPair;

/// Runs `nett site <args> --dir <dir>`; returns whether it succeeded, its output and its errors.
fn site(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nett"))
        .arg("site")
        .args(args)
        .arg("--dir")
        .arg(dir)
        .output()
        .expect("run");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let (success, out, err) = site(dir, args);
    assert!(success, "{args:?}: {out}{err}");
    out
}

fn kind(dir: &Path) -> KeyKind {
    let state = SiteDir::open(dir).expect("open").load().expect("load");
    state.trust_anchors.kind()
}

fn key_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .expect("the site directory")
        .map(|e| e.expect("entry").file_name().into_string().expect("name"))
        .filter(|n| n.starts_with("recovery") || n.starts_with("signer"))
        .collect();
    names.sort();
    names
}

/// The lines `nett keys` prints on two machines: any public keys.
const KEYS: &str =
    "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo";
const OTHER_KEYS: &str =
    "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw";

#[test]
fn an_earlier_site_gets_post_quantum_keys() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path().join("site");
    let earlier = RecoveryKeyPair::generate_earlier().expect("key");
    SiteDir::init_with(&dir, "https://nett.invalid", &earlier).expect("init");
    ok(&dir, &["add", "nas", "--keys", KEYS, "--yes"]);
    assert!(ok(&dir, &["signers"]).contains("`nett site recovery-key` gives it post-quantum ones"));

    // The key is offline, as it is on a computer that signs with its own key
    let offline = tmp.path().join("offline.pk8");
    std::fs::rename(dir.join("recovery.pk8"), &offline).expect("moved");
    let (success, _, err) = site(&dir, &["recovery-key", "--yes"]);
    assert!(
        !success && err.contains("--recovery <file> names a copy"),
        "{err}"
    );
    let other = tmp.path().join("other.key");
    let stranger = RecoveryKeyPair::generate().expect("key");
    std::fs::write(&other, &*stranger.to_file()).expect("other");
    let given = |path: &Path| path.to_str().expect("UTF-8").to_owned();
    let args = ["recovery-key", "--recovery", &given(&other), "--yes"];
    let (success, _, err) = site(&dir, &args);
    assert!(
        !success && err.contains("is not the recovery key of this site"),
        "{err}"
    );
    assert_eq!(kind(&dir), KeyKind::Earlier);

    let args = ["recovery-key", "--recovery", &given(&offline)];
    let (success, _, err) = site(&dir, &args);
    assert!(!success && err.contains("pass --yes"), "{err}");
    assert_eq!(
        key_files(&dir),
        ["recovery.key.new"],
        "kept for the next try"
    );
    assert_eq!(kind(&dir), KeyKind::Earlier);

    let args = ["recovery-key", "--recovery", &given(&offline), "--yes"];
    let said = ok(&dir, &args);
    for line in [
        "Every machine needs nett 0.20 or later",
        "~ trust anchors v1 -> v2, signed by the present and the new recovery key",
        "~ nas: node policy v1 -> v2, signed again with the new recovery key",
        "recovery.key and signs everything in this network",
        "Delete copies of the old one once every machine has applied the change.",
    ] {
        assert!(said.contains(line), "no `{line}` in: {said}");
    }
    assert_eq!(kind(&dir), KeyKind::Hybrid);
    assert_eq!(key_files(&dir), ["recovery.key"]);
    assert!(offline.exists(), "a copy elsewhere is the user's");
    // The site goes on with the new key
    ok(&dir, &["add", "mac", "--keys", OTHER_KEYS, "--yes"]);
}

/// Stopped after the site was saved, before the new key took its place: the next command that
/// changes something finishes it, and `recovery-key` itself does not replace the key again.
#[test]
fn a_replacement_that_stopped_halfway_is_finished() {
    let tmp = tempfile::tempdir().expect("temp dir");
    for next in [
        vec!["recovery-key", "--yes"],
        vec!["edge", "nas", "--none", "--yes"],
    ] {
        let dir = tmp.path().join(next[0]);
        ok(&dir, &["init"]);
        ok(&dir, &["add", "nas", "--keys", KEYS, "--yes"]);
        let present = std::fs::read(dir.join("recovery.key")).expect("key");
        ok(&dir, &["recovery-key", "--yes"]);
        let new = std::fs::read(dir.join("recovery.key")).expect("key");
        assert_ne!(present, new);
        std::fs::write(dir.join("recovery.key.new"), &new).expect("new");
        std::fs::write(dir.join("recovery.key"), &present).expect("present");

        let said = ok(&dir, &next);
        assert!(
            said.contains("finishing the `nett site recovery-key`"),
            "{said}"
        );
        assert_eq!(key_files(&dir), ["recovery.key"]);
        assert_eq!(std::fs::read(dir.join("recovery.key")).expect("key"), new);
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(state.trust_anchors.version, 2);
    }
}
