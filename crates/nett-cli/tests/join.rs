//! Token sources for the standalone join command and container entry point.

use std::process::Command;

#[test]
fn join_prefers_an_explicit_token_and_keeps_both_inputs_out_of_errors() {
    let dir = tempfile::tempdir().expect("join directory");
    let from_env = "private-sample-token";
    let explicit = "nett_enr_!";
    for (argument, expected) in [
        (None, "this is not a nett_enr_ token"),
        (Some(explicit), "the token is damaged"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_nett"))
            .arg("join")
            .arg("--dir")
            .arg(dir.path())
            .args(argument)
            .env_remove("NETT_STATE_DIR")
            .env("NETT_TOKEN", from_env)
            .output()
            .expect("run join");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
        for output in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(output);
            assert!(!text.contains(from_env) && !text.contains(explicit));
        }
        assert!(!dir.path().join("hub.json").exists());
    }
}
