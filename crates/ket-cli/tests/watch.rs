use std::fs;
use std::process::Command;

#[test]
fn watch_reports_local_and_remote_changes_and_only_syncs_on_request() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("ket-home");
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_ket"))
            .args(args)
            .current_dir(tmp.path())
            .env("KET_HOME", &home)
            .env_remove("KET_SIGNING_KEY")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    run(&["init", "src"]);
    run(&["open", "src", "local"]);
    run(&["open", "src", "peer"]);
    let incoming = tmp.path().join("local/image.png");
    let dirty = tmp.path().join("local/config.json");
    fs::write(&dirty, "{}").unwrap();
    fs::write(tmp.path().join("peer/image.png"), [255, 0, 1]).unwrap();
    run(&["land", "peer", "--src", "src"]);
    let status = run(&["watch", "src", "local", "--once"]);
    assert!(status.contains("config.json"));
    assert!(status.contains("Incoming changes"));
    assert!(!incoming.exists());
    let report = run(&["watch", "src", "local", "--once", "--sync"]);
    assert!(report.contains("Synced F1"));
    assert_eq!(fs::read(incoming).unwrap(), [255, 0, 1]);
    assert_eq!(fs::read(dirty).unwrap(), b"{}");
    for artifact in [
        "daemon.json",
        "daemon.lock",
        "daemon.start.lock",
        "daemon.log",
    ] {
        assert!(
            !tmp.path().join("src/.ket").join(artifact).exists(),
            "standalone one-shot watch must not create .ket/{artifact}"
        );
    }
}
