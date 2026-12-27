use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run_ket(dir: &Path, key_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(args)
        .current_dir(dir)
        .env("KET_KEY_HOME", key_home)
        .output()
        .expect("run ket binary")
}

#[test]
fn cli_migration_register_verify_status_and_bottom_up_cutover_persist_across_invocations() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("pricing.ts"),
        "export function tax(n: number): number { return Math.floor(n * 0.08); }\nexport function total(n: number): number { return n + tax(n); }\n",
    )
    .unwrap();
    fs::write(
        root.join("pricing_rs.rs"),
        "pub fn tax(n: i64) -> i64 {\n    n * 8 / 100\n}\n\npub fn total(n: i64) -> i64 {\n    n + tax(n)\n}\n",
    )
    .unwrap();

    let init = run_ket(root, key_home.path(), &["init", ".", "--actor", "alice"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let reg = run_ket(
        root,
        key_home.path(),
        &[
            "migration",
            "register",
            "--module",
            "pricing",
            "--target-lang",
            "rs",
            "--target-module",
            "pricing_rs",
        ],
    );
    assert!(
        reg.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&reg.stderr)
    );
    assert!(root.join(".ket/migrations.json").is_file());

    let blocked_unverified = run_ket(
        root,
        key_home.path(),
        &["migration", "cutover", "pricing::tax"],
    );
    assert!(
        !blocked_unverified.status.success(),
        "cutover must fail closed before verification"
    );

    for sym in ["pricing::tax", "pricing::total"] {
        let ver = run_ket(
            root,
            key_home.path(),
            &["migration", "verify", sym, "--passed", "true", "--note", "differential ok"],
        );
        assert!(
            ver.status.success(),
            "verify {sym} failed: {}",
            String::from_utf8_lossy(&ver.stderr)
        );
    }

    let blocked_dep = run_ket(
        root,
        key_home.path(),
        &["migration", "cutover", "pricing::total"],
    );
    assert!(
        !blocked_dep.status.success(),
        "caller cutover must fail closed while callee is not cut over"
    );
    let err_text = String::from_utf8_lossy(&blocked_dep.stderr);
    assert!(
        err_text.contains("fn_pricing_tax"),
        "expected blocking dependency in stderr: {err_text}"
    );

    let status_before = run_ket(root, key_home.path(), &["migration", "status", "--json"]);
    assert!(status_before.status.success());
    let parsed_before: Value = serde_json::from_slice(&status_before.stdout).unwrap();
    assert_eq!(parsed_before["summary"]["total"], 2);
    assert_eq!(parsed_before["summary"]["equivalent"], 2);
    assert_eq!(parsed_before["summary"]["cutover"], 0);

    let cut_mod = run_ket(
        root,
        key_home.path(),
        &["migration", "cutover", "--module", "pricing"],
    );
    assert!(
        cut_mod.status.success(),
        "bottom-up module cutover failed: {}",
        String::from_utf8_lossy(&cut_mod.stderr)
    );

    let status_after = run_ket(root, key_home.path(), &["migration", "status", "--json"]);
    assert!(status_after.status.success());
    let parsed_after: Value = serde_json::from_slice(&status_after.stdout).unwrap();
    assert_eq!(parsed_after["summary"]["cutover"], 2);
}

#[test]
fn cli_migration_unpaired_target_fails_closed_on_verify_and_cutover() {
    let dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("pricing.ts"),
        "export function tax(n: number): number { return Math.floor(n * 0.08); }\n",
    )
    .unwrap();

    let init = run_ket(root, key_home.path(), &["init", ".", "--actor", "alice"]);
    assert!(init.status.success());

    let reg = run_ket(
        root,
        key_home.path(),
        &["migration", "register", "pricing::tax", "--target-lang", "rs"],
    );
    assert!(reg.status.success());

    let verify_unpaired = run_ket(
        root,
        key_home.path(),
        &["migration", "verify", "pricing::tax", "--passed", "true"],
    );
    assert!(
        !verify_unpaired.status.success(),
        "unpaired migration must fail closed on verify"
    );

    let cutover_unpaired = run_ket(
        root,
        key_home.path(),
        &["migration", "cutover", "pricing::tax"],
    );
    assert!(
        !cutover_unpaired.status.success(),
        "unpaired migration must fail closed on cutover"
    );
}
