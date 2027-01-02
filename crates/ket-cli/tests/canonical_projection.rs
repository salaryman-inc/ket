//! End-to-end CLI tests for explicit canonical projection mode (`#323`) across
//! `ket checkout`, `ket export`, `ket git-export`, and `ket open`.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run_ket(cwd: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(cwd)
        .args(args)
        .env("KET_HOME", home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_OUTPUT_FORMAT")
        .output()
        .unwrap()
}

fn ket_ok(cwd: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_ket(cwd, home, args);
    assert!(
        out.status.success(),
        "ket {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn git_show(repo: &Path, spec: &str) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["show", spec])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git show {spec} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn cli_checkout_export_and_git_export_honor_explicit_canonical_and_preserved_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();

    fs::write(
        home_a.join("settings.json"),
        r#"{"schemaVersion":1,"settings":{"output.color":"never","output.verbosity":"verbose"}}"#,
    )
    .unwrap();
    fs::write(
        home_b.join("settings.json"),
        r#"{"schemaVersion":1,"settings":{"output.color":"always","output.verbosity":"compact"}}"#,
    )
    .unwrap();

    let raw_rust = "pub fn total(a:i32,b:i32)->i32{let s=a+b;if s>0{return s*2;}0}\n";
    let raw_typescript = "export function total(a:number,b:number):number{if(a+b>0){return (a+b)*2}return 0;}\n";
    fs::write(repo.join("src/lib.rs"), raw_rust).unwrap();
    fs::write(repo.join("src/lib.ts"), raw_typescript).unwrap();
    fs::write(repo.join("rustfmt.toml"), "tab_spaces = 8\n").unwrap();
    fs::write(repo.join(".prettierrc"), "{\"tabWidth\": 8}\n").unwrap();

    ket_ok(&repo, &home_a, &["init", "--actor", "dev"]);

    let default_checkout = tmp.path().join("checkout_default");
    ket_ok(
        &repo,
        &home_a,
        &["checkout", "F0", "--out", default_checkout.to_str().unwrap()],
    );
    assert_eq!(
        fs::read_to_string(default_checkout.join("src/lib.rs")).unwrap(),
        raw_rust,
        "Unconfigured repo checkout must preserve existing default"
    );
    assert_eq!(
        fs::read_to_string(default_checkout.join("src/lib.ts")).unwrap(),
        raw_typescript,
        "Unconfigured repo checkout must preserve existing default"
    );

    let canonical_a = tmp.path().join("checkout_canon_a");
    let canonical_b = tmp.path().join("checkout_canon_b");
    let json_out = ket_ok(
        &repo,
        &home_a,
        &[
            "checkout",
            "F0",
            "--out",
            canonical_a.to_str().unwrap(),
            "--projection",
            "canonical",
            "--json",
        ],
    );
    let parsed: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["projectionMode"], "canonical");

    ket_ok(
        &repo,
        &home_b,
        &[
            "checkout",
            "F0",
            "--out",
            canonical_b.to_str().unwrap(),
            "--projection",
            "canonical",
        ],
    );

    let rs_a = fs::read_to_string(canonical_a.join("src/lib.rs")).unwrap();
    let rs_b = fs::read_to_string(canonical_b.join("src/lib.rs")).unwrap();
    let ts_a = fs::read_to_string(canonical_a.join("src/lib.ts")).unwrap();
    let ts_b = fs::read_to_string(canonical_b.join("src/lib.ts")).unwrap();
    assert_eq!(rs_a, rs_b, "Canonical Rust checkout must be independent of local user settings");
    assert_eq!(ts_a, ts_b, "Canonical TS checkout must be independent of local user settings");
    assert!(rs_a.contains("    let s = a + b;\n"), "{rs_a}");
    assert!(ts_a.contains("  if (a + b > 0) {\n"), "{ts_a}");

    let export_canon = tmp.path().join("export_canon");
    ket_ok(
        tmp.path(),
        &home_a,
        &[
            "export",
            repo.to_str().unwrap(),
            export_canon.to_str().unwrap(),
            "--projection",
            "canonical",
        ],
    );
    assert_eq!(
        fs::read_to_string(export_canon.join("src/lib.rs")).unwrap(),
        rs_a
    );
    assert_eq!(
        fs::read_to_string(export_canon.join("src/lib.ts")).unwrap(),
        ts_a
    );

    let git_preserved = tmp.path().join("git_preserved");
    ket_ok(
        tmp.path(),
        &home_a,
        &[
            "git-export",
            repo.to_str().unwrap(),
            git_preserved.to_str().unwrap(),
        ],
    );
    assert_eq!(git_show(&git_preserved, "HEAD:src/lib.rs"), raw_rust);
    assert_eq!(git_show(&git_preserved, "HEAD:src/lib.ts"), raw_typescript);

    let git_canonical = tmp.path().join("git_canonical");
    ket_ok(
        tmp.path(),
        &home_a,
        &[
            "git-export",
            repo.to_str().unwrap(),
            git_canonical.to_str().unwrap(),
            "--projection",
            "canonical",
        ],
    );
    assert_eq!(git_show(&git_canonical, "HEAD:src/lib.rs"), rs_a);
    assert_eq!(git_show(&git_canonical, "HEAD:src/lib.ts"), ts_a);

    let lens_canon = tmp.path().join("lens_canon");
    ket_ok(
        tmp.path(),
        &home_a,
        &[
            "open",
            repo.to_str().unwrap(),
            lens_canon.to_str().unwrap(),
            "--projection",
            "canonical",
        ],
    );
    assert_eq!(
        fs::read_to_string(lens_canon.join("src/lib.rs")).unwrap(),
        rs_a
    );
    assert!(ket_ok(&lens_canon, &home_a, &["status"]).contains("Working tree clean"));
}

#[test]
fn cli_tracked_project_config_and_unavailable_formatter_failure_handling() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();

    let raw_rust = "pub fn step(x:i32)->i32{x+1}\n";
    let raw_typescript = "export const step: (x: number) => number = (x) => x + 1;\n";
    fs::write(repo.join("src/lib.rs"), raw_rust).unwrap();
    fs::write(repo.join("src/lib.ts"), raw_typescript).unwrap();
    fs::write(
        repo.join("ket.projection.json"),
        r#"{
  "schemaVersion": 1,
  "defaultMode": "canonical",
  "rust": { "indentWidth": 2 },
  "typescript": { "semicolons": "as-needed", "arrowParens": "avoid" }
}"#,
    )
    .unwrap();

    ket_ok(&repo, &home, &["init", "--actor", "dev"]);

    let checkout_auto = tmp.path().join("checkout_auto");
    ket_ok(
        &repo,
        &home,
        &["checkout", "F0", "--out", checkout_auto.to_str().unwrap()],
    );
    assert_eq!(
        fs::read_to_string(checkout_auto.join("src/lib.rs")).unwrap(),
        "pub fn step(x: i32) -> i32 {\n  x + 1\n}\n"
    );
    assert_eq!(
        fs::read_to_string(checkout_auto.join("src/lib.ts")).unwrap(),
        "export const step: (x: number) => number = x => x + 1\n"
    );

    let checkout_preserved = tmp.path().join("checkout_preserved");
    ket_ok(
        &repo,
        &home,
        &[
            "checkout",
            "F0",
            "--out",
            checkout_preserved.to_str().unwrap(),
            "--projection",
            "preserved",
        ],
    );
    assert_eq!(
        fs::read_to_string(checkout_preserved.join("src/lib.rs")).unwrap(),
        raw_rust
    );

    let bad_cfg_path = tmp.path().join("unavailable_backend.json");
    let missing_bin = tmp.path().join("definitely_missing_rustfmt");
    fs::write(
        &bad_cfg_path,
        format!(
            "{{\"schemaVersion\":1,\"rust\":{{\"backend\":\"rustfmt\",\"backendVersion\":\"1.9.0-stable\",\"backendPath\":\"{}\"}}}}",
            missing_bin.display().to_string().replace('\\', "\\\\")
        ),
    )
    .unwrap();

    let failed_out = tmp.path().join("failed_checkout");
    let failed = run_ket(
        &repo,
        &home,
        &[
            "checkout",
            "F0",
            "--out",
            failed_out.to_str().unwrap(),
            "--projection",
            "canonical",
            "--projection-config",
            bad_cfg_path.to_str().unwrap(),
        ],
    );
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("unavailable") && stderr.contains("rustfmt"),
        "Expected clear unavailable rustfmt diagnostic, got: {stderr}"
    );
    assert!(
        !failed_out.exists(),
        "Failed canonical checkout must not leave a partial or empty output directory"
    );

    ket_ok(tmp.path(), &home, &["ingest", repo.to_str().unwrap()]);
    let git_preserved = tmp.path().join("git_preserved_ok");
    ket_ok(
        tmp.path(),
        &home,
        &[
            "git-export",
            repo.to_str().unwrap(),
            git_preserved.to_str().unwrap(),
            "--projection",
            "preserved",
        ],
    );
    assert_eq!(git_show(&git_preserved, "HEAD:src/lib.rs"), raw_rust);
}
