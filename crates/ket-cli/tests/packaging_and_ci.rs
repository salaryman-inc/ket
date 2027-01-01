//! Automated verification of GitHub Actions workflow hardening invariants,
//! multi-OS CI & release configuration, durable LMS/HSS signing workflow guards,
//! Cargo binstall metadata, Homebrew formula integrity, and end-to-end installer
//! checksum + RFC 8554 LMS/HSS attestation enforcement.

use sha2::{Digest, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sha512_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn is_forty_hex_chars(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn create_signed_release_attestation(
    mirror: &Path,
    version: &str,
    key_id: &str,
) -> (PathBuf, PathBuf) {
    let work = mirror.parent().unwrap().join(format!("sign-ws-{key_id}"));
    let ket_home = mirror.parent().unwrap().join(format!("ket-home-{key_id}"));
    fs::create_dir_all(&work).unwrap();
    let ket_bin = PathBuf::from(env!("CARGO_BIN_EXE_ket"));

    let init = Command::new(&ket_bin)
        .current_dir(&work)
        .env("KET_HOME", &ket_home)
        .env_remove("GITHUB_ACTIONS")
        .args(["init", "--actor", "release-ci"])
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let key_file = work.join("lms-key.json");
    let pub_file = mirror.join(format!("ket-{version}-{key_id}.pub"));
    let keygen = Command::new(&ket_bin)
        .current_dir(&work)
        .env("KET_HOME", &ket_home)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "release",
            "keygen",
            ".",
            "--key-id",
            key_id,
            "--levels",
            "1",
            "--heights",
            "5",
            "--lmots",
            "w8",
            "--key-file",
            key_file.to_str().unwrap(),
            "--out",
            pub_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{keygen:?}");

    let att_file = mirror.join(format!("ket-{version}-attestation.json"));
    let sums_file = mirror.join("SHA512SUMS");
    let sign = Command::new(&ket_bin)
        .current_dir(&work)
        .env("KET_HOME", &ket_home)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "release",
            "sign",
            ".",
            "--tag",
            version,
            "--sha512sums",
            sums_file.to_str().unwrap(),
            "--key-file",
            key_file.to_str().unwrap(),
            "--out",
            att_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sign.status.success(), "{sign:?}");

    (att_file, pub_file)
}

#[test]
fn workflows_satisfy_security_audit_and_required_ruleset_checks() {
    let workflows_dir = repo_root().join(".github/workflows");
    let entries: Vec<PathBuf> = fs::read_dir(&workflows_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yml"))
        .collect();
    assert!(
        entries.len() >= 3,
        "expected ci.yml, pages.yml, and release.yml in .github/workflows/"
    );

    for path in &entries {
        let content = fs::read_to_string(path).unwrap();
        let rel = path.file_name().unwrap().to_string_lossy();
        assert!(
            content.lines().any(|line| line == "permissions: {}"),
            "{rel} must set top-level `permissions: {{}}`"
        );
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            assert!(
                !trimmed.starts_with("pull_request_target:"),
                "{rel}:{} forbids pull_request_target",
                idx + 1
            );
            for forbidden in [
                "github.event.pull_request.",
                "github.event.issue.",
                "github.event.comment.",
                "github.event.review.",
                "github.event.head_commit.",
                "github.event.commits.",
            ] {
                assert!(
                    !trimmed.contains(forbidden),
                    "{rel}:{} forbids untrusted {forbidden} interpolation",
                    idx + 1
                );
            }
            if let Some(rest) = trimmed
                .strip_prefix("uses:")
                .or_else(|| trimmed.strip_prefix("- uses:"))
            {
                let spec = rest.trim().split('#').next().unwrap().trim();
                let (_, pinned_ref) = spec
                    .split_once('@')
                    .unwrap_or_else(|| panic!("{rel}:{} uses without @SHA: {spec}", idx + 1));
                assert!(
                    is_forty_hex_chars(pinned_ref),
                    "{rel}:{} action must be pinned to a 40-char commit SHA, found `{pinned_ref}`",
                    idx + 1
                );
            }
        }
        let checkout_count = content.matches("actions/checkout@").count();
        let persist_false_count = content.matches("persist-credentials: false").count();
        assert_eq!(
            checkout_count, persist_false_count,
            "{rel}: every actions/checkout must set persist-credentials: false"
        );
    }

    let ci = fs::read_to_string(workflows_dir.join("ci.yml")).unwrap();
    for required_check in [
        "name: Workflow Security Audit",
        "name: Linux CI (Full Suite & Lean 4)",
        "name: macOS CI (Clippy & OS Tests)",
        "name: Windows CI (Clippy & OS Tests)",
    ] {
        assert!(
            ci.contains(required_check),
            "ci.yml missing required job `{required_check}`"
        );
    }
    assert!(ci.contains("runs-on: ubuntu-latest"));
    assert!(ci.contains("runs-on: macos-latest"));
    assert!(ci.contains("runs-on: windows-latest"));
    assert!(ci.contains("KET_REQUIRE_LEAN_ORACLE: \"1\""));

    let nightly = fs::read_to_string(workflows_dir.join("nightly.yml")).unwrap();
    for expected in [
        "ubuntu-latest",
        "ubuntu-24.04-arm",
        "macos-latest",
        "windows-latest",
    ] {
        assert!(
            nightly.contains(expected),
            "nightly.yml missing matrix runner `{expected}`"
        );
    }

    let release = fs::read_to_string(workflows_dir.join("release.yml")).unwrap();
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ] {
        assert!(
            release.contains(target),
            "release.yml missing release target `{target}`"
        );
    }
    assert!(release.contains("SHA512SUMS"));
    assert!(release.contains("release manifest"));
    assert!(release.contains("release verify"));
    assert!(release.contains("release-signing-lms-"));
    assert!(release.contains("KET_RELEASE_SIGNING_ENDPOINT"));
    assert!(release.contains("KET_RELEASE_PINNED_PUBKEY"));
    assert!(release.contains("KET_FORBID_EPHEMERAL_STATE: \"1\""));
    assert!(release.contains("if: github.event_name == 'workflow_dispatch'"));
    assert!(release.contains("if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"));
    assert!(
        !release.contains("KEY_FILE=\"$TMP_DIR/lms-release-key.json\""),
        "release.yml must never reconstruct a reusable stateful LMS key in ephemeral $TMP_DIR"
    );
    assert!(
        !release.contains("base64 -d > \"$KEY_FILE\""),
        "release.yml must never decode a static signing secret to an ephemeral temp file"
    );
    assert!(
        !release.contains("KET_RELEASE_SIGNING_KEY: ${{ secrets.KET_RELEASE_SIGNING_KEY }}"),
        "release.yml must never expose raw static KET_RELEASE_SIGNING_KEY into ephemeral runner env"
    );
    let dryrun_section = release
        .split("Dry-run ephemeral LMS/HSS attestation self-test")
        .nth(1)
        .unwrap()
        .split("Sign and verify production release attestation")
        .next()
        .unwrap();
    assert!(
        !dryrun_section.contains("KET_RELEASE_SIGNING_ENDPOINT")
            && !dryrun_section.contains("KET_RELEASE_SIGNING_TOKEN")
            && !dryrun_section.contains("secrets."),
        "workflow_dispatch dry-run step must never touch production signing secrets or endpoints"
    );
}

#[test]
fn cargo_binstall_and_homebrew_templates_match_release_layout() {
    let root_toml = fs::read_to_string(repo_root().join("Cargo.toml")).unwrap();
    assert!(root_toml.contains("rust-version = \"1.101\""));

    let cli_toml = fs::read_to_string(repo_root().join("crates/ket-cli/Cargo.toml")).unwrap();
    assert!(cli_toml.contains("[package.metadata.binstall]"));
    assert!(cli_toml.contains("ket-v{ version }-{ target }.{ archive-format }"));
    assert!(cli_toml.contains("[package.metadata.binstall.overrides.x86_64-pc-windows-msvc]"));
    assert!(cli_toml.contains("pkg-fmt = \"zip\""));

    let formula = fs::read_to_string(repo_root().join("packaging/homebrew/ket.rb")).unwrap();
    for expected in [
        "class Ket < Formula",
        "ket-v#{version}-aarch64-apple-darwin.tar.gz",
        "ket-v#{version}-x86_64-apple-darwin.tar.gz",
        "ket-v#{version}-aarch64-unknown-linux-gnu.tar.gz",
        "ket-v#{version}-x86_64-unknown-linux-gnu.tar.gz",
        "bin.install \"ket\"",
        "bin.install \"ket-daemon\"",
        "test do",
        "ket --version",
        "ket-daemon --version",
    ] {
        assert!(
            formula.contains(expected),
            "packaging/homebrew/ket.rb missing `{expected}`"
        );
    }
    assert!(
        !formula.contains("service do"),
        "Homebrew formula must keep default installation standalone with no automatic service block"
    );

    let install_sh = fs::read_to_string(repo_root().join("packaging/install.sh")).unwrap();
    for expected in [
        "--version",
        "--dir",
        "--pubkey",
        "--verifier",
        "--require-attestation",
        "--allow-unverified-checksum-only",
        "KET_INSTALL_DIR",
        "KET_RELEASE_PUBKEY",
        "SHA512SUMS",
        "sha512SumsSha512",
        "sha512sum",
        "shasum -a 512",
    ] {
        assert!(
            install_sh.contains(expected),
            "packaging/install.sh missing `{expected}`"
        );
    }

    let install_ps1 = fs::read_to_string(repo_root().join("packaging/install.ps1")).unwrap();
    for expected in [
        "$Version",
        "$InstallDir",
        "$Pubkey",
        "$Verifier",
        "$RequireAttestation",
        "$AllowUnverifiedChecksumOnly",
        "KET_RELEASE_PUBKEY",
        "LOCALAPPDATA",
        "SHA512SUMS",
        "sha512SumsSha512",
        "System.Security.Cryptography.SHA512",
        "ZipFile",
    ] {
        assert!(
            install_ps1.contains(expected),
            "packaging/install.ps1 missing `{expected}`"
        );
    }
}

#[cfg(windows)]
fn run_powershell_installer(script: &Path, args: &[&str]) -> std::process::Output {
    Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-File")
        .arg(script)
        .args(args)
        .env_remove("KET_RELEASE_PUBKEY")
        .env_remove("KET_VERIFIER_BIN")
        .env_remove("KET_REQUIRE_ATTESTATION")
        .env_remove("KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY")
        .env_remove("KET_PINNED_RELEASE_PUBKEY_JSON")
        .output()
        .expect("invoke powershell installer")
}

#[cfg(windows)]
#[test]
fn windows_installer_verifies_sha512_and_lms_attestation_and_rejects_tampering() {
    let script = repo_root().join("packaging/install.ps1");
    let help = run_powershell_installer(&script, &["-Help"]);
    assert!(
        help.status.success(),
        "install.ps1 -Help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("-Version"));
    assert!(help_stdout.contains("-InstallDir"));
    assert!(help_stdout.contains("-Pubkey"));
    assert!(help_stdout.contains("-RequireAttestation"));

    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let stage = tmp.path().join("stage");
    let install_dir = tmp.path().join("installed");
    fs::create_dir_all(&mirror).unwrap();
    fs::create_dir_all(&stage).unwrap();

    let bin_src = PathBuf::from(env!("CARGO_BIN_EXE_ket"));
    let daemon_src = bin_src.with_file_name("ket-daemon.exe");
    assert!(
        daemon_src.is_file(),
        "expected bundled sibling ket-daemon.exe at {}",
        daemon_src.display()
    );
    fs::copy(&bin_src, stage.join("ket.exe")).unwrap();
    fs::copy(&daemon_src, stage.join("ket-daemon.exe")).unwrap();

    let version = "v0.2.0";
    let archive_name = format!("ket-{version}-x86_64-pc-windows-msvc.zip");
    let archive_path = mirror.join(&archive_name);
    let zip_cmd = Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-Command")
        .arg(format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory('{}', '{}')",
            stage.display(),
            archive_path.display()
        ))
        .output()
        .unwrap();
    assert!(
        zip_cmd.status.success(),
        "Compress-Archive failed: {}",
        String::from_utf8_lossy(&zip_cmd.stderr)
    );

    let archive_bytes = fs::read(&archive_path).unwrap();
    let valid_digest = sha512_hex(&archive_bytes);
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{valid_digest}  {archive_name}\n"),
    )
    .unwrap();

    let (att_file, pub_file) = create_signed_release_attestation(&mirror, version, "pinned-win");

    let ok_verified = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            install_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-Pubkey",
            pub_file.to_str().unwrap(),
            "-Verifier",
            bin_src.to_str().unwrap(),
            "-RequireAttestation",
            "-NoPathUpdate",
        ],
    );
    assert!(
        ok_verified.status.success(),
        "verified install.ps1 run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_verified.stdout),
        String::from_utf8_lossy(&ok_verified.stderr)
    );

    let installed_bin = install_dir.join("ket.exe");
    let installed_daemon = install_dir.join("ket-daemon.exe");
    assert!(installed_bin.exists());
    assert!(installed_daemon.exists());
    let ver_out = Command::new(&installed_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));
    let daemon_ver_out = Command::new(&installed_daemon).arg("--version").output().unwrap();
    assert!(daemon_ver_out.status.success());
    assert!(String::from_utf8_lossy(&daemon_ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    let no_pubkey_dir = tmp.path().join("no-pubkey-installed");
    let require_without_pubkey = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            no_pubkey_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-RequireAttestation",
            "-NoPathUpdate",
        ],
    );
    assert!(!require_without_pubkey.status.success());
    assert!(!no_pubkey_dir.join("ket.exe").exists());

    let no_verifier_dir = tmp.path().join("no-verifier-installed");
    let no_verifier = Command::new("powershell.exe")
        .arg("-NoProfile")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-File")
        .arg(&script)
        .args([
            "-Version",
            version,
            "-InstallDir",
            no_verifier_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-Pubkey",
            pub_file.to_str().unwrap(),
            "-NoPathUpdate",
        ])
        .env("PATH", r"C:\Windows\System32")
        .env_remove("KET_VERIFIER_BIN")
        .env_remove("KET_RELEASE_PUBKEY")
        .env_remove("KET_REQUIRE_ATTESTATION")
        .env_remove("KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY")
        .env_remove("KET_PINNED_RELEASE_PUBKEY_JSON")
        .output()
        .unwrap();
    assert!(
        !no_verifier.status.success(),
        "must refuse circular self-verification when no independent verifier exists"
    );
    assert!(!no_verifier_dir.join("ket.exe").exists());

    let wrong_pub_dir = tmp.path().join("wrong-pub-installed");
    let (_, other_pub) = create_signed_release_attestation(&mirror, version, "other-win");
    let _ = create_signed_release_attestation(&mirror, version, "pinned-win-2");
    let wrong_pub = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            wrong_pub_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-Pubkey",
            other_pub.to_str().unwrap(),
            "-Verifier",
            bin_src.to_str().unwrap(),
            "-RequireAttestation",
            "-NoPathUpdate",
        ],
    );
    assert!(
        !wrong_pub.status.success(),
        "wrong pinned pubkey must fail closed"
    );
    assert!(!wrong_pub_dir.join("ket.exe").exists());

    let (_, restored_pub) = create_signed_release_attestation(&mirror, version, "pinned-win-3");
    let orig_att = fs::read_to_string(&att_file).unwrap();
    let mut bad_sig_json: serde_json::Value = serde_json::from_str(&orig_att).unwrap();
    let mut sig_hex = bad_sig_json["hssSignatureHex"].as_str().unwrap().to_string();
    sig_hex.replace_range(0..2, if sig_hex.starts_with("00") { "ff" } else { "00" });
    bad_sig_json["hssSignatureHex"] = serde_json::Value::String(sig_hex);
    fs::write(&att_file, serde_json::to_vec_pretty(&bad_sig_json).unwrap()).unwrap();

    let bad_sig_dir = tmp.path().join("bad-sig-installed");
    let bad_sig = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            bad_sig_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-Pubkey",
            restored_pub.to_str().unwrap(),
            "-Verifier",
            bin_src.to_str().unwrap(),
            "-RequireAttestation",
            "-NoPathUpdate",
        ],
    );
    assert!(
        !bad_sig.status.success(),
        "tampered attestation signature must fail closed"
    );
    assert!(!bad_sig_dir.join("ket.exe").exists());

    fs::write(&att_file, &orig_att).unwrap();
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{valid_digest}  {archive_name}\n# tampered comment\n"),
    )
    .unwrap();
    let bad_sums_bind_dir = tmp.path().join("bad-sums-bind-installed");
    let bad_sums_bind = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            bad_sums_bind_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-Pubkey",
            restored_pub.to_str().unwrap(),
            "-Verifier",
            bin_src.to_str().unwrap(),
            "-RequireAttestation",
            "-NoPathUpdate",
        ],
    );
    assert!(
        !bad_sums_bind.status.success(),
        "tampered SHA512SUMS breaking sha512SumsSha512 binding must fail closed"
    );
    assert!(!bad_sums_bind_dir.join("ket.exe").exists());

    let bad_install_dir = tmp.path().join("bad-installed");
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{}  {archive_name}\n", "0".repeat(128)),
    )
    .unwrap();
    let tampered = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            bad_install_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-AllowUnverifiedChecksumOnly",
            "-NoPathUpdate",
        ],
    );
    assert!(
        !tampered.status.success(),
        "tampered checksum must fail closed"
    );
    assert!(
        !bad_install_dir.join("ket.exe").exists(),
        "tampered binary must never be installed"
    );

    fs::write(mirror.join("SHA512SUMS"), "").unwrap();
    let missing = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            bad_install_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-AllowUnverifiedChecksumOnly",
            "-NoPathUpdate",
        ],
    );
    assert!(
        !missing.status.success(),
        "missing SHA512SUMS entry must fail closed"
    );
}

#[cfg(unix)]
fn unix_host_target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        (os, arch) => panic!("unsupported test host {os}/{arch}"),
    }
}

#[cfg(unix)]
fn run_unix_installer(script: &Path, args: &[&str]) -> std::process::Output {
    Command::new("sh")
        .arg(script)
        .args(args)
        .env_remove("KET_RELEASE_PUBKEY")
        .env_remove("KET_VERIFIER_BIN")
        .env_remove("KET_REQUIRE_ATTESTATION")
        .env_remove("KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY")
        .env_remove("KET_PINNED_RELEASE_PUBKEY_JSON")
        .output()
        .expect("invoke sh installer")
}

#[cfg(unix)]
#[test]
fn unix_installer_verifies_sha512_and_lms_attestation_and_rejects_tampering() {
    let script = repo_root().join("packaging/install.sh");
    let help = run_unix_installer(&script, &["--help"]);
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("--version"));
    assert!(help_stdout.contains("--dir"));
    assert!(help_stdout.contains("--pubkey"));
    assert!(help_stdout.contains("--require-attestation"));

    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let stage = tmp.path().join("stage");
    let install_dir = tmp.path().join("installed");
    fs::create_dir_all(&mirror).unwrap();
    fs::create_dir_all(&stage).unwrap();

    let bin_src = PathBuf::from(env!("CARGO_BIN_EXE_ket"));
    let daemon_src = bin_src.with_file_name("ket-daemon");
    assert!(
        daemon_src.is_file(),
        "expected bundled sibling ket-daemon at {}",
        daemon_src.display()
    );
    fs::copy(&bin_src, stage.join("ket")).unwrap();
    fs::copy(&daemon_src, stage.join("ket-daemon")).unwrap();

    let version = "v0.2.0";
    let target = unix_host_target();
    let archive_name = format!("ket-{version}-{target}.tar.gz");
    let archive_path = mirror.join(&archive_name);
    let tar_out = Command::new("tar")
        .arg("-czf")
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage)
        .arg("ket")
        .arg("ket-daemon")
        .output()
        .unwrap();
    assert!(
        tar_out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&tar_out.stderr)
    );

    let archive_bytes = fs::read(&archive_path).unwrap();
    let valid_digest = sha512_hex(&archive_bytes);
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{valid_digest}  {archive_name}\n"),
    )
    .unwrap();

    let (att_file, pub_file) = create_signed_release_attestation(&mirror, version, "pinned-unix");

    let base_url = format!("file://{}", mirror.display());
    let ok = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            install_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--pubkey",
            pub_file.to_str().unwrap(),
            "--verifier",
            bin_src.to_str().unwrap(),
            "--require-attestation",
        ],
    );
    assert!(
        ok.status.success(),
        "verified install.sh run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let installed_bin = install_dir.join("ket");
    let installed_daemon = install_dir.join("ket-daemon");
    assert!(installed_bin.exists());
    assert!(installed_daemon.exists());
    let ver_out = Command::new(&installed_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));
    let daemon_ver_out = Command::new(&installed_daemon).arg("--version").output().unwrap();
    assert!(daemon_ver_out.status.success());
    assert!(String::from_utf8_lossy(&daemon_ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    let no_pubkey_dir = tmp.path().join("no-pubkey");
    let req_without_pub = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            no_pubkey_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--require-attestation",
        ],
    );
    assert!(!req_without_pub.status.success());
    assert!(!no_pubkey_dir.join("ket").exists());

    let no_verifier_dir = tmp.path().join("no-verifier");
    let no_verifier = Command::new("sh")
        .arg(&script)
        .args([
            "--version",
            version,
            "--dir",
            no_verifier_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--pubkey",
            pub_file.to_str().unwrap(),
        ])
        .env("PATH", "/usr/bin:/bin")
        .env_remove("KET_VERIFIER_BIN")
        .env_remove("KET_RELEASE_PUBKEY")
        .env_remove("KET_REQUIRE_ATTESTATION")
        .env_remove("KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY")
        .env_remove("KET_PINNED_RELEASE_PUBKEY_JSON")
        .output()
        .unwrap();
    assert!(
        !no_verifier.status.success(),
        "must refuse circular self-verification when no independent verifier exists"
    );
    assert!(!no_verifier_dir.join("ket").exists());

    let orig_att = fs::read_to_string(&att_file).unwrap();
    let mut bad_sig_json: serde_json::Value = serde_json::from_str(&orig_att).unwrap();
    let mut sig_hex = bad_sig_json["hssSignatureHex"].as_str().unwrap().to_string();
    sig_hex.replace_range(0..2, if sig_hex.starts_with("00") { "ff" } else { "00" });
    bad_sig_json["hssSignatureHex"] = serde_json::Value::String(sig_hex);
    fs::write(&att_file, serde_json::to_vec_pretty(&bad_sig_json).unwrap()).unwrap();

    let bad_sig_dir = tmp.path().join("bad-sig");
    let bad_sig = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            bad_sig_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--pubkey",
            pub_file.to_str().unwrap(),
            "--verifier",
            bin_src.to_str().unwrap(),
            "--require-attestation",
        ],
    );
    assert!(!bad_sig.status.success());
    assert!(!bad_sig_dir.join("ket").exists());

    fs::write(&att_file, &orig_att).unwrap();
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{valid_digest}  {archive_name}\n# tampered comment\n"),
    )
    .unwrap();
    let bad_bind_dir = tmp.path().join("bad-bind");
    let bad_bind = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            bad_bind_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--pubkey",
            pub_file.to_str().unwrap(),
            "--verifier",
            bin_src.to_str().unwrap(),
            "--require-attestation",
        ],
    );
    assert!(!bad_bind.status.success());
    assert!(!bad_bind_dir.join("ket").exists());

    let bad_install_dir = tmp.path().join("bad-installed");
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{}  {archive_name}\n", "0".repeat(128)),
    )
    .unwrap();
    let tampered = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            bad_install_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--allow-unverified-checksum-only",
        ],
    );
    assert!(
        !tampered.status.success(),
        "tampered checksum must fail closed"
    );
    assert!(
        !bad_install_dir.join("ket").exists(),
        "tampered binary must never be installed"
    );

    fs::write(mirror.join("SHA512SUMS"), "").unwrap();
    let missing = run_unix_installer(
        &script,
        &[
            "--version",
            version,
            "--dir",
            bad_install_dir.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--allow-unverified-checksum-only",
        ],
    );
    assert!(
        !missing.status.success(),
        "missing SHA512SUMS entry must fail closed"
    );
}

#[test]
fn ket_server_deployment_packaging_and_release_artifacts_are_hardened() {
    let root = repo_root();

    let dockerfile = fs::read_to_string(root.join("packaging/server/Dockerfile")).unwrap();
    for expected in [
        "FROM rust:",
        "cargo build --release --locked -p ket-server",
        "gcr.io/distroless/cc-debian12:nonroot",
        "USER nonroot:nonroot",
        "ENTRYPOINT [\"/usr/local/bin/ket-server\"]",
    ] {
        assert!(
            dockerfile.contains(expected),
            "packaging/server/Dockerfile missing `{expected}`"
        );
    }

    let unit = fs::read_to_string(root.join("packaging/server/ket-server.service")).unwrap();
    for expected in [
        "User=ket",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "--database-url sqlite://",
    ] {
        assert!(
            unit.contains(expected),
            "packaging/server/ket-server.service missing `{expected}`"
        );
    }

    let compose = fs::read_to_string(root.join("packaging/server/docker-compose.yml")).unwrap();
    for expected in [
        "postgres:",
        "minio:",
        "ket-server:",
        "caddy:",
        "KET_SERVER_DATABASE_URL:",
        "no-new-privileges:true",
        "read_only: true",
    ] {
        assert!(
            compose.contains(expected),
            "packaging/server/docker-compose.yml missing `{expected}`"
        );
    }

    let caddyfile = fs::read_to_string(root.join("packaging/server/Caddyfile")).unwrap();
    assert!(caddyfile.contains("reverse_proxy ket-server:4180"));
    assert!(caddyfile.contains("flush_interval -1"));

    let guide = fs::read_to_string(root.join("docs/self-hosting-ket-server.md")).unwrap();
    for expected in [
        "ket server org create",
        "ket server repo create",
        "ket server actor enroll",
        "ket server token issue",
        "--database-url",
        "--migrate-from-json",
    ] {
        assert!(
            guide.contains(expected),
            "docs/self-hosting-ket-server.md missing `{expected}`"
        );
    }

    let release = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(
        release.contains("-p ket-cli -p ket-daemon -p ket-server"),
        "release.yml must build ket-daemon and ket-server alongside ket-cli"
    );
    assert!(
        release.contains("ket ket-daemon ket-lang-hcl"),
        "release.yml must package ket-daemon in Unix CLI distribution archive"
    );
    assert!(
        release.contains("ket-daemon.exe"),
        "release.yml must package ket-daemon.exe in Windows CLI distribution archive"
    );
    assert!(
        release.contains("ket-server-${RELEASE_TAG}-${TARGET}.tar.gz"),
        "release.yml must package Unix ket-server archives"
    );
    assert!(
        release.contains("ket-server-$env:RELEASE_TAG-$env:TARGET.zip"),
        "release.yml must package Windows ket-server archives"
    );
}
