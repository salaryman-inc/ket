//! Automated verification of GitHub Actions workflow hardening invariants,
//! multi-OS CI & release configuration, Cargo binstall metadata, Homebrew
//! formula integrity, and end-to-end installer checksum enforcement.

use sha2::{Digest, Sha512};
use std::fs;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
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
        "name: Lean 4, Clippy & Workspace Tests",
        "name: Windows workspace persistence",
        "name: macOS Clippy & Workspace Tests",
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
    assert!(release.contains("release sign"));
    assert!(release.contains("release verify"));
    assert!(release.contains("KET_RELEASE_SIGNING_KEY"));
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
        "test do",
        "ket --version",
    ] {
        assert!(
            formula.contains(expected),
            "packaging/homebrew/ket.rb missing `{expected}`"
        );
    }

    let install_sh = fs::read_to_string(repo_root().join("packaging/install.sh")).unwrap();
    for expected in [
        "--version",
        "--dir",
        "KET_INSTALL_DIR",
        "SHA512SUMS",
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
        "LOCALAPPDATA",
        "SHA512SUMS",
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
        .output()
        .expect("invoke powershell installer")
}

#[cfg(windows)]
#[test]
fn windows_installer_verifies_sha512_and_rejects_tampering() {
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

    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let stage = tmp.path().join("stage");
    let install_dir = tmp.path().join("installed");
    fs::create_dir_all(&mirror).unwrap();
    fs::create_dir_all(&stage).unwrap();

    let bin_src = PathBuf::from(env!("CARGO_BIN_EXE_ket"));
    fs::copy(&bin_src, stage.join("ket.exe")).unwrap();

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

    let ok = run_powershell_installer(
        &script,
        &[
            "-Version",
            version,
            "-InstallDir",
            install_dir.to_str().unwrap(),
            "-BaseUrl",
            mirror.to_str().unwrap(),
            "-NoPathUpdate",
        ],
    );
    assert!(
        ok.status.success(),
        "valid install.ps1 run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let installed_bin = install_dir.join("ket.exe");
    assert!(installed_bin.exists());
    let ver_out = Command::new(&installed_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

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
#[test]
fn unix_installer_verifies_sha512_and_rejects_tampering() {
    let script = repo_root().join("packaging/install.sh");
    let help = Command::new("sh")
        .arg(&script)
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("--version"));
    assert!(help_stdout.contains("--dir"));

    let tmp = tempfile::tempdir().unwrap();
    let mirror = tmp.path().join("mirror");
    let stage = tmp.path().join("stage");
    let install_dir = tmp.path().join("installed");
    fs::create_dir_all(&mirror).unwrap();
    fs::create_dir_all(&stage).unwrap();

    let bin_src = PathBuf::from(env!("CARGO_BIN_EXE_ket"));
    fs::copy(&bin_src, stage.join("ket")).unwrap();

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

    let base_url = format!("file://{}", mirror.display());
    let ok = Command::new("sh")
        .arg(&script)
        .arg("--version")
        .arg(version)
        .arg("--dir")
        .arg(&install_dir)
        .arg("--base-url")
        .arg(&base_url)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "valid install.sh run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let installed_bin = install_dir.join("ket");
    assert!(installed_bin.exists());
    let ver_out = Command::new(&installed_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    let bad_install_dir = tmp.path().join("bad-installed");
    fs::write(
        mirror.join("SHA512SUMS"),
        format!("{}  {archive_name}\n", "0".repeat(128)),
    )
    .unwrap();
    let tampered = Command::new("sh")
        .arg(&script)
        .arg("--version")
        .arg(version)
        .arg("--dir")
        .arg(&bad_install_dir)
        .arg("--base-url")
        .arg(&base_url)
        .output()
        .unwrap();
    assert!(
        !tampered.status.success(),
        "tampered checksum must fail closed"
    );
    assert!(
        !bad_install_dir.join("ket").exists(),
        "tampered binary must never be installed"
    );

    fs::write(mirror.join("SHA512SUMS"), "").unwrap();
    let missing = Command::new("sh")
        .arg(&script)
        .arg("--version")
        .arg(version)
        .arg("--dir")
        .arg(&bad_install_dir)
        .arg("--base-url")
        .arg(&base_url)
        .output()
        .unwrap();
    assert!(
        !missing.status.success(),
        "missing SHA512SUMS entry must fail closed"
    );
}
