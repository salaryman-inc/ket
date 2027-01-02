//! End-to-end CLI tests for `ket doctor --filesystem` (`#354`):
//! - Standalone execution without implicit service startup (`#399`)
//! - Enabled per-user service parity and fail-closed behavior when stopped (`#411`)
//! - Same-volume, real cross-volume (`/var/tmp` <-> `/dev/shm` when distinct), forced-copy,
//!   permission-denied, symlink, missing-path, and lens-discovery diagnostics
//! - Stable machine-readable `--json` and `--jsonl` output, human/quiet/`--explain`/`-v` formats
//! - Strict supported vs verified distinction (fallback never counted as native)
//! - Zero residual `.ket-fs-probe-*` files and strict host-path/secret redaction

use ket_daemon::server::ManualClock;
use ket_daemon::user_service::{UserServiceConfig, UserServiceServer, SERVICE_CONTROL_FILE};
use ket_lang::{
    OsVolumeDetector, VolumeDetector, VolumeRelationship, PROBE_FILE_PREFIX, STAGING_FILE_PREFIX,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn ket_cmd(home: &Path, state_dir: &Path, machine_cfg: &Path) -> Command {
    let mut cmd = Command::new(ket_bin());
    cmd.env("KET_HOME", home)
        .env("KET_SERVICE_STATE_DIR", state_dir)
        .env("KET_MACHINE_CONFIG", machine_cfg)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_REMOTE_TOKEN")
        .env_remove("KET_SERVER_ADMIN_TOKEN")
        .env_remove("KET_LENS_FS_FORCE_COPY")
        .env_remove("KET_OUTPUT_FORMAT")
        .env_remove("KET_COLOR")
        .env_remove("KET_QUIET")
        .env_remove("KET_VERBOSITY")
        .env_remove("NO_COLOR");
    cmd
}

fn count_transient_files(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let text = name.to_string_lossy();
            text.starts_with(PROBE_FILE_PREFIX) || text.starts_with(STAGING_FILE_PREFIX)
        })
        .count()
}

fn assert_no_fallback_counted_as_native(doc: &Value) {
    let native_verified = doc["nativeCopyOnWriteVerified"].as_bool().unwrap();
    let clone_status = doc["report"]["cloneCapability"]["status"].as_str();
    let src_strategy = doc["report"]["strategies"]["source"]["strategy"].as_str();
    let dep_strategy = doc["report"]["strategies"]["dependency"]["strategy"].as_str();
    let build_strategy = doc["report"]["strategies"]["buildOutput"]["strategy"].as_str();

    if native_verified {
        assert_eq!(doc["capabilityStatus"], "verified");
        assert_eq!(clone_status, Some("verified"));
        assert_eq!(src_strategy, Some("native_copy_on_write"));
        assert_eq!(dep_strategy, Some("native_copy_on_write"));
        assert_eq!(build_strategy, Some("native_copy_on_write"));
        assert!(doc["report"]["cloneCapability"]["backendId"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
    } else {
        assert_ne!(clone_status, Some("verified"));
        if let Some(s) = src_strategy {
            assert_eq!(s, "private_copy");
        }
        if let Some(b) = build_strategy {
            assert_eq!(b, "private_copy");
        }
        if let Some(d) = dep_strategy {
            assert_ne!(d, "native_copy_on_write");
        }
    }
}

fn find_real_cross_volume_pair() -> Option<(tempfile::TempDir, tempfile::TempDir)> {
    let var_tmp = Path::new("/var/tmp");
    let dev_shm = Path::new("/dev/shm");
    if var_tmp.is_dir()
        && dev_shm.is_dir()
        && OsVolumeDetector.detect_volume_relationship(var_tmp, dev_shm)
            == VolumeRelationship::CrossVolume
    {
        if let (Ok(a), Ok(b)) = (tempfile::tempdir_in(var_tmp), tempfile::tempdir_in(dev_shm)) {
            if OsVolumeDetector.detect_volume_relationship(a.path(), b.path())
                == VolumeRelationship::CrossVolume
            {
                return Some((a, b));
            }
        }
    }
    None
}

#[test]
fn cli_doctor_filesystem_standalone_same_volume_forced_copy_jsonl_redaction_and_untested() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let cache = tmp.path().join("private folder sensitive-tenant-cache-alpha");
    let proj = tmp.path().join("private folder sensitive-lens-proj-beta");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .env("KET_REMOTE_TOKEN", "DOCTOR_FS_SECRET_991")
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "standalone doctor --filesystem --json failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr on JSON success, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !state_dir.join(SERVICE_CONTROL_FILE).exists(),
        "standalone ket doctor --filesystem must never start a per-user service"
    );

    let raw_json = String::from_utf8_lossy(&out.stdout);
    assert!(
        !raw_json.contains("sensitive-tenant-cache-alpha"),
        "raw cache host path leaked in JSON: {raw_json}"
    );
    assert!(
        !raw_json.contains("sensitive-lens-proj-beta"),
        "raw projection host path leaked in JSON: {raw_json}"
    );
    assert!(
        !raw_json.contains("DOCTOR_FS_SECRET_991"),
        "secret env var leaked in JSON: {raw_json}"
    );
    let doc: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["executionMode"], "standalone");
    assert_eq!(doc["probed"], true);
    assert_eq!(doc["volumeRelationship"], "same_volume");
    assert_eq!(doc["report"]["os"], std::env::consts::OS);
    assert_eq!(doc["report"]["cacheAccess"], "writable");
    assert_eq!(doc["report"]["destinationAccess"], "writable");
    assert_eq!(doc["report"]["hardlinkCapability"]["status"], "verified");
    assert_eq!(doc["report"]["cacheDir"], "<REDACTED:host_path>");
    assert_eq!(doc["report"]["destinationDir"], "<REDACTED:host_path>");
    assert_no_fallback_counted_as_native(&doc);
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&proj), 0);

    let human_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(human.contains("Filesystem diagnostics (standalone, probed=true):"), "{human}");
    assert!(human.contains("Volume relationship: same_volume"), "{human}");
    assert!(human.contains("Effective strategies:"), "{human}");
    assert!(human.contains("source:"), "{human}");
    assert!(human.contains("dependency:"), "{human}");
    assert!(human.contains("build_output:"), "{human}");
    assert!(!human.contains("sensitive-tenant-cache-alpha"), "{human}");
    assert!(!human.contains("sensitive-lens-proj-beta"), "{human}");

    let jsonl_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args([
            "doctor",
            "--filesystem",
            "--jsonl",
            "--explain",
            "-v",
            "--cache-dir",
        ])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(
        jsonl_out.status.success(),
        "jsonl failed: {}",
        String::from_utf8_lossy(&jsonl_out.stderr)
    );
    let raw_jsonl = String::from_utf8_lossy(&jsonl_out.stdout);
    assert!(!raw_jsonl.contains("sensitive-tenant-cache-alpha"), "{raw_jsonl}");
    assert!(!raw_jsonl.contains("sensitive-lens-proj-beta"), "{raw_jsonl}");
    let records: Vec<Value> = raw_jsonl
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    assert!(records.iter().any(|r| r["type"] == "check" && r["name"] == "volume_relationship"));
    assert!(records.iter().any(|r| r["type"] == "check" && r["name"] == "clone_capability"));
    assert!(records.iter().any(|r| r["type"] == "check" && r["name"] == "hardlink_capability"));
    assert!(records.iter().any(|r| r["type"] == "check" && r["name"] == "symlink_capability"));
    assert!(records.iter().any(|r| r["type"] == "check" && r["name"] == "effective_strategies"));
    assert!(records.iter().any(|r| r["type"] == "summary" && r["schemaVersion"] == 1));
    assert!(records.iter().any(|r| r["type"] == "explanation"));
    assert!(records.iter().any(|r| r["type"] == "diagnostic"));

    let forced_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args([
            "doctor",
            "--filesystem",
            "--json",
            "--force-copy",
            "--cache-dir",
        ])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(forced_out.status.success());
    let forced_doc: Value = serde_json::from_slice(&forced_out.stdout).unwrap();
    assert_eq!(forced_doc["capabilityStatus"], "restricted");
    assert_eq!(forced_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(forced_doc["report"]["policy"], "force_copy");
    assert_eq!(forced_doc["report"]["cloneCapability"]["status"], "restricted");
    assert_eq!(
        forced_doc["report"]["cloneCapability"]["reason"],
        "forced_copy_policy"
    );
    assert_eq!(forced_doc["report"]["strategies"]["source"]["strategy"], "private_copy");
    assert_eq!(
        forced_doc["report"]["strategies"]["dependency"]["strategy"],
        "private_copy"
    );
    assert_eq!(
        forced_doc["report"]["strategies"]["buildOutput"]["strategy"],
        "private_copy"
    );
    assert_no_fallback_counted_as_native(&forced_doc);

    let env_forced_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .env("KET_LENS_FS_FORCE_COPY", "1")
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(env_forced_out.status.success());
    let env_forced_doc: Value = serde_json::from_slice(&env_forced_out.stdout).unwrap();
    assert_eq!(env_forced_doc["capabilityStatus"], "restricted");
    assert_eq!(
        env_forced_doc["report"]["cloneCapability"]["reason"],
        "forced_copy_policy"
    );

    let missing_dir = tmp.path().join("does-not-exist-dest");
    let missing_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&missing_dir)
        .output()
        .unwrap();
    assert!(missing_out.status.success());
    let missing_doc: Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    assert_eq!(missing_doc["ok"], false);
    assert_eq!(missing_doc["status"], "missing");
    assert_eq!(missing_doc["capabilityStatus"], "untested");
    assert_eq!(missing_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(missing_doc["report"]["destinationAccess"], "missing");
    assert_eq!(missing_doc["report"]["cloneCapability"]["status"], "untested");

    let omitted_proj_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json"])
        .output()
        .unwrap();
    assert!(omitted_proj_out.status.success());
    let omitted_doc: Value = serde_json::from_slice(&omitted_proj_out.stdout).unwrap();
    assert_eq!(omitted_doc["ok"], false);
    assert_eq!(omitted_doc["probed"], false);
    assert_eq!(omitted_doc["status"], "missing");
    assert_eq!(omitted_doc["capabilityStatus"], "untested");
    assert_eq!(omitted_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&proj), 0);
    assert!(
        !state_dir.join(SERVICE_CONTROL_FILE).exists(),
        "standalone tests must leave zero service state"
    );
}

#[test]
fn cli_doctor_filesystem_cross_volume_var_tmp_and_dev_shm() {
    let Some((var_tmp_dir, dev_shm_dir)) = find_real_cross_volume_pair() else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let cache = var_tmp_dir.path().join("cross-vol-cache");
    let proj = dev_shm_dir.path().join("cross-vol-proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cross-volume doctor --filesystem failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = String::from_utf8_lossy(&out.stdout);
    assert!(!raw.contains("cross-vol-cache"), "cache path leaked: {raw}");
    assert!(!raw.contains("cross-vol-proj"), "proj path leaked: {raw}");
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["probed"], true);
    assert_eq!(doc["status"], "unsupported");
    assert_eq!(doc["capabilityStatus"], "unsupported");
    assert_eq!(doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(doc["volumeRelationship"], "cross_volume");
    assert_eq!(doc["report"]["volumeRelationship"], "cross_volume");
    assert_eq!(doc["report"]["cloneCapability"]["status"], "unsupported");
    assert_eq!(
        doc["report"]["cloneCapability"]["reason"],
        "cross_volume_boundary"
    );
    assert_eq!(doc["report"]["hardlinkCapability"]["status"], "unsupported");
    assert_eq!(
        doc["report"]["hardlinkCapability"]["reason"],
        "cross_volume_boundary"
    );
    assert_eq!(doc["report"]["symlinkCapability"]["status"], "verified");
    assert_eq!(doc["report"]["strategies"]["source"]["strategy"], "private_copy");
    assert_eq!(
        doc["report"]["strategies"]["dependency"]["strategy"],
        "private_copy"
    );
    assert_eq!(
        doc["report"]["strategies"]["buildOutput"]["strategy"],
        "private_copy"
    );
    assert!(doc["report"]["fallbackReasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "cross_volume_boundary"));
    assert_no_fallback_counted_as_native(&doc);
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&proj), 0);
    assert!(!state_dir.join(SERVICE_CONTROL_FILE).exists());
}

#[cfg(unix)]
#[test]
fn cli_doctor_filesystem_permission_denied_and_symlink_refusal_leave_no_residual_files() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let writable_cache = tmp.path().join("rw-cache-perm");
    let denied_proj = tmp.path().join("ro-proj-perm");
    let denied_cache = tmp.path().join("ro-cache-perm");
    let writable_proj = tmp.path().join("rw-proj-perm");
    let real_target = tmp.path().join("real-target-dir");
    let sym_proj = tmp.path().join("symlink-proj-dir");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&writable_cache).unwrap();
    fs::create_dir_all(&denied_proj).unwrap();
    fs::create_dir_all(&denied_cache).unwrap();
    fs::create_dir_all(&writable_proj).unwrap();
    fs::create_dir_all(&real_target).unwrap();
    std::os::unix::fs::symlink(&real_target, &sym_proj).unwrap();

    fs::set_permissions(&denied_proj, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&denied_cache, fs::Permissions::from_mode(0o555)).unwrap();

    let sym_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&writable_cache)
        .arg("--projection-dir")
        .arg(&sym_proj)
        .output()
        .unwrap();
    assert!(sym_out.status.success());
    let sym_doc: Value = serde_json::from_slice(&sym_out.stdout).unwrap();
    assert_eq!(sym_doc["ok"], false);
    assert_eq!(sym_doc["status"], "denied");
    assert_eq!(sym_doc["capabilityStatus"], "restricted");
    assert_eq!(sym_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(sym_doc["report"]["destinationAccess"], "unsafe_link");
    assert_eq!(count_transient_files(&real_target), 0);
    assert_eq!(count_transient_files(&writable_cache), 0);

    let can_still_write_ro = fs::write(denied_proj.join("root-check"), b"x").is_ok();
    if can_still_write_ro {
        let _ = fs::remove_file(denied_proj.join("root-check"));
        fs::set_permissions(&denied_proj, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&denied_cache, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let ro_dest_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&writable_cache)
        .arg("--projection-dir")
        .arg(&denied_proj)
        .output()
        .unwrap();
    assert!(ro_dest_out.status.success());
    let dest_stdout = String::from_utf8_lossy(&ro_dest_out.stdout);
    assert!(!dest_stdout.contains("ro-proj-perm"), "{dest_stdout}");
    let dest_doc: Value = serde_json::from_str(&dest_stdout).unwrap();
    assert_eq!(dest_doc["ok"], false);
    assert_eq!(dest_doc["status"], "denied");
    assert_eq!(dest_doc["capabilityStatus"], "restricted");
    assert_eq!(dest_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(dest_doc["report"]["destinationAccess"], "permission_denied");
    assert_eq!(dest_doc["report"]["cloneCapability"]["status"], "untested");
    assert_eq!(
        dest_doc["report"]["cloneCapability"]["reason"],
        "destination_not_writable"
    );
    assert_eq!(count_transient_files(&writable_cache), 0);
    assert_eq!(count_transient_files(&denied_proj), 0);

    let ro_cache_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&denied_cache)
        .arg("--projection-dir")
        .arg(&writable_proj)
        .output()
        .unwrap();
    assert!(ro_cache_out.status.success());
    let cache_stdout = String::from_utf8_lossy(&ro_cache_out.stdout);
    assert!(!cache_stdout.contains("ro-cache-perm"), "{cache_stdout}");
    let cache_doc: Value = serde_json::from_str(&cache_stdout).unwrap();
    assert_eq!(cache_doc["ok"], false);
    assert_eq!(cache_doc["status"], "denied");
    assert_eq!(cache_doc["capabilityStatus"], "restricted");
    assert_eq!(cache_doc["nativeCopyOnWriteVerified"], false);
    assert_eq!(cache_doc["report"]["cacheAccess"], "permission_denied");
    assert_eq!(cache_doc["report"]["cloneCapability"]["status"], "untested");
    assert_eq!(
        cache_doc["report"]["cloneCapability"]["reason"],
        "cache_directory_not_writable"
    );
    assert_eq!(count_transient_files(&denied_cache), 0);
    assert_eq!(count_transient_files(&writable_proj), 0);

    fs::set_permissions(&denied_proj, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&denied_cache, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn cli_doctor_filesystem_standalone_and_enabled_service_parity_plus_lens_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("service-state");
    let machine_cfg = tmp.path().join("machine.json");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("alt-cache");
    let proj = tmp.path().join("alt-proj");
    let lens_dir = tmp.path().join("agent-lens");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::write(repo.join("notes.txt"), "doctor filesystem parity\n").unwrap();

    let init_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["init", "--actor", "alice"])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "ket init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let open_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .arg("open")
        .arg(&repo)
        .arg(&lens_dir)
        .output()
        .unwrap();
    assert!(
        open_out.status.success(),
        "ket open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    let lens_standalone = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&lens_dir)
        .args(["doctor", "--filesystem", "--json"])
        .output()
        .unwrap();
    assert!(
        lens_standalone.status.success(),
        "lens doctor --filesystem failed: {}",
        String::from_utf8_lossy(&lens_standalone.stderr)
    );
    let lens_doc: Value = serde_json::from_slice(&lens_standalone.stdout).unwrap();
    assert_eq!(lens_doc["executionMode"], "standalone");
    assert_eq!(lens_doc["probed"], true);
    assert_eq!(lens_doc["volumeRelationship"], "same_volume");
    assert_no_fallback_counted_as_native(&lens_doc);
    assert_eq!(count_transient_files(&repo), 0);
    assert_eq!(count_transient_files(&lens_dir), 0);

    let standalone_same = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(standalone_same.status.success());
    let standalone_same_doc: Value = serde_json::from_slice(&standalone_same.stdout).unwrap();
    assert_eq!(standalone_same_doc["executionMode"], "standalone");

    let cross_pair = find_real_cross_volume_pair();
    let standalone_cross_doc = cross_pair.as_ref().map(|(v, s)| {
        let out = ket_cmd(&home, &state_dir, &machine_cfg)
            .current_dir(&repo)
            .args(["doctor", "--filesystem", "--json", "--cache-dir"])
            .arg(v.path())
            .arg("--projection-dir")
            .arg(s.path())
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    });

    let enable_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["config", "set", "service.mode", "service"])
        .output()
        .unwrap();
    assert!(enable_out.status.success());

    let stopped_out = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert_eq!(
        stopped_out.status.code(),
        Some(7),
        "enabled service mode with stopped daemon must fail closed (exit 7); stderr={}",
        String::from_utf8_lossy(&stopped_out.stderr)
    );
    let err_env: Value = serde_json::from_slice(&stopped_out.stderr).unwrap();
    assert_eq!(err_env["error"]["code"], "E_SERVICE_UNAVAILABLE");

    let clock = Arc::new(ManualClock::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    ));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock;
    let server = UserServiceServer::start(cfg).unwrap();

    let outside = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(tmp.path())
        .env("KET_SERVICE_MODE", "service")
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert_eq!(outside.status.code(), Some(7));
    let err: Value = serde_json::from_slice(&outside.stderr).unwrap();
    assert_eq!(err["error"]["code"], "E_SERVICE_UNAVAILABLE");

    let svc_same = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(
        svc_same.status.success(),
        "service doctor --filesystem failed: stderr={}",
        String::from_utf8_lossy(&svc_same.stderr)
    );
    let svc_same_doc: Value = serde_json::from_slice(&svc_same.stdout).unwrap();
    assert_eq!(svc_same_doc["executionMode"], "per_user_service");
    assert_eq!(svc_same_doc["ok"], standalone_same_doc["ok"]);
    assert_eq!(svc_same_doc["status"], standalone_same_doc["status"]);
    assert_eq!(
        svc_same_doc["capabilityStatus"],
        standalone_same_doc["capabilityStatus"]
    );
    assert_eq!(
        svc_same_doc["nativeCopyOnWriteVerified"],
        standalone_same_doc["nativeCopyOnWriteVerified"]
    );
    assert_eq!(
        svc_same_doc["volumeRelationship"],
        standalone_same_doc["volumeRelationship"]
    );
    assert_eq!(
        svc_same_doc["report"]["cloneCapability"]["status"],
        standalone_same_doc["report"]["cloneCapability"]["status"]
    );
    assert_eq!(
        svc_same_doc["report"]["hardlinkCapability"]["status"],
        standalone_same_doc["report"]["hardlinkCapability"]["status"]
    );
    assert_eq!(
        svc_same_doc["report"]["symlinkCapability"]["status"],
        standalone_same_doc["report"]["symlinkCapability"]["status"]
    );
    assert_eq!(
        svc_same_doc["report"]["strategies"],
        standalone_same_doc["report"]["strategies"]
    );
    assert_eq!(
        svc_same_doc["report"]["fallbackReasons"],
        standalone_same_doc["report"]["fallbackReasons"]
    );
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&proj), 0);

    let svc_forced = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&repo)
        .env("KET_LENS_FS_FORCE_COPY", "1")
        .args(["doctor", "--filesystem", "--json", "--cache-dir"])
        .arg(&cache)
        .arg("--projection-dir")
        .arg(&proj)
        .output()
        .unwrap();
    assert!(svc_forced.status.success());
    let svc_forced_doc: Value = serde_json::from_slice(&svc_forced.stdout).unwrap();
    assert_eq!(svc_forced_doc["executionMode"], "per_user_service");
    assert_eq!(svc_forced_doc["capabilityStatus"], "restricted");
    assert_eq!(
        svc_forced_doc["report"]["cloneCapability"]["reason"],
        "forced_copy_policy"
    );
    assert_eq!(svc_forced_doc["nativeCopyOnWriteVerified"], false);

    if let (Some((v, s)), Some(st_cross)) = (cross_pair, standalone_cross_doc) {
        let svc_cross = ket_cmd(&home, &state_dir, &machine_cfg)
            .current_dir(&repo)
            .args(["doctor", "--filesystem", "--json", "--cache-dir"])
            .arg(v.path())
            .arg("--projection-dir")
            .arg(s.path())
            .output()
            .unwrap();
        assert!(svc_cross.status.success());
        let svc_cross_doc: Value = serde_json::from_slice(&svc_cross.stdout).unwrap();
        assert_eq!(svc_cross_doc["executionMode"], "per_user_service");
        assert_eq!(svc_cross_doc["volumeRelationship"], "cross_volume");
        assert_eq!(svc_cross_doc["status"], st_cross["status"]);
        assert_eq!(svc_cross_doc["capabilityStatus"], st_cross["capabilityStatus"]);
        assert_eq!(
            svc_cross_doc["report"]["strategies"],
            st_cross["report"]["strategies"]
        );
        assert_eq!(
            svc_cross_doc["report"]["fallbackReasons"],
            st_cross["report"]["fallbackReasons"]
        );
        assert_eq!(count_transient_files(v.path()), 0);
        assert_eq!(count_transient_files(s.path()), 0);
    }

    let svc_lens = ket_cmd(&home, &state_dir, &machine_cfg)
        .current_dir(&lens_dir)
        .args(["doctor", "--filesystem", "--json"])
        .output()
        .unwrap();
    assert!(
        svc_lens.status.success(),
        "service lens doctor --filesystem failed: stderr={}",
        String::from_utf8_lossy(&svc_lens.stderr)
    );
    let svc_lens_doc: Value = serde_json::from_slice(&svc_lens.stdout).unwrap();
    assert_eq!(svc_lens_doc["executionMode"], "per_user_service");
    assert_eq!(svc_lens_doc["capabilityStatus"], lens_doc["capabilityStatus"]);
    assert_eq!(
        svc_lens_doc["report"]["strategies"],
        lens_doc["report"]["strategies"]
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_dest = tmp.path().join("svc-ro-dest");
        fs::create_dir_all(&ro_dest).unwrap();
        fs::set_permissions(&ro_dest, fs::Permissions::from_mode(0o555)).unwrap();
        let can_write = fs::write(ro_dest.join("root-check"), b"x").is_ok();
        if can_write {
            let _ = fs::remove_file(ro_dest.join("root-check"));
        } else {
            let svc_perm = ket_cmd(&home, &state_dir, &machine_cfg)
                .current_dir(&repo)
                .args(["doctor", "--filesystem", "--json", "--cache-dir"])
                .arg(&cache)
                .arg("--projection-dir")
                .arg(&ro_dest)
                .output()
                .unwrap();
            assert!(svc_perm.status.success());
            let svc_perm_doc: Value = serde_json::from_slice(&svc_perm.stdout).unwrap();
            assert_eq!(svc_perm_doc["executionMode"], "per_user_service");
            assert_eq!(svc_perm_doc["ok"], false);
            assert_eq!(svc_perm_doc["status"], "denied");
            assert_eq!(svc_perm_doc["capabilityStatus"], "restricted");
            assert_eq!(svc_perm_doc["nativeCopyOnWriteVerified"], false);
            assert_eq!(
                svc_perm_doc["report"]["destinationAccess"],
                "permission_denied"
            );
            assert_eq!(count_transient_files(&cache), 0);
            assert_eq!(count_transient_files(&ro_dest), 0);
        }
        fs::set_permissions(&ro_dest, fs::Permissions::from_mode(0o755)).unwrap();
    }

    drop(server);
}
