//! Validated compiled Cargo test artifact reuse inside Ket's OS sandbox.

use crate::cache::sandbox_policy_fingerprint;
use crate::sandbox::{
    run_sandboxed_witness_with_policy, write_staged_executable, SandboxPolicy, WitnessExecOutput,
    DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES,
};
use crate::verification::Workspace;
use crate::worker_pool::current_worker_scope_checked;
use ket_core::SandboxTelemetry;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const MAX_CACHED_CARGO_BUILDS: usize = 16;

/// Metadata for one validated compiled Cargo test binary.
#[derive(Debug, Clone)]
pub struct CompiledCargoBinary {
    pub target_name: String,
    pub target_kind: Vec<String>,
    pub src_path: String,
    pub cached_path: PathBuf,
    pub sha512: String,
}

#[derive(Debug)]
struct CachedCargoBuild {
    _dir: tempfile::TempDir,
    binaries: Vec<CompiledCargoBinary>,
    last_used: Instant,
}

#[derive(Debug, Default)]
struct CargoArtifactCacheState {
    entries: BTreeMap<String, CachedCargoBuild>,
}

fn global_cargo_artifact_cache() -> &'static Mutex<CargoArtifactCacheState> {
    static CACHE: OnceLock<Mutex<CargoArtifactCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(CargoArtifactCacheState::default()))
}

/// Clear all cached compiled Cargo test binaries (used in tests and explicit invalidation).
pub fn clear_cargo_artifact_cache() {
    if let Ok(mut guard) = global_cargo_artifact_cache().lock() {
        guard.entries.clear();
    }
}

/// Current number of cached Cargo test build entries.
pub fn cargo_artifact_cache_len() -> usize {
    global_cargo_artifact_cache()
        .lock()
        .map_or(0, |guard| guard.entries.len())
}

/// Outcome of acquiring compiled Cargo test binaries for a projected workspace.
#[derive(Debug, Clone)]
pub struct CargoArtifactAcquireResult {
    pub binaries: Vec<CompiledCargoBinary>,
    pub reused: bool,
    pub compilation_ms: Option<f64>,
    pub telemetry: Option<SandboxTelemetry>,
}

/// Split a configured Cargo test argv into `(program, cargo_build_args, test_harness_args)`.
///
/// Recognizes standard `cargo test ... [-- <harness_args>]` invocations. Returns `None` if the
/// configured command is not a compatible `cargo test` command.
pub fn split_cargo_test_command(cmd: &[String]) -> Option<(String, Vec<String>, Vec<String>)> {
    let (program, rest) = cmd.split_first()?;
    let prog_name = Path::new(program)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(program);
    if !prog_name.eq_ignore_ascii_case("cargo") {
        return None;
    }
    let test_pos = rest.iter().position(|a| a == "test")?;
    let mut build_args = Vec::new();
    let mut harness_args = Vec::new();
    let mut after_sep = false;
    for arg in &rest[..test_pos] {
        build_args.push(arg.clone());
    }
    for arg in &rest[test_pos + 1..] {
        if !after_sep && arg == "--" {
            after_sep = true;
            continue;
        }
        if after_sep {
            harness_args.push(arg.clone());
        } else {
            build_args.push(arg.clone());
        }
    }
    Some((program.clone(), build_args, harness_args))
}

fn feed_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn probe_version_string(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Failed to probe {program} version: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Failed to probe {program} version (exit {:?})",
            out.status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn walk_workspace_build_inputs(root: &Path, hasher: &mut Sha256) -> Result<(), String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|e| format!("Read {}: {e}", dir.display()))?;
        let mut children = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| e.to_string())?;
            children.push(entry.path());
        }
        children.sort();
        for path in children {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if matches!(
                name,
                "target"
                    | ".ket"
                    | ".ket-cargo-target"
                    | ".ket-bin"
                    | ".git"
                    | "node_modules"
            ) || name.starts_with(".ket-report-")
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((rel, path));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    hasher.update((files.len() as u64).to_be_bytes());
    for (rel, path) in files {
        let bytes = fs::read(&path).map_err(|e| format!("Read {}: {e}", path.display()))?;
        feed_str(hasher, &rel);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    Ok(())
}

/// Compute a strict content-addressed build fingerprint covering workspace sources, manifests,
/// lockfiles, dependencies, Cargo build flags, Rust toolchain, sandbox policy, and caller trust scope.
pub(crate) fn compute_cargo_build_fingerprint(
    workspace: &Workspace,
    program: &str,
    build_args: &[String],
    policy: &SandboxPolicy,
) -> Result<String, String> {
    let scope = current_worker_scope_checked()?;
    let cargo_ver = probe_version_string(program, &["--version"])?;
    let rustc_ver = probe_version_string("rustc", &["--version", "--verbose"])?;
    let mut h = Sha256::new();
    h.update(b"ket-cargo-artifact-v1:");
    feed_str(&mut h, &scope.trust_boundary_digest);
    feed_str(&mut h, &sandbox_policy_fingerprint(policy));
    feed_str(&mut h, program);
    feed_str(&mut h, &cargo_ver);
    feed_str(&mut h, &rustc_ver);
    h.update((build_args.len() as u64).to_be_bytes());
    for arg in build_args {
        feed_str(&mut h, arg);
    }
    h.update((workspace.linked_dep_paths.len() as u64).to_be_bytes());
    for dep in &workspace.linked_dep_paths {
        feed_str(&mut h, &dep.to_string_lossy());
    }
    for env_key in [
        "RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_PROFILE_TEST_OPT_LEVEL",
        "CARGO_PROFILE_TEST_DEBUG",
        "RUSTUP_TOOLCHAIN",
    ] {
        feed_str(&mut h, env_key);
        if let Some(val) = policy
            .extra_env
            .iter()
            .find(|(k, _)| k == env_key)
            .map(|(_, v)| v.as_str())
        {
            h.update([1u8]);
            feed_str(&mut h, val);
        } else if let Ok(val) = std::env::var(env_key) {
            h.update([2u8]);
            feed_str(&mut h, &val);
        } else {
            h.update([0u8]);
        }
    }
    walk_workspace_build_inputs(&workspace.root, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

#[derive(Debug, Deserialize)]
struct CargoMessage {
    reason: String,
    #[serde(default)]
    target: Option<CargoTarget>,
    #[serde(default)]
    profile: Option<CargoProfile>,
    #[serde(default)]
    executable: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CargoTarget {
    name: String,
    #[serde(default)]
    kind: Vec<String>,
    #[serde(default)]
    src_path: String,
}

#[derive(Debug, Deserialize)]
struct CargoProfile {
    #[serde(default)]
    test: bool,
}

fn sha512_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    Ok(hex::encode(Sha512::digest(&bytes)))
}

fn validate_cached_binaries(binaries: &[CompiledCargoBinary]) -> bool {
    !binaries.is_empty()
        && binaries.iter().all(|bin| {
            bin.cached_path.is_file()
                && sha512_file(&bin.cached_path)
                    .is_ok_and(|actual| actual.eq_ignore_ascii_case(&bin.sha512))
        })
}

/// Build or reuse validated compiled Cargo test binaries inside Ket's OS sandbox.
pub(crate) fn acquire_cargo_test_binaries(
    workspace: &Workspace,
    program: &str,
    build_args: &[String],
    policy: &SandboxPolicy,
    allow_cache: bool,
) -> Result<CargoArtifactAcquireResult, String> {
    if policy.is_cancelled() {
        return Err("Verification cancelled before Cargo compilation".into());
    }
    let cache_eligible = allow_cache
        && !policy.bypass_verification_cache
        && !policy.has_redactions()
        && !policy.unsafe_allow_unsandboxed
        && !policy.allow_network;
    let build_key = if cache_eligible {
        Some(compute_cargo_build_fingerprint(
            workspace, program, build_args, policy,
        )?)
    } else {
        None
    };

    if let Some(ref key) = build_key {
        let mut guard = global_cargo_artifact_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.entries.get_mut(key) {
            if validate_cached_binaries(&entry.binaries) {
                entry.last_used = Instant::now();
                return Ok(CargoArtifactAcquireResult {
                    binaries: entry.binaries.clone(),
                    reused: true,
                    compilation_ms: None,
                    telemetry: None,
                });
            }
            guard.entries.remove(key);
        }
    }

    let compile_start = Instant::now();
    let target_dir = workspace.root.join(".ket-cargo-target");
    fs::create_dir_all(&target_dir).map_err(|e| format!("Create Cargo target dir: {e}"))?;

    let mut owned_args = Vec::with_capacity(build_args.len() + 8);
    owned_args.push("test".to_owned());
    owned_args.extend(build_args.iter().cloned());
    if !owned_args
        .iter()
        .any(|a| a == "-j" || a.starts_with("-j") || a == "--jobs" || a.starts_with("--jobs="))
    {
        owned_args.push("-j".to_owned());
        owned_args.push("2".to_owned());
    }
    if !owned_args.iter().any(|a| a == "--no-run") {
        owned_args.push("--no-run".to_owned());
    }
    if !owned_args
        .iter()
        .any(|a| a.starts_with("--message-format"))
    {
        owned_args.push("--message-format=json".to_owned());
    }
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let build_policy = workspace
        .policy_with_deps(policy)
        .for_compiler(DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES)
        .with_extra_env("CARGO_TARGET_DIR", target_dir.to_string_lossy().into_owned());
    let output = run_sandboxed_witness_with_policy(program, &arg_refs, &workspace.root, &build_policy)
        .map_err(|e| format!("Cannot run {program} for test build: {e}"))?;
    let compilation_ms = compile_start.elapsed().as_secs_f64() * 1000.0;

    if output.cancelled {
        return Err(format!("{program}: Verification cancelled"));
    }
    if output.timed_out || output.exit_code.is_none() {
        return Err(format!("{program}: {}", output.status_desc));
    }
    if !output.telemetry.violations.is_empty() {
        return Err(format!(
            "{program}: Sandbox violation during test compilation: {:?}",
            output.telemetry.violations
        ));
    }
    if !output.success {
        return Err(format!(
            "Cargo test compilation failed ({}): {}",
            output.status_desc, output.stderr
        ));
    }

    let canon_root = fs::canonicalize(&workspace.root).map_err(|e| e.to_string())?;
    let cache_dir = tempfile::Builder::new()
        .prefix("ket-cargo-bin-")
        .tempdir()
        .map_err(|e| format!("Create cargo artifact dir: {e}"))?;

    let mut binaries = Vec::new();
    let mut seen_execs = BTreeSet::new();
    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<CargoMessage>(trimmed) else {
            continue;
        };
        if msg.reason != "compiler-artifact" {
            continue;
        }
        if !msg.profile.as_ref().is_some_and(|p| p.test) {
            continue;
        }
        let Some(exec_str) = msg.executable.as_deref() else {
            continue;
        };
        let exec_path = PathBuf::from(exec_str);
        let Ok(canon_exec) = fs::canonicalize(&exec_path) else {
            continue;
        };
        if !canon_exec.starts_with(&canon_root) || !canon_exec.is_file() {
            return Err(format!(
                "Cargo produced test executable outside sandbox workspace: {}",
                exec_path.display()
            ));
        }
        if !seen_execs.insert(canon_exec.clone()) {
            continue;
        }
        let bytes =
            fs::read(&canon_exec).map_err(|e| format!("Read compiled test binary: {e}"))?;
        let sha512 = hex::encode(Sha512::digest(&bytes));
        let target = msg.target.unwrap_or_else(|| CargoTarget {
            name: format!("test_{}", binaries.len()),
            kind: Vec::new(),
            src_path: String::new(),
        });
        let rel_src = Path::new(&target.src_path)
            .strip_prefix(&canon_root)
            .or_else(|_| Path::new(&target.src_path).strip_prefix(&workspace.root))
            .map_or_else(
                |_| target.src_path.clone(),
                |p| p.to_string_lossy().replace('\\', "/"),
            );
        let bin_file_name = format!(
            "{}-{}{}",
            target.name.replace(['/', '\\'], "_"),
            &sha512[..12],
            std::env::consts::EXE_SUFFIX
        );
        let stored_path = cache_dir.path().join(bin_file_name);
        write_staged_executable(&stored_path, &bytes, 0o700)
            .map_err(|e| format!("Store validated Cargo test binary: {e}"))?;
        binaries.push(CompiledCargoBinary {
            target_name: target.name,
            target_kind: target.kind,
            src_path: rel_src,
            cached_path: stored_path,
            sha512,
        });
    }

    if binaries.is_empty() {
        return Err("Cargo test build produced zero compiled test binaries".into());
    }

    let returned = binaries.clone();
    if let Some(key) = build_key {
        let mut guard = global_cargo_artifact_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.entries.len() >= MAX_CACHED_CARGO_BUILDS {
            let oldest = guard
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone());
            if let Some(old_key) = oldest {
                guard.entries.remove(&old_key);
            } else {
                break;
            }
        }
        guard.entries.insert(
            key,
            CachedCargoBuild {
                _dir: cache_dir,
                binaries,
                last_used: Instant::now(),
            },
        );
    } else {
        let keep_dir = workspace.root.join(".ket-bin-uncached");
        fs::create_dir_all(&keep_dir).map_err(|e| e.to_string())?;
        let mut relocated = Vec::with_capacity(returned.len());
        for bin in returned {
            let bytes = fs::read(&bin.cached_path).map_err(|e| e.to_string())?;
            let fname = bin
                .cached_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("test_bin");
            let dest = keep_dir.join(fname);
            write_staged_executable(&dest, &bytes, 0o700).map_err(|e| e.to_string())?;
            relocated.push(CompiledCargoBinary {
                cached_path: dest,
                ..bin
            });
        }
        return Ok(CargoArtifactAcquireResult {
            binaries: relocated,
            reused: false,
            compilation_ms: Some(compilation_ms),
            telemetry: Some(output.telemetry),
        });
    }

    Ok(CargoArtifactAcquireResult {
        binaries: returned,
        reused: false,
        compilation_ms: Some(compilation_ms),
        telemetry: Some(output.telemetry),
    })
}

/// Choose the compiled Cargo binary matching `suite_path`, or fall back to all binaries when
/// a binary source path cannot be narrowed unambiguously.
pub fn select_binaries_for_path<'a>(
    binaries: &'a [CompiledCargoBinary],
    suite_path: &str,
) -> Vec<&'a CompiledCargoBinary> {
    let norm = suite_path.trim_start_matches("./");
    let exact: Vec<&CompiledCargoBinary> = binaries
        .iter()
        .filter(|b| b.src_path == norm)
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    if norm.starts_with("src/") {
        let lib_bins: Vec<&CompiledCargoBinary> = binaries
            .iter()
            .filter(|b| {
                b.target_kind
                    .iter()
                    .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro" | "bin"))
            })
            .collect();
        if !lib_bins.is_empty() {
            return lib_bins;
        }
    }
    binaries.iter().collect()
}

/// Run a batch of exact test selectors against a single validated compiled Cargo binary inside
/// Ket's OS sandbox.
pub(crate) fn execute_validated_cargo_binary(
    workspace: &Workspace,
    binary: &CompiledCargoBinary,
    selectors: &[String],
    harness_args: &[String],
    policy: &SandboxPolicy,
) -> Result<WitnessExecOutput, String> {
    if policy.is_cancelled() {
        return Err("Verification cancelled".into());
    }
    let actual_sha = sha512_file(&binary.cached_path).map_err(|e| {
        format!(
            "Compiled Cargo test binary '{}' unavailable: {e}",
            binary.target_name
        )
    })?;
    if !actual_sha.eq_ignore_ascii_case(&binary.sha512) {
        return Err(format!(
            "Compiled Cargo test binary '{}' failed SHA-512 verification (tampered artifact)",
            binary.target_name
        ));
    }
    let bin_dir = workspace.root.join(".ket-bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let staged_name = format!(
        "{}-{}{}",
        binary.target_name.replace(['/', '\\'], "_"),
        &binary.sha512[..12],
        std::env::consts::EXE_SUFFIX
    );
    let staged_path = bin_dir.join(staged_name);
    if !staged_path.is_file() {
        let bytes = fs::read(&binary.cached_path).map_err(|e| e.to_string())?;
        write_staged_executable(&staged_path, &bytes, 0o700)
            .map_err(|e| format!("Stage validated Cargo test binary: {e}"))?;
    }

    let mut args = Vec::with_capacity(selectors.len() + harness_args.len() + 2);
    args.extend(selectors.iter().cloned());
    if !harness_args.iter().any(|a| a == "--exact") {
        args.push("--exact".to_owned());
    }
    args.extend(harness_args.iter().cloned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let effective_policy = workspace
        .policy_with_deps(policy)
        .with_extra_env(
            "CARGO_MANIFEST_DIR",
            workspace.root.to_string_lossy().into_owned(),
        );
    let out = run_sandboxed_witness_with_policy(
        &staged_path.to_string_lossy(),
        &arg_refs,
        &workspace.root,
        &effective_policy,
    )
    .map_err(|e| format!("Cannot run compiled Cargo test binary '{}': {e}", binary.target_name))?;
    if out.cancelled {
        return Err("Cargo test binary: Verification cancelled".into());
    }
    if out.timed_out || out.exit_code.is_none() {
        return Err(format!("Cargo test binary: {}", out.status_desc));
    }
    if !out.telemetry.violations.is_empty() {
        return Err(format!(
            "Cargo test binary sandbox violation: {:?}",
            out.telemetry.violations
        ));
    }
    Ok(out)
}

/// Parse libtest stdout lines (`test <name> ... ok|FAILED|ignored`) into per-test outcomes.
pub fn parse_cargo_libtest_output(stdout: &str) -> BTreeMap<String, crate::suites::CaseOutcome> {
    let mut outcomes = BTreeMap::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("test ") else {
            continue;
        };
        if let Some(name) = rest.strip_suffix(" ... ok") {
            outcomes.insert(name.trim().to_owned(), crate::suites::CaseOutcome::Passed);
        } else if let Some(name) = rest.strip_suffix(" ... FAILED") {
            outcomes.insert(name.trim().to_owned(), crate::suites::CaseOutcome::Failed);
        } else if let Some(name) = rest.strip_suffix(" ... ignored") {
            outcomes.insert(name.trim().to_owned(), crate::suites::CaseOutcome::Skipped);
        }
    }
    outcomes
}
