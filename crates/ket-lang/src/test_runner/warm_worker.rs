//! Sandboxed, isolation-scoped persistent warm test runner worker pool.

use super::contract::{WarmRunRequest, WarmRunResponse};
use super::registry::WarmWorkerLaunchSpec;
use crate::cache::sandbox_policy_fingerprint;
use crate::sandbox::{spawn_sandboxed_interactive, write_staged_executable, SandboxPolicy, SandboxedChild};
use crate::worker_pool::{current_worker_scope_checked, WorkerIsolationScope};
use ket_core::{SandboxTelemetry, SemanticGraph};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_WARM_TEST_WORKERS: usize = 8;
const DEFAULT_WARM_TEST_IDLE_SECS: u64 = 60;

/// Strict isolation key governing when a persistent warm test runner worker may be reused.
///
/// Any difference in plugin identity/version/digest, runner config/toolchain fingerprint,
/// toolchain/dependency environment fingerprint, sandbox policy, caller trust boundary
/// (store, workspace, actor, credentials, capability policy), run role (`candidate` vs `base`
/// for `redToGreen`), or candidate isolation tag produces a distinct key so state can never
/// leak across isolation boundaries or survive toolchain/dependency changes in the same process.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WarmTestWorkerKey {
    pub plugin_id: String,
    pub plugin_version: String,
    pub plugin_sha512: String,
    pub worker_fingerprint: String,
    pub environment_fingerprint: String,
    pub sandbox_fingerprint: String,
    pub trust_boundary_digest: String,
    pub run_role: String,
    pub isolation_tag: String,
}

impl WarmTestWorkerKey {
    /// Build a strict isolation key bound to the current thread's [`WorkerIsolationScope`].
    #[allow(clippy::too_many_arguments)]
    pub fn for_current_scope(
        plugin_id: impl Into<String>,
        plugin_version: impl Into<String>,
        plugin_sha512: impl Into<String>,
        worker_fingerprint: impl Into<String>,
        environment_fingerprint: impl Into<String>,
        policy: &SandboxPolicy,
        run_role: impl Into<String>,
        isolation_tag: impl Into<String>,
    ) -> Result<(Self, WorkerIsolationScope), String> {
        let scope = current_worker_scope_checked()?;
        let key = Self {
            plugin_id: plugin_id.into(),
            plugin_version: plugin_version.into(),
            plugin_sha512: plugin_sha512.into(),
            worker_fingerprint: worker_fingerprint.into(),
            environment_fingerprint: environment_fingerprint.into(),
            sandbox_fingerprint: sandbox_policy_fingerprint(policy),
            trust_boundary_digest: scope.trust_boundary_digest.clone(),
            run_role: run_role.into(),
            isolation_tag: isolation_tag.into(),
        };
        Ok((key, scope))
    }
}

const WARM_ENV_KEYS: &[&str] = &[
    "PATH",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONNOUSERSITE",
    "PYTHONSAFEPATH",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "NODE_PATH",
    "NODE_OPTIONS",
    "CARGO_HOME",
    "RUSTUP_TOOLCHAIN",
];

fn is_dependency_or_runner_manifest(rel_path: &str) -> bool {
    let normalized = rel_path.strip_prefix("./").unwrap_or(rel_path);
    let file_name = Path::new(normalized)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(normalized);
    matches!(
        file_name,
        "pyproject.toml"
            | "setup.cfg"
            | "setup.py"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "pdm.lock"
            | "Pipfile"
            | "Pipfile.lock"
            | "pytest.ini"
            | "tox.ini"
            | "conftest.py"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "Cargo.toml"
            | "Cargo.lock"
    ) || (file_name.starts_with("requirements")
        && Path::new(file_name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("txt")))
}

fn resolve_executable_path(program: &str) -> Option<PathBuf> {
    let direct = Path::new(program);
    if program.contains('/') || program.contains('\\') {
        return direct.is_file().then(|| direct.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(program);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn hash_file_identity(h: &mut Sha256, path: &Path) {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    h.update(canon.to_string_lossy().as_bytes());
    h.update([0u8]);
    if let Ok(meta) = fs::metadata(&canon) {
        h.update(meta.len().to_le_bytes());
        if let Ok(mtime) = meta.modified() {
            if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
                h.update(dur.as_secs().to_le_bytes());
                h.update(dur.subsec_nanos().to_le_bytes());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            h.update(meta.dev().to_le_bytes());
            h.update(meta.ino().to_le_bytes());
        }
        if meta.is_file() {
            if let Ok(mut fh) = fs::File::open(&canon) {
                let mut buf = Vec::new();
                let cap = if meta.len() <= 262_144 {
                    meta.len()
                } else {
                    65_536
                };
                if (&mut fh).take(cap).read_to_end(&mut buf).is_ok() {
                    h.update(&buf);
                }
            }
        }
    }
    h.update([0u8]);
}

/// Compute a deterministic toolchain and dependency environment fingerprint for warm worker
/// invalidation within the same Ket process.
///
/// Captures the resolved runner executable identity, toolchain/dependency environment variables,
/// dependency/config manifests present in `graph`, and linked dependency directory metadata so
/// changes invalidate warm workers without busting reuse on ordinary source or test edits.
pub fn compute_warm_worker_environment_fingerprint(
    program: &str,
    command: &[String],
    graph: &SemanticGraph,
    linked_dep_paths: &BTreeSet<PathBuf>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"ket-warm-worker-env-v1:");

    h.update(b"prog:");
    h.update(program.as_bytes());
    h.update([0u8]);
    if let Some(resolved) = resolve_executable_path(program) {
        hash_file_identity(&mut h, &resolved);
        if let Some(venv_cfg) = resolved
            .parent()
            .and_then(Path::parent)
            .map(|p| p.join("pyvenv.cfg"))
        {
            if venv_cfg.is_file() {
                hash_file_identity(&mut h, &venv_cfg);
            }
        }
    }
    if let Some(cmd0) = command.first() {
        if cmd0 != program {
            h.update(b"cmd0:");
            h.update(cmd0.as_bytes());
            h.update([0u8]);
            if let Some(resolved) = resolve_executable_path(cmd0) {
                hash_file_identity(&mut h, &resolved);
            }
        }
    }

    h.update(b"env:");
    for key in WARM_ENV_KEYS {
        h.update(key.as_bytes());
        h.update(b"=");
        if let Some(val) = std::env::var_os(key) {
            h.update(val.to_string_lossy().as_bytes());
        }
        h.update([0u8]);
    }

    h.update(b"manifests:");
    let mut manifests: BTreeMap<String, String> = BTreeMap::new();
    for node in graph.nodes.values() {
        if node.module == "__assets__" && is_dependency_or_runner_manifest(&node.name) {
            manifests.insert(node.name.clone(), node.body.clone());
        }
    }
    for (name, body) in manifests {
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(body.as_bytes());
        h.update([0u8]);
    }

    h.update(b"deps:");
    for dep_path in linked_dep_paths {
        h.update(dep_path.to_string_lossy().as_bytes());
        h.update([0u8]);
        hash_file_identity(&mut h, dep_path);
        for marker in [
            "pyvenv.cfg",
            "package.json",
            ".ket-env-manifest.json",
            "Cargo.lock",
        ] {
            let marker_path = dep_path.join(marker);
            if marker_path.is_file() {
                hash_file_identity(&mut h, &marker_path);
            }
        }
    }

    hex::encode(h.finalize())
}

/// Runtime telemetry counters for the warm test runner worker pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WarmTestWorkerPoolStats {
    pub spawns: u64,
    pub reuses: u64,
    pub discards: u64,
    pub crashes: u64,
    pub live_idle: usize,
}

/// Result of executing one request against the sandboxed warm test runner worker pool.
#[derive(Debug, Clone)]
pub struct WarmWorkerExecResult {
    pub response: WarmRunResponse,
    pub telemetry: SandboxTelemetry,
    pub worker_reused: bool,
    pub worker_discarded: bool,
    pub startup_ms: Option<f64>,
    pub execution_ms: f64,
}

#[derive(Debug)]
struct WarmTestWorkerSlot {
    child: SandboxedChild,
    _launcher: Option<mpsc::Sender<()>>,
    _slot_dir: tempfile::TempDir,
    workspace_dir: PathBuf,
    scope: WorkerIsolationScope,
    sequence: u64,
    last_used: Instant,
}

impl Drop for WarmTestWorkerSlot {
    fn drop(&mut self) {
        self.child.kill();
    }
}

#[derive(Debug, Default)]
struct WarmTestWorkerPoolState {
    idle: BTreeMap<WarmTestWorkerKey, Vec<WarmTestWorkerSlot>>,
    spawns: u64,
    reuses: u64,
    discards: u64,
    crashes: u64,
}

fn global_warm_test_pool() -> &'static Mutex<WarmTestWorkerPoolState> {
    static POOL: OnceLock<Mutex<WarmTestWorkerPoolState>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(WarmTestWorkerPoolState::default()))
}

/// Return current warm test runner worker pool telemetry counters.
pub fn warm_test_worker_stats() -> WarmTestWorkerPoolStats {
    let guard = global_warm_test_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let live_idle = guard.idle.values().map(Vec::len).sum();
    WarmTestWorkerPoolStats {
        spawns: guard.spawns,
        reuses: guard.reuses,
        discards: guard.discards,
        crashes: guard.crashes,
        live_idle,
    }
}

/// Retire and terminate all idle warm test runner workers across all scopes.
pub fn retire_all_warm_test_workers() -> usize {
    let retired = {
        let mut guard = global_warm_test_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.idle)
    };
    let count: usize = retired.values().map(Vec::len).sum();
    drop(retired);
    count
}

/// Retire all idle warm test runner workers belonging to `store_key`.
pub fn retire_warm_test_workers_for_store(store_key: &str) -> usize {
    let mut dropped = Vec::new();
    {
        let mut guard = global_warm_test_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slots in guard.idle.values_mut() {
            let mut keep = Vec::with_capacity(slots.len());
            for slot in slots.drain(..) {
                if slot.scope.matches_store(store_key) {
                    dropped.push(slot);
                } else {
                    keep.push(slot);
                }
            }
            *slots = keep;
        }
        guard.idle.retain(|_, v| !v.is_empty());
    }
    let count = dropped.len();
    drop(dropped);
    count
}

/// Retire all idle warm test runner workers belonging to `(store_key, actor_id)`.
pub fn retire_warm_test_workers_for_actor(store_key: &str, actor_id: &str) -> usize {
    let mut dropped = Vec::new();
    {
        let mut guard = global_warm_test_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slots in guard.idle.values_mut() {
            let mut keep = Vec::with_capacity(slots.len());
            for slot in slots.drain(..) {
                if slot.scope.matches_actor(store_key, actor_id) {
                    dropped.push(slot);
                } else {
                    keep.push(slot);
                }
            }
            *slots = keep;
        }
        guard.idle.retain(|_, v| !v.is_empty());
    }
    let count = dropped.len();
    drop(dropped);
    count
}

fn launch_owned_child<T: Send + 'static>(
    launch: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<(T, mpsc::Sender<()>), String> {
    let (ready, result) = mpsc::sync_channel(0);
    let (owner, released) = mpsc::channel();
    std::thread::Builder::new()
        .name("ket-test-worker-parent".into())
        .spawn(move || {
            if ready.send(launch()).is_ok() {
                let _ = released.recv();
            }
        })
        .map_err(|e| e.to_string())?;
    let child = result.recv().map_err(|e| e.to_string())??;
    Ok((child, owner))
}

fn spawn_warm_worker_slot(
    spec: &WarmWorkerLaunchSpec,
    scope: WorkerIsolationScope,
    policy: &SandboxPolicy,
    dep_read_paths: &BTreeSet<PathBuf>,
) -> Result<WarmTestWorkerSlot, String> {
    let slot_dir = tempfile::Builder::new()
        .prefix("ket-warm-test-")
        .tempdir()
        .map_err(|e| format!("Create warm test worker dir: {e}"))?;
    let workspace_dir = slot_dir.path().join("workspace");
    let worker_dir = slot_dir.path().join("worker");
    fs::create_dir_all(&workspace_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&worker_dir).map_err(|e| e.to_string())?;

    let mut args = spec.args.clone();
    if let Some((ref name, ref bytes)) = spec.staged_file {
        let staged_path = worker_dir.join(name);
        write_staged_executable(&staged_path, bytes, 0o700)
            .map_err(|e| format!("Stage warm test worker: {e}"))?;
        let staged_str = staged_path.to_string_lossy().into_owned();
        let mut replaced = false;
        for arg in &mut args {
            if arg == "{STAGED_WORKER}" {
                arg.clone_from(&staged_str);
                replaced = true;
            }
        }
        if !replaced {
            args.push(staged_str);
        }
    }

    let launch_policy = policy
        .clone()
        .with_extra_read_paths(dep_read_paths.iter().cloned());
    let cwd = slot_dir.path().to_path_buf();
    let program = spec.program.clone();
    let launch_args = args;
    let launch = move || {
        let refs: Vec<&str> = launch_args.iter().map(String::as_str).collect();
        spawn_sandboxed_interactive(&program, &refs, &cwd, &launch_policy)
            .map_err(|e| e.to_string())
    };
    let (child, launcher) = if cfg!(target_os = "linux") {
        let (child, owner) = launch_owned_child(launch)?;
        (child, Some(owner))
    } else {
        (launch()?, None)
    };

    Ok(WarmTestWorkerSlot {
        child,
        _launcher: launcher,
        _slot_dir: slot_dir,
        workspace_dir,
        scope,
        sequence: 0,
        last_used: Instant::now(),
    })
}

/// Synchronize `dest_workspace` to match `src_workspace` cleanly, removing any stale or
/// leftover files written by prior test invocations so no file/fixture state can leak.
fn sync_clean_workspace(src_workspace: &Path, dest_workspace: &Path) -> Result<(), String> {
    if dest_workspace.exists() {
        fs::remove_dir_all(dest_workspace)
            .map_err(|e| format!("Clean warm worker workspace: {e}"))?;
    }
    fs::create_dir_all(dest_workspace)
        .map_err(|e| format!("Recreate warm worker workspace: {e}"))?;
    copy_workspace_tree(src_workspace, dest_workspace)
}

fn copy_workspace_tree(src: &Path, dest: &Path) -> Result<(), String> {
    let rd = fs::read_dir(src).map_err(|e| format!("Read {}: {e}", src.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".ket-report-")
            || name_str == ".ket-cargo-target"
            || name_str == ".ket-bin"
        {
            continue;
        }
        let from = entry.path();
        let to = dest.join(&name);
        let meta = fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&from).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &to).map_err(|e| e.to_string())?;
            #[cfg(windows)]
            {
                if target.is_dir() {
                    junction::create(&target, &to).map_err(|e| e.to_string())?;
                } else {
                    fs::copy(&from, &to).map_err(|e| e.to_string())?;
                }
            }
        } else if meta.is_dir() {
            fs::create_dir_all(&to).map_err(|e| e.to_string())?;
            copy_workspace_tree(&from, &to)?;
        } else if meta.is_file() {
            fs::copy(&from, &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct WarmRpcError {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WarmRpcEnvelope {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    error: Option<WarmRpcError>,
    #[serde(default)]
    result: Option<Value>,
}

/// Execute `request` on a sandboxed persistent warm test runner worker bound to `key`.
///
/// Automatically enforces timeout, cooperative cancellation, crash recovery, clean workspace
/// reset, and worker discard whenever isolation cannot be guaranteed.
#[allow(clippy::too_many_arguments)]
pub fn run_on_warm_test_worker(
    key: WarmTestWorkerKey,
    scope: WorkerIsolationScope,
    spec: &WarmWorkerLaunchSpec,
    source_workspace: &Path,
    dep_read_paths: &BTreeSet<PathBuf>,
    mut request: WarmRunRequest,
    policy: &SandboxPolicy,
    allow_reuse: bool,
) -> Result<WarmWorkerExecResult, String> {
    if policy.is_cancelled() {
        return Err("Verification cancelled before warm test worker request".into());
    }
    let idle_limit = Duration::from_secs(DEFAULT_WARM_TEST_IDLE_SECS);
    let can_checkout = allow_reuse && !policy.bypass_verification_cache && !policy.has_redactions();

    let mut slot_opt: Option<WarmTestWorkerSlot> = None;
    let mut crashed_before = 0u64;
    if can_checkout {
        let mut stale = Vec::new();
        {
            let mut guard = global_warm_test_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slots) = guard.idle.get_mut(&key) {
                while let Some(mut candidate) = slots.pop() {
                    if !candidate.child.is_alive() {
                        crashed_before += 1;
                        stale.push(candidate);
                        continue;
                    }
                    if candidate.last_used.elapsed() >= idle_limit {
                        stale.push(candidate);
                        continue;
                    }
                    slot_opt = Some(candidate);
                    guard.reuses = guard.reuses.saturating_add(1);
                    break;
                }
            }
            guard.idle.retain(|_, v| !v.is_empty());
            guard.crashes = guard.crashes.saturating_add(crashed_before);
        }
        drop(stale);
    }

    let (mut slot, worker_reused, startup_ms) = if let Some(existing) = slot_opt {
        (existing, true, None)
    } else {
        let t_start = Instant::now();
        let spawned = spawn_warm_worker_slot(spec, scope, policy, dep_read_paths)?;
        let elapsed_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        {
            let mut guard = global_warm_test_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.spawns = guard.spawns.saturating_add(1);
        }
        (spawned, false, Some(elapsed_ms))
    };

    if let Err(err) = sync_clean_workspace(source_workspace, &slot.workspace_dir) {
        slot.child.kill();
        record_discard(false);
        return Err(err);
    }

    request.workspace_root = slot.workspace_dir.to_string_lossy().into_owned();
    request.timeout_ms = Some(u64::try_from(policy.timeout.as_millis()).unwrap_or(u64::MAX));
    slot.sequence = slot.sequence.saturating_add(1);
    let seq = slot.sequence;
    let payload = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": seq,
        "method": "test_runner/warm_run",
        "params": request,
    }))
    .map_err(|e| e.to_string())?;

    let exec_start = Instant::now();
    if let Err(err) = slot.child.write_line(&payload) {
        slot.child.kill();
        record_discard(true);
        return Err(format!("Warm test worker write failed (crashed): {err}"));
    }

    let raw_reply = match slot.child.read_line_timeout_with_policy(policy.timeout, policy) {
        Ok(line) => line,
        Err(err) => {
            let crashed = err.contains("exited unexpectedly")
                || err.contains("closed stdout unexpectedly");
            slot.child.kill();
            record_discard(crashed);
            if policy.is_cancelled() {
                return Err("Warm test worker: Verification cancelled".into());
            }
            return Err(format!("Warm test worker failed: {err}"));
        }
    };
    let execution_ms = exec_start.elapsed().as_secs_f64() * 1000.0;

    let env: WarmRpcEnvelope = match serde_json::from_str(&raw_reply) {
        Ok(v) => v,
        Err(err) => {
            slot.child.kill();
            record_discard(true);
            return Err(format!("Warm test worker returned malformed JSON-RPC: {err}"));
        }
    };
    if env.jsonrpc != "2.0" || env.id != Some(seq) {
        slot.child.kill();
        record_discard(true);
        return Err("Warm test worker returned mismatched JSON-RPC envelope".into());
    }
    if let Some(err) = env.error {
        let msg = err.message.unwrap_or_else(|| "unknown error".into());
        let crashed = msg.contains("exited unexpectedly") || msg.contains("crashed");
        slot.child.kill();
        record_discard(crashed);
        return Err(format!("Warm test worker rejected request: {msg}"));
    }
    let Some(res_val) = env.result else {
        slot.child.kill();
        record_discard(true);
        return Err("Warm test worker omitted result field".into());
    };
    let response: WarmRunResponse = match serde_json::from_value(res_val) {
        Ok(v) => v,
        Err(err) => {
            slot.child.kill();
            record_discard(true);
            return Err(format!(
                "Warm test worker returned invalid WarmRunResponse: {err}"
            ));
        }
    };

    let telemetry = slot.child.telemetry().clone();
    let can_park = can_checkout
        && response.isolation_guaranteed
        && telemetry.violations.is_empty()
        && slot.child.is_alive();

    let worker_discarded = !can_park;
    if can_park {
        let _ = fs::remove_dir_all(&slot.workspace_dir);
        let _ = fs::create_dir_all(&slot.workspace_dir);
        slot.last_used = Instant::now();
        let mut guard = global_warm_test_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total_idle: usize = guard.idle.values().map(Vec::len).sum();
        if total_idle >= MAX_WARM_TEST_WORKERS {
            let oldest_key = guard
                .idle
                .iter()
                .filter_map(|(k, v)| v.first().map(|s| (k.clone(), s.last_used)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k);
            if let Some(ok) = oldest_key {
                if let Some(list) = guard.idle.get_mut(&ok) {
                    if !list.is_empty() {
                        list.remove(0);
                    }
                }
                guard.idle.retain(|_, v| !v.is_empty());
            }
        }
        guard.idle.entry(key).or_default().push(slot);
    } else {
        slot.child.kill();
        drop(slot);
        record_discard(false);
    }

    Ok(WarmWorkerExecResult {
        response,
        telemetry,
        worker_reused,
        worker_discarded,
        startup_ms,
        execution_ms,
    })
}

fn record_discard(crashed: bool) {
    let mut guard = global_warm_test_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.discards = guard.discards.saturating_add(1);
    if crashed {
        guard.crashes = guard.crashes.saturating_add(1);
    }
}

/// Built-in sandboxed Python warm worker for first-party pytest execution when warm workers are enabled.
///
/// Pre-imports `pytest` once in a pristine persistent parent process and forks a fresh child per
/// request so `builtins`, baseline stdlib/framework modules, fixtures, threads, and environment
/// mutations can never leak across sequential requests. Enforces strict pytest exit-code checks so
/// nonzero exits with partial green XML always fail closed.
pub const PYTHON_PYTEST_WARM_WORKER_SCRIPT: &str = r#"import ctypes
import io
import json
import os
import select
import shutil
import signal
import sys
import tempfile
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout

import pytest


def _parse_extra_pytest_args(argv):
    extra = []
    idx = 0
    while idx < len(argv):
        if argv[idx] == "--pytest-args-json" and idx + 1 < len(argv):
            loaded = json.loads(argv[idx + 1])
            if isinstance(loaded, list):
                extra = [str(x) for x in loaded]
            idx += 2
            continue
        idx += 1
    return extra


EXTRA_PYTEST_ARGS = _parse_extra_pytest_args(sys.argv[1:])


def _has_cache_dir_override(args):
    for idx, arg in enumerate(args):
        if arg.startswith("-ocache_dir=") or arg.startswith("--override-ini=cache_dir="):
            return True
        if arg in ("-o", "--override-ini") and idx + 1 < len(args):
            if args[idx + 1].startswith("cache_dir="):
                return True
    return False


def _snapshot_tree(root):
    snap = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            if fn.endswith(".pyc"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            try:
                st = os.stat(full)
                snap[rel] = (st.st_size, st.st_mtime_ns)
            except OSError:
                snap[rel] = None
    return snap


def _set_linux_pdeathsig():
    if not sys.platform.startswith("linux"):
        return
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)
    except Exception:
        pass


def _kill_and_reap(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    except OSError:
        pass


def _read_forked_child_result(r_fd, pid, stdin_fd, timeout_ms):
    chunks = []
    poller = select.poll()
    poller.register(r_fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    if stdin_fd is not None and stdin_fd >= 0:
        poller.register(stdin_fd, select.POLLHUP | select.POLLERR)
    deadline = None if not timeout_ms else (time.monotonic() + (timeout_ms / 1000.0))

    try:
        while True:
            wait_ms = 50
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    _kill_and_reap(pid)
                    raise TimeoutError(f"pytest warm worker child timed out after {timeout_ms}ms")
                wait_ms = max(1, min(50, int(rem * 1000)))
            events = poller.poll(wait_ms)
            for fd, ev in events:
                if fd == stdin_fd and (ev & (select.POLLHUP | select.POLLERR)):
                    _kill_and_reap(pid)
                    raise RuntimeError("pytest warm worker stdin closed; terminated active child")
                if fd == r_fd:
                    if ev & select.POLLIN:
                        data = os.read(r_fd, 65536)
                        if not data:
                            return b"".join(chunks)
                        chunks.append(data)
                    elif ev & (select.POLLHUP | select.POLLERR):
                        while True:
                            data = os.read(r_fd, 65536)
                            if not data:
                                break
                            chunks.append(data)
                        return b"".join(chunks)
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass


def _run_pytest_in_child(workspace_root, selectors, expected_suite_ids):
    scratch_dir = tempfile.mkdtemp(prefix="ket-pytest-run-")
    report_path = os.path.join(scratch_dir, "junit.xml")
    cache_dir = os.path.join(scratch_dir, "pytest-cache")
    try:
        os.chdir(workspace_root)
        if workspace_root not in sys.path:
            sys.path.insert(0, workspace_root)
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        args = list(EXTRA_PYTEST_ARGS)
        args.append(f"--junitxml={report_path}")
        if not _has_cache_dir_override(args):
            args.extend(["-o", f"cache_dir={cache_dir}"])
        args.extend(list(selectors))
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            exit_code = int(pytest.main(args))

        captured = (err_buf.getvalue() + out_buf.getvalue()).strip()
        if len(captured) > 400:
            captured = captured[:400] + "..."

        if not os.path.isfile(report_path):
            err_msg = f"pytest warm worker produced no JUnit XML (exit {exit_code}): {captured}"
            return {
                "suites": [
                    {
                        "suiteId": sid,
                        "filePath": sid[len("suite:"):] if sid.startswith("suite:") else sid,
                        "granularity": "case",
                        "caseIsolated": True,
                        "cases": [],
                        "suiteErrors": [err_msg],
                    }
                    for sid in expected_suite_ids
                ],
                "exitCode": exit_code,
            }

        tree = ET.parse(report_path)
        root = tree.getroot()
        declared_errors = 0
        for ts in ([root] if root.tag == "testsuite" else list(root.iter("testsuite"))):
            try:
                declared_errors += int(ts.attrib.get("errors") or 0)
            except ValueError:
                pass

        cases_by_suite = {}
        suite_map = {}
        for sid in expected_suite_ids:
            fpath = sid[len("suite:"):] if sid.startswith("suite:") else sid
            suite_map[fpath] = sid
            cases_by_suite[sid] = []

        counted_errors = 0
        any_problem = False
        total_cases = 0
        for tc in root.iter("testcase"):
            classname = (tc.attrib.get("classname") or "").strip()
            name = (tc.attrib.get("name") or "").strip()
            matched_sid = None
            matched_path = None
            for fpath, sid in suite_map.items():
                stem = fpath[:-3] if fpath.endswith(".py") else fpath
                mod = stem.replace("/", ".")
                leaf = stem.rsplit("/", 1)[-1]
                if (
                    classname == mod
                    or classname == leaf
                    or classname.startswith(mod + ".")
                    or classname.startswith(leaf + ".")
                ):
                    matched_sid = sid
                    matched_path = fpath
                    break
            if matched_sid is None and len(expected_suite_ids) == 1:
                matched_sid = expected_suite_ids[0]
                matched_path = (
                    matched_sid[len("suite:"):]
                    if matched_sid.startswith("suite:")
                    else matched_sid
                )
            if matched_sid is None:
                continue
            err_el = tc.find("error")
            fail_el = tc.find("failure")
            skip_el = tc.find("skipped")
            if err_el is not None:
                outcome = "error"
                counted_errors += 1
                any_problem = True
                detail = (err_el.attrib.get("message") or "") + (
                    ": " + (err_el.text or "").strip() if (err_el.text or "").strip() else ""
                )
            elif fail_el is not None:
                outcome = "failed"
                any_problem = True
                detail = (fail_el.attrib.get("message") or "") + (
                    ": " + (fail_el.text or "").strip() if (fail_el.text or "").strip() else ""
                )
            elif skip_el is not None:
                outcome = "skipped"
                detail = skip_el.attrib.get("message") or "skipped"
            else:
                outcome = "passed"
                detail = None
            case_key = name
            group = name.split("[", 1)[0]
            total_cases += 1
            cases_by_suite[matched_sid].append({
                "id": f"suite:{matched_path}:{case_key}",
                "caseKey": case_key,
                "group": group,
                "displayName": f"Pytest {matched_path}::{case_key}",
                "outcome": outcome,
                "detail": detail,
            })

        global_errors = []
        if declared_errors > counted_errors:
            global_errors.append(f"Pytest reported {declared_errors} suite error(s)")
            any_problem = True
        if exit_code == 2:
            global_errors.append(
                f"Pytest failed during collection or was interrupted (exit 2): {captured}"
            )
        elif exit_code == 5 or total_cases == 0:
            global_errors.append(f"Pytest collected no test cases (exit {exit_code}): {captured}")
        elif exit_code not in (0, 1):
            global_errors.append(
                f"Pytest exited with unexpected non-zero code {exit_code}: {captured}"
            )
        elif exit_code == 1 and not any_problem:
            global_errors.append(
                f"Pytest exited non-zero (1) with no failing or errored cases in report: {captured}"
            )
        elif exit_code == 0 and any_problem:
            global_errors.append("Pytest exited 0 but report indicates failures or errors")

        suites = []
        for sid in expected_suite_ids:
            fpath = sid[len("suite:"):] if sid.startswith("suite:") else sid
            suites.append({
                "suiteId": sid,
                "filePath": fpath,
                "granularity": "case",
                "caseIsolated": True,
                "cases": cases_by_suite.get(sid, []),
                "suiteErrors": list(global_errors),
            })
        return {"suites": suites, "exitCode": exit_code}
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)


active_child = [None]


def _on_signal(_signum, _frame):
    pid = active_child[0]
    if pid is not None:
        _kill_and_reap(pid)
    os._exit(128 + _signum)


for _sig in (signal.SIGTERM, signal.SIGINT):
    try:
        signal.signal(_sig, _on_signal)
    except (ValueError, OSError):
        pass

try:
    STDIN_FD = sys.stdin.fileno()
except Exception:
    STDIN_FD = None


def handle_request(params):
    if not hasattr(os, "fork"):
        raise RuntimeError("POSIX fork isolation is unavailable on this platform")
    if threading.active_count() != 1:
        raise RuntimeError("pytest warm worker parent is not single-threaded; refusing fork")

    t0 = time.monotonic()
    workspace_root = params["workspaceRoot"]
    selectors = params.get("selectors") or []
    expected_suite_ids = params.get("expectedSuiteIds") or []
    timeout_ms = params.get("timeoutMs")

    before_files = _snapshot_tree(workspace_root)
    parent_pid = os.getpid()
    r_fd, w_fd = os.pipe()
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        _set_linux_pdeathsig()
        if os.getppid() != parent_pid:
            os._exit(1)
        try:
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            if devnull > 2:
                os.close(devnull)
        except OSError:
            pass
        try:
            payload = _run_pytest_in_child(workspace_root, selectors, expected_suite_ids)
            encoded = json.dumps(payload).encode("utf-8")
            view = memoryview(encoded)
            written = 0
            while written < len(view):
                written += os.write(w_fd, view[written:])
        except BaseException as exc:
            err_payload = json.dumps({
                "error": f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            }).encode("utf-8")
            try:
                os.write(w_fd, err_payload)
            except OSError:
                pass
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass
        os._exit(0)

    os.close(w_fd)
    active_child[0] = pid
    try:
        raw_child = _read_forked_child_result(r_fd, pid, STDIN_FD, timeout_ms)
        _, status = os.waitpid(pid, 0)
    finally:
        active_child[0] = None

    if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
        raise RuntimeError(f"pytest warm worker child exited unexpectedly (wait status {status})")
    if not raw_child:
        raise RuntimeError("pytest warm worker child exited unexpectedly with empty result")

    child_doc = json.loads(raw_child.decode("utf-8"))
    if "error" in child_doc:
        raise RuntimeError(child_doc["error"])

    after_files = _snapshot_tree(workspace_root)
    clean = after_files == before_files
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "suites": child_doc["suites"],
        "exitCode": child_doc.get("exitCode"),
        "childForks": 1,
        "isolationGuaranteed": clean,
        "isolationNote": None if clean else "test created or modified workspace files; discarding worker",
        "durationMs": elapsed_ms,
        "diagnostics": [],
    }


for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    req_id = req.get("id")
    method = req.get("method")
    try:
        if method != "test_runner/warm_run":
            raise ValueError(f"Unsupported method {method}")
        res = handle_request(req.get("params") or {})
        resp = {"jsonrpc": "2.0", "id": req_id, "result": res}
    except Exception as exc:
        resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": f"{exc}\n{traceback.format_exc()}"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;
