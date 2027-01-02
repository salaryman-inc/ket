//! Sandboxed, isolation-scoped persistent warm test runner worker pool.

use super::contract::{WarmRunRequest, WarmRunResponse};
use super::registry::WarmWorkerLaunchSpec;
use crate::cache::sandbox_policy_fingerprint;
use crate::sandbox::{spawn_sandboxed_interactive, write_staged_executable, SandboxPolicy, SandboxedChild};
use crate::worker_pool::{current_worker_scope_checked, WorkerIsolationScope};
use ket_core::SandboxTelemetry;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_WARM_TEST_WORKERS: usize = 8;
const DEFAULT_WARM_TEST_IDLE_SECS: u64 = 60;

/// Strict isolation key governing when a persistent warm test runner worker may be reused.
///
/// Any difference in plugin identity/version/digest, runner config/toolchain fingerprint,
/// sandbox policy, caller trust boundary (store, workspace, actor, credentials, capability policy),
/// run role (`candidate` vs `base` for `redToGreen`), or candidate isolation tag produces a
/// distinct key so state can never leak across isolation boundaries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WarmTestWorkerKey {
    pub plugin_id: String,
    pub plugin_version: String,
    pub plugin_sha512: String,
    pub worker_fingerprint: String,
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
            sandbox_fingerprint: sandbox_policy_fingerprint(policy),
            trust_boundary_digest: scope.trust_boundary_digest.clone(),
            run_role: run_role.into(),
            isolation_tag: isolation_tag.into(),
        };
        Ok((key, scope))
    }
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
        slot.child.kill();
        record_discard(false);
        return Err(format!(
            "Warm test worker rejected request: {}",
            err.message.unwrap_or_else(|| "unknown error".into())
        ));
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
/// Resets `sys.modules`, `sys.path`, `os.environ`, and `cwd` between requests and reports
/// `isolationGuaranteed: false` if a test leaves unexpected process-level mutations.
pub const PYTHON_PYTEST_WARM_WORKER_SCRIPT: &str = r#"import importlib
import io
import json
import os
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout

BASELINE_ENV = dict(os.environ)
BASELINE_MODULES = set(sys.modules.keys())
BASELINE_PATH = list(sys.path)
BASE_CWD = os.getcwd()


def restore_environment():
    leaked = False
    os.chdir(BASE_CWD)
    current_keys = set(os.environ.keys())
    base_keys = set(BASELINE_ENV.keys())
    if current_keys != base_keys or any(os.environ.get(k) != BASELINE_ENV[k] for k in base_keys):
        leaked = True
        os.environ.clear()
        os.environ.update(BASELINE_ENV)
    for mod_name in list(sys.modules.keys()):
        if mod_name not in BASELINE_MODULES:
            sys.modules.pop(mod_name, None)
    sys.path[:] = list(BASELINE_PATH)
    importlib.invalidate_caches()
    return not leaked


def run_pytest_in_process(workspace_root, selectors, expected_suite_ids):
    import pytest
    report_path = os.path.join(workspace_root, ".ket-warm-junit.xml")
    if os.path.exists(report_path):
        os.remove(report_path)
    os.chdir(workspace_root)
    if workspace_root not in sys.path:
        sys.path.insert(0, workspace_root)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    args = ["-q", f"--junitxml={report_path}", "-o", "cache_dir=.ket-pytest-cache"] + list(selectors)
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        exit_code = int(pytest.main(args))
    if not os.path.isfile(report_path):
        raise RuntimeError(
            f"pytest warm worker produced no JUnit XML (exit {exit_code}): {err_buf.getvalue()}{out_buf.getvalue()}"
        )
    tree = ET.parse(report_path)
    root = tree.getroot()
    cases_by_suite = {}
    suite_map = {}
    for sid in expected_suite_ids:
        fpath = sid[len("suite:"):] if sid.startswith("suite:") else sid
        suite_map[fpath] = sid
        cases_by_suite[sid] = []
    for tc in root.iter("testcase"):
        classname = (tc.attrib.get("classname") or "").strip()
        name = (tc.attrib.get("name") or "").strip()
        matched_sid = None
        matched_path = None
        for fpath, sid in suite_map.items():
            stem = fpath[:-3] if fpath.endswith(".py") else fpath
            mod = stem.replace("/", ".")
            leaf = stem.rsplit("/", 1)[-1]
            if classname == mod or classname == leaf or classname.startswith(mod + ".") or classname.startswith(leaf + "."):
                matched_sid = sid
                matched_path = fpath
                break
        if matched_sid is None and len(expected_suite_ids) == 1:
            matched_sid = expected_suite_ids[0]
            matched_path = matched_sid[len("suite:"):] if matched_sid.startswith("suite:") else matched_sid
        if matched_sid is None:
            continue
        err_el = tc.find("error")
        fail_el = tc.find("failure")
        skip_el = tc.find("skipped")
        if err_el is not None:
            outcome = "error"
            detail = (err_el.attrib.get("message") or "") + (": " + (err_el.text or "").strip() if (err_el.text or "").strip() else "")
        elif fail_el is not None:
            outcome = "failed"
            detail = (fail_el.attrib.get("message") or "") + (": " + (fail_el.text or "").strip() if (fail_el.text or "").strip() else "")
        elif skip_el is not None:
            outcome = "skipped"
            detail = skip_el.attrib.get("message") or "skipped"
        else:
            outcome = "passed"
            detail = None
        case_key = name
        group = name.split("[", 1)[0]
        cases_by_suite[matched_sid].append({
            "id": f"suite:{matched_path}:{case_key}",
            "caseKey": case_key,
            "group": group,
            "displayName": f"Pytest {matched_path}::{case_key}",
            "outcome": outcome,
            "detail": detail,
        })
    suites = []
    for sid in expected_suite_ids:
        fpath = sid[len("suite:"):] if sid.startswith("suite:") else sid
        suites.append({
            "suiteId": sid,
            "filePath": fpath,
            "granularity": "case",
            "caseIsolated": True,
            "cases": cases_by_suite.get(sid, []),
            "suiteErrors": [],
        })
    return suites


def handle_request(params):
    t0 = time.monotonic()
    workspace_root = params["workspaceRoot"]
    selectors = params.get("selectors") or []
    expected_suite_ids = params.get("expectedSuiteIds") or []
    try:
        suites = run_pytest_in_process(workspace_root, selectors, expected_suite_ids)
    finally:
        clean = restore_environment()
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "suites": suites,
        "isolationGuaranteed": clean,
        "isolationNote": None if clean else "test mutated process environment; discarding worker",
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
