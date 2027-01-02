//! Warm incremental polyglot verification workspaces and compiler workers.
//!
//! Persists projected source overlays, dependency links, and incremental compiler state
//! across verification calls so single-node edits sync only `O(k log N)` Merkle-dirty
//! modules and assets while staying fail-closed with cold verification.

use crate::cache::{
    changed_touches_langs_or_assets, config_and_asset_digest_checked, dirty_cone_for_langs,
    dirty_cone_requires_full_graph, full_language_subgraph_digest, hash_inline_witness,
    hash_typecheck_spec, hash_witness_batch, sandbox_policy_bypass_reason,
    subgraph_nondeterminism_reason,
    verifier_fingerprint_for_adapter_checked, verifier_fingerprint_for_lang_checked,
    witness_subgraph_nodes, CacheLookupResult, CachedVerificationPayload, DeterminismTier,
    VerificationCache, VerificationCacheKey,
};
use crate::files::{output_path, verify_canonical_parent_within_root};
use crate::python::{
    python_interpreter_in, run_python_witnesses, PythonLanguageAdapter, CHECK_PROJECT_IMPORTS,
    CHECK_SYNTAX_ONLY,
};
use crate::registry::{LanguageAdapter, LanguageRegistry};
use crate::rust_lang::{
    locate_cargo_roots, run_cargo_witnesses, run_sandboxed_cargo, validate_cargo_workspace_safety,
    RustLanguageAdapter,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    spawn_sandboxed_interactive, SandboxPolicy, SandboxSpawnError, SandboxedChild,
    DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT, DEFAULT_WITNESS_TIMEOUT,
    DEFAULT_WORKER_REQUEST_TIMEOUT,
};
use crate::svelte::{script, SvelteLanguageAdapter};
use crate::ts::{
    check_projected_ts_syntax, ensure_ts_configs, extra_read_paths_for_tsc_cmd,
    resolve_tsc_cmd_js_entrypoint, run_ts_witnesses_for_files, TypeScriptLanguageAdapter,
};
use crate::verification::{
    ancestors_in, clone_overlay_for_witness, configs_in, link_dependencies_in, Workspace,
};
use ket_core::{
    resolve_template, CheckDeterminismClass, EdgeKind, EvidenceDecision, EvidenceOutcome,
    EvidenceReason, ModuleName, NodeId, NodeKind, SandboxTelemetry, SemanticGraph,
    VerificationEvidenceSummary, VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_POOLED_SCOPES: usize = 8;

const TS_WORKER_SCRIPT: &str = r"
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const ts = require(process.argv[1]);
const configPath = path.resolve(process.argv[2]);
const configDir = path.dirname(configPath);
const caseSensitive = ts.sys.useCaseSensitiveFileNames;
const norm = (p) => {
  const resolved = path.resolve(p);
  return caseSensitive ? resolved : resolved.toLowerCase();
};

const formatHost = {
  getCanonicalFileName: (p) => (caseSensitive ? p : p.toLowerCase()),
  getCurrentDirectory: () => configDir,
  getNewLine: () => '\n',
};

const sfCache = new Map();
let prevProgram = undefined;
let parsedConfig = null;
let cachedRootNames = [];
let host = null;

function createHost(options) {
  const h = ts.createIncrementalCompilerHost(options, ts.sys);
  const origGetSourceFile = h.getSourceFile.bind(h);
  h.getSourceFile = (fileName, languageVersionOrOptions, onError, shouldCreateNewSourceFile) => {
    const key = norm(fileName);
    if (!shouldCreateNewSourceFile && sfCache.has(key)) {
      return sfCache.get(key);
    }
    const sf = origGetSourceFile(fileName, languageVersionOrOptions, onError, shouldCreateNewSourceFile);
    if (sf) {
      sfCache.set(key, sf);
    }
    return sf;
  };
  return h;
}

function loadConfig() {
  const read = ts.readConfigFile(configPath, ts.sys.readFile);
  if (read.error) {
    return { error: ts.formatDiagnostics([read.error], formatHost).trim() };
  }
  const parsed = ts.parseJsonConfigFileContent(
    read.config,
    ts.sys,
    configDir,
    { noEmit: true, allowImportingTsExtensions: true },
    configPath
  );
  parsedConfig = parsed;
  cachedRootNames = parsed.fileNames.slice();
  return { parsed };
}

function runCheck(req) {
  const needReload =
    !parsedConfig ||
    Boolean(req.reloadConfig) ||
    (Array.isArray(req.added) && req.added.length > 0) ||
    (Array.isArray(req.removed) && req.removed.length > 0);
  if (needReload) {
    const loaded = loadConfig();
    if (loaded.error) {
      return { ok: false, errors: [loaded.error] };
    }
    if (!host || req.reloadConfig) {
      host = createHost(loaded.parsed.options);
    }
    if (req.reloadConfig) {
      sfCache.clear();
      prevProgram = undefined;
    }
  }
  for (const p of req.changed || []) {
    sfCache.delete(norm(p));
  }
  for (const p of req.added || []) {
    sfCache.delete(norm(p));
  }
  for (const p of req.removed || []) {
    sfCache.delete(norm(p));
  }
  const builder = ts.createSemanticDiagnosticsBuilderProgram(
    cachedRootNames,
    parsedConfig.options,
    host,
    prevProgram
  );
  prevProgram = builder;
  const diags = [
    ...(parsedConfig.errors || []),
    ...builder.getConfigFileParsingDiagnostics(),
    ...builder.getOptionsDiagnostics(),
    ...builder.getGlobalDiagnostics(),
    ...builder.getSyntacticDiagnostics(),
    ...builder.getSemanticDiagnostics(),
  ];
  if (diags.length === 0) {
    return { ok: true, errors: [] };
  }
  return { ok: false, errors: [ts.formatDiagnostics(diags, formatHost).trim()] };
}

process.stdout.write(JSON.stringify({ ready: true }) + '\n');
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch (e) {
    process.stdout.write(JSON.stringify({ ok: false, fatal: String(e) }) + '\n');
    return;
  }
  if (req.cmd === 'shutdown') {
    process.exit(0);
  }
  try {
    const res = runCheck(req);
    process.stdout.write(JSON.stringify(res) + '\n');
  } catch (e) {
    process.stdout.write(
      JSON.stringify({ ok: false, fatal: String(e && e.stack ? e.stack : e) }) + '\n'
    );
  }
});
rl.on('close', () => process.exit(0));
";

const PY_WORKER_SCRIPT: &str = r#"
import ast, importlib, importlib.util, json, os, sys

base_path = list(sys.path)

def check_one(path, cwd, check_imports):
    with open(path, 'rb') as source:
        raw = source.read()
    compile(raw, path, 'exec', dont_inherit=True)
    if check_imports:
        tree = ast.parse(raw, filename=path)
        importlib.invalidate_caches()
        try:
            sys.path[:] = [os.path.dirname(path), os.path.join(cwd, 'src')] + base_path
            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    names = [alias.name for alias in stmt.names]
                elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
                    names = [stmt.module]
                else:
                    continue
                for name in names:
                    package = name.partition('.')[0]
                    if importlib.util.find_spec(package) is None:
                        raise ModuleNotFoundError(package)
        finally:
            sys.path[:] = base_path

sys.stdout.write(json.dumps({"ready": True}) + "\n")
sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("cmd") == "shutdown":
        break
    cwd = req.get("cwd") or os.getcwd()
    check_imports = bool(req.get("checkImports"))
    errors = []
    for path in req.get("files", []):
        try:
            check_one(path, cwd, check_imports)
        except Exception as exc:
            errors.append({"file": path, "error": f"{type(exc).__name__}: {exc}"})
    sys.stdout.write(json.dumps({"ok": len(errors) == 0, "errors": errors}) + "\n")
    sys.stdout.flush()
"#;

const PY_BATCH_SCRIPT: &str = r#"
import ast, importlib.util, json, os, sys

check_imports = sys.argv[1] == "1"
cwd = sys.argv[2]
files = sys.argv[3:]
base_path = list(sys.path)
errors = []

for path in files:
    try:
        with open(path, 'rb') as source:
            raw = source.read()
        compile(raw, path, 'exec', dont_inherit=True)
        if check_imports:
            tree = ast.parse(raw, filename=path)
            try:
                sys.path[:] = [os.path.dirname(path), os.path.join(cwd, 'src')] + base_path
                for stmt in tree.body:
                    if isinstance(stmt, ast.Import):
                        names = [alias.name for alias in stmt.names]
                    elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
                        names = [stmt.module]
                    else:
                        continue
                    for name in names:
                        package = name.partition('.')[0]
                        if importlib.util.find_spec(package) is None:
                            raise ModuleNotFoundError(package)
            finally:
                sys.path[:] = base_path
    except Exception as exc:
        errors.append({"file": path, "error": f"{type(exc).__name__}: {exc}"})

sys.stdout.write(json.dumps({"ok": len(errors) == 0, "errors": errors}) + "\n")
"#;

fn global_npm_root() -> Option<&'static Path> {
    static CACHE: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let cmd = if cfg!(windows) { "npm.cmd" } else { "npm" };
            let out = crate::sandbox::output_guarded_command(
                Command::new(cmd).args(["root", "-g"]),
            )
            .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8(out.stdout).ok()?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        })
        .as_deref()
}

pub(crate) fn global_tsc_js() -> Option<PathBuf> {
    let root = global_npm_root()?;
    let candidate = root.join("typescript/bin/tsc");
    candidate.is_file().then_some(candidate)
}

fn resolve_typescript_module(
    root: &Path,
    original: Option<&Path>,
    config: &Path,
) -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("KET_TSC_CMD") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let custom_path = PathBuf::from(trimmed);
            if let Some(parent) = custom_path.parent() {
                for candidate in [
                    parent.join("../lib/typescript.js"),
                    parent.join("node_modules/typescript/lib/typescript.js"),
                    parent.join("../node_modules/typescript/lib/typescript.js"),
                ] {
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
            return None;
        }
    }

    for base in ancestors_in(root, config) {
        let candidate = base.join("node_modules/typescript/lib/typescript.js");
        if candidate.is_file() {
            return Some(candidate);
        }
        if base.join("node_modules/typescript/bin/tsc").is_file() {
            return None;
        }
    }
    if let Some(orig) = original {
        for base in orig.ancestors() {
            let candidate = base.join("node_modules/typescript/lib/typescript.js");
            if candidate.is_file() {
                return Some(candidate);
            }
            if base.join("node_modules/typescript/bin/tsc").is_file() {
                return None;
            }
        }
    }
    if let Ok(node_path) = std::env::var("NODE_PATH") {
        for entry in std::env::split_paths(&node_path) {
            let candidate = entry.join("typescript/lib/typescript.js");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(global_root) = global_npm_root() {
        let candidate = global_root.join("typescript/lib/typescript.js");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn resolve_typescript_module_for_graph(graph: &SemanticGraph) -> Option<PathBuf> {
    let orig = graph
        .dependency_root("npm")
        .or_else(|| graph.project_root());
    let root = orig.unwrap_or_else(|| Path::new("."));
    let config = root.join("tsconfig.json");
    resolve_typescript_module(root, orig, &config)
}

fn is_config_asset_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let name = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    name.starts_with("tsconfig")
        || name == "package.json"
        || name == "cargo.toml"
        || name == "cargo.lock"
        || name == "pyproject.toml"
        || name.ends_with(".d.ts")
        || Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

struct GraphDelta {
    dirty_lang_modules: BTreeMap<String, BTreeSet<ModuleName>>,
    changed_assets: BTreeSet<NodeId>,
    changed_ids: BTreeSet<NodeId>,
    config_invalidated: bool,
}

pub(crate) fn blood_delta(prev: &SemanticGraph, next: &SemanticGraph) -> BTreeSet<ModuleName> {
    let mut delta = compute_graph_delta(prev, next);
    let mut modules = delta.dirty_lang_modules.remove("blood").unwrap_or_default();
    for id in delta.changed_ids {
        for graph in [prev, next] {
            if let Some(n) = graph
                .get_node(&id)
                .filter(|n| n.language == "blood" && n.directive.as_deref() == Some(n.id.as_str()))
            {
                for member in graph.get_nodes_by_module(&n.module) {
                    for caller in graph.incoming_referrers(&member.id) {
                        if let Some(v) = graph.get_node(&caller) {
                            modules.insert(v.module.as_str().to_owned());
                        }
                    }
                }
            }
        }
    }
    modules
}

fn compute_graph_delta(prev: &SemanticGraph, next: &SemanticGraph) -> GraphDelta {
    let changed_ids = prev.diff_node_ids(next);
    let mut dirty_lang_modules: BTreeMap<String, BTreeSet<ModuleName>> = BTreeMap::new();
    let mut changed_assets = BTreeSet::new();
    let mut config_invalidated = false;

    for id in &changed_ids {
        let old = prev.get_node(id);
        let new = next.get_node(id);
        let is_asset = old.is_some_and(|n| n.kind == NodeKind::Asset)
            || new.is_some_and(|n| n.kind == NodeKind::Asset);
        if is_asset {
            changed_assets.insert(id.clone());
            for node in old.into_iter().chain(new) {
                let rel = node.file_path.as_deref().unwrap_or(&node.name);
                if is_config_asset_path(rel) {
                    config_invalidated = true;
                }
            }
            continue;
        }
        for node in old.into_iter().chain(new) {
            if !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
                && !node.kind.is_resource_semantic()
            {
                dirty_lang_modules
                    .entry(node.language.as_str().to_owned())
                    .or_default()
                    .insert(node.module.as_str().to_owned());
            }
        }
        let callers_need_reproject = match (old, new) {
            (Some(o), Some(n)) => {
                o.name != n.name
                    || o.module != n.module
                    || o.file_path != n.file_path
                    || o.kind != n.kind
            }
            _ => true,
        };
        if callers_need_reproject {
            let mut referrers = prev.incoming_referrers(id);
            referrers.extend(next.incoming_referrers(id));
            for ref_id in referrers {
                for ref_node in prev.get_node(&ref_id).into_iter().chain(next.get_node(&ref_id)) {
                    if ref_node.kind != NodeKind::Asset
                        && !ref_node.kind.is_polyglot_resource()
                        && !ref_node.kind.is_secret()
                        && !ref_node.is_opaque_scope()
                        && !ref_node.kind.is_resource_semantic()
                    {
                        dirty_lang_modules
                            .entry(ref_node.language.as_str().to_owned())
                            .or_default()
                            .insert(ref_node.module.as_str().to_owned());
                    }
                }
            }
        }
    }

    GraphDelta {
        dirty_lang_modules,
        changed_assets,
        changed_ids,
        config_invalidated,
    }
}

fn sync_assets_incremental(
    sources: &Path,
    graph: &SemanticGraph,
    changed_assets: Option<&BTreeSet<NodeId>>,
    written_assets: &mut BTreeMap<NodeId, PathBuf>,
) -> Result<(), String> {
    if let Some(changed) = changed_assets {
        for id in changed {
            if let Some(node) = graph.get_node(id).filter(|n| n.kind == NodeKind::Asset) {
                let rel = node.file_path.as_deref().unwrap_or(&node.name);
                let dest = output_path(sources, rel)?;
                if let Some(old_path) = written_assets.get(id) {
                    if old_path != &dest {
                        let _ = fs::remove_file(old_path);
                    }
                }
                if crate::assets::write_asset_for_graph(sources, graph, node, true)?.is_some() {
                    written_assets.insert(id.clone(), dest);
                }
            } else if let Some(old_path) = written_assets.remove(id) {
                let _ = fs::remove_file(&old_path);
            }
        }
    } else {
        for node in graph.nodes.values().filter(|n| n.kind == NodeKind::Asset) {
            let rel = node.file_path.as_deref().unwrap_or(&node.name);
            let dest = output_path(sources, rel)?;
            if crate::assets::write_asset_for_graph(sources, graph, node, true)?.is_some() {
                written_assets.insert(node.id.clone(), dest);
            }
        }
    }
    Ok(())
}

fn remove_file_and_empty_parents(path: &Path, stop_at: &Path) {
    let _ = fs::remove_file(path);
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir == stop_at || !dir.starts_with(stop_at) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerSandboxKey {
    unsafe_allow_unsandboxed: bool,
    force_unavailable_for_test: bool,
    extra_read_paths: Vec<PathBuf>,
}

impl WorkerSandboxKey {
    fn from_policy(policy: &SandboxPolicy) -> Self {
        let mut extra = policy.extra_read_paths.clone();
        extra.sort();
        extra.dedup();
        Self {
            unsafe_allow_unsandboxed: policy.unsafe_allow_unsandboxed,
            force_unavailable_for_test: policy.force_unavailable_for_test,
            extra_read_paths: extra,
        }
    }
}

fn worker_request_timeout(policy: &SandboxPolicy) -> Duration {
    if policy.timeout < DEFAULT_WITNESS_TIMEOUT {
        policy.timeout
    } else {
        policy.timeout.max(DEFAULT_WORKER_REQUEST_TIMEOUT)
    }
}

#[derive(Debug, Deserialize)]
struct TsWorkerReply {
    ok: bool,
    #[serde(default)]
    errors: Vec<String>,
    #[serde(default)]
    fatal: Option<String>,
}

struct TsWarmWorker {
    child: SandboxedChild,
    ts_module: PathBuf,
    config_path: PathBuf,
    sandbox_key: WorkerSandboxKey,
}

impl std::fmt::Debug for TsWarmWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsWarmWorker")
            .field("ts_module", &self.ts_module)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl TsWarmWorker {
    fn spawn(
        ts_module: &Path,
        config_path: &Path,
        cwd: &Path,
        policy: &SandboxPolicy,
    ) -> Result<Self, SandboxSpawnError> {
        let mut worker_policy = policy
            .for_compiler(DEFAULT_WORKER_REQUEST_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        if let Some(ts_pkg_root) = ts_module.parent().and_then(Path::parent) {
            if ts_pkg_root.is_dir() {
                worker_policy = worker_policy.with_extra_read_path(ts_pkg_root);
            }
        } else if let Some(parent) = ts_module.parent() {
            if parent.is_dir() {
                worker_policy = worker_policy.with_extra_read_path(parent);
            }
        }
        let sandbox_key = WorkerSandboxKey::from_policy(&worker_policy);
        let ts_mod_str = ts_module.to_string_lossy().into_owned();
        let cfg_str = config_path.to_string_lossy().into_owned();
        let mut child = spawn_sandboxed_interactive(
            "node",
            &["-e", TS_WORKER_SCRIPT, &ts_mod_str, &cfg_str],
            cwd,
            &worker_policy,
        )?;
        let timeout = worker_request_timeout(policy);
        let ready_line = child
            .read_line_timeout(timeout)
            .map_err(|e| SandboxSpawnError::Io(std::io::Error::other(e)))?;
        let parsed: serde_json::Value = serde_json::from_str(&ready_line)
            .map_err(|e| SandboxSpawnError::Io(std::io::Error::other(e)))?;
        if parsed.get("ready").and_then(serde_json::Value::as_bool) != Some(true) {
            child.kill();
            return Err(SandboxSpawnError::Io(std::io::Error::other(
                "ts worker failed ready handshake",
            )));
        }
        Ok(Self {
            child,
            ts_module: ts_module.to_path_buf(),
            config_path: config_path.to_path_buf(),
            sandbox_key,
        })
    }

    fn telemetry(&self) -> SandboxTelemetry {
        self.child.telemetry().clone()
    }

    fn check(
        &mut self,
        changed: &[PathBuf],
        added: &[PathBuf],
        removed: &[PathBuf],
        reload_config: bool,
        timeout: Duration,
    ) -> Result<Vec<String>, String> {
        let req = json!({
            "changed": changed.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "added": added.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "removed": removed.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "reloadConfig": reload_config,
        });
        self.child
            .write_line(&req.to_string())
            .map_err(|e| format!("ts worker write failed: {e}"))?;
        let line = self
            .child
            .read_line_timeout(timeout)
            .map_err(|e| format!("ts worker read failed: {e}"))?;
        let reply: TsWorkerReply =
            serde_json::from_str(&line).map_err(|e| format!("ts worker protocol error: {e}"))?;
        if let Some(fatal) = reply.fatal {
            return Err(format!("ts worker fatal error: {fatal}"));
        }
        if reply.ok {
            Ok(Vec::new())
        } else {
            Ok(reply.errors)
        }
    }
}

impl Drop for TsWarmWorker {
    fn drop(&mut self) {
        let _ = self.child.write_line(r#"{"cmd":"shutdown"}"#);
        self.child.kill();
    }
}

#[derive(Debug, Deserialize)]
struct PyCheckError {
    file: String,
    error: String,
}

#[derive(Debug, Deserialize)]
struct PyWorkerReply {
    ok: bool,
    #[serde(default)]
    errors: Vec<PyCheckError>,
}

struct PyWarmWorker {
    child: SandboxedChild,
    interpreter: String,
    sandbox_key: WorkerSandboxKey,
}

impl std::fmt::Debug for PyWarmWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PyWarmWorker")
            .field("interpreter", &self.interpreter)
            .finish_non_exhaustive()
    }
}

impl PyWarmWorker {
    fn spawn(
        interpreter: &str,
        cwd: &Path,
        policy: &SandboxPolicy,
    ) -> Result<Self, SandboxSpawnError> {
        let worker_policy = policy
            .for_compiler(DEFAULT_WORKER_REQUEST_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let sandbox_key = WorkerSandboxKey::from_policy(&worker_policy);
        let mut child = spawn_sandboxed_interactive(
            interpreter,
            &["-I", "-B", "-c", PY_WORKER_SCRIPT],
            cwd,
            &worker_policy,
        )?;
        let timeout = worker_request_timeout(policy);
        let ready_line = child
            .read_line_timeout(timeout)
            .map_err(|e| SandboxSpawnError::Io(std::io::Error::other(e)))?;
        let parsed: serde_json::Value = serde_json::from_str(&ready_line)
            .map_err(|e| SandboxSpawnError::Io(std::io::Error::other(e)))?;
        if parsed.get("ready").and_then(serde_json::Value::as_bool) != Some(true) {
            child.kill();
            return Err(SandboxSpawnError::Io(std::io::Error::other(
                "py worker failed ready handshake",
            )));
        }
        Ok(Self {
            child,
            interpreter: interpreter.to_owned(),
            sandbox_key,
        })
    }

    fn telemetry(&self) -> SandboxTelemetry {
        self.child.telemetry().clone()
    }

    fn check(
        &mut self,
        files: &[PathBuf],
        cwd: &Path,
        check_imports: bool,
        timeout: Duration,
    ) -> Result<PyWorkerReply, String> {
        let req = json!({
            "cwd": cwd.to_string_lossy().into_owned(),
            "checkImports": check_imports,
            "files": files.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        });
        self.child
            .write_line(&req.to_string())
            .map_err(|e| format!("py worker write failed: {e}"))?;
        let line = self
            .child
            .read_line_timeout(timeout)
            .map_err(|e| format!("py worker read failed: {e}"))?;
        serde_json::from_str(&line).map_err(|e| format!("py worker protocol error: {e}"))
    }
}

impl Drop for PyWarmWorker {
    fn drop(&mut self) {
        let _ = self.child.write_line(r#"{"cmd":"shutdown"}"#);
        self.child.kill();
    }
}

struct TsWarmState {
    root: PathBuf,
    sources: PathBuf,
    original: Option<PathBuf>,
    project_fingerprint: String,
    linked_dirs: BTreeSet<PathBuf>,
    linked_dep_paths: BTreeSet<PathBuf>,
    dep_links: BTreeMap<PathBuf, PathBuf>,
    last_graph: Option<SemanticGraph>,
    written_ts: BTreeMap<(ModuleName, String), PathBuf>,
    written_svelte: BTreeMap<(ModuleName, String), PathBuf>,
    written_assets: BTreeMap<NodeId, PathBuf>,
    syntax_errors: BTreeMap<(String, ModuleName, String), Vec<String>>,
    cached_configs: BTreeSet<PathBuf>,
    workers: BTreeMap<PathBuf, TsWarmWorker>,
    has_svelte: bool,
    pending_changed: Vec<PathBuf>,
    pending_added: Vec<PathBuf>,
    pending_removed: Vec<PathBuf>,
    pending_reload: bool,
    /// Drop workers first so Windows releases their working directories before cleanup.
    _temp: tempfile::TempDir,
}

impl std::fmt::Debug for TsWarmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsWarmState")
            .field("root", &self.root)
            .field("ts_modules", &self.written_ts.len())
            .field("svelte_modules", &self.written_svelte.len())
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl TsWarmState {
    const MARKERS: &'static [&'static str] = &["tsconfig.json", "package.json", "node_modules"];

    fn create(graph: &SemanticGraph) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = temp.path().to_owned();
        let (sources, original, project_fingerprint) =
            Workspace::prepare_overlay(&root, graph, Self::MARKERS)?;
        Ok(Self {
            _temp: temp,
            root,
            sources,
            original,
            project_fingerprint,
            linked_dirs: BTreeSet::new(),
            linked_dep_paths: BTreeSet::new(),
            dep_links: BTreeMap::new(),
            last_graph: None,
            written_ts: BTreeMap::new(),
            written_svelte: BTreeMap::new(),
            written_assets: BTreeMap::new(),
            syntax_errors: BTreeMap::new(),
            cached_configs: BTreeSet::new(),
            workers: BTreeMap::new(),
            has_svelte: false,
            pending_changed: Vec::new(),
            pending_added: Vec::new(),
            pending_removed: Vec::new(),
            pending_reload: false,
        })
    }

    fn policy_with_deps(&self, policy: &SandboxPolicy) -> SandboxPolicy {
        policy
            .clone()
            .with_extra_read_paths(self.linked_dep_paths.iter().cloned())
    }

    fn sync_overlay(&mut self, graph: &SemanticGraph, has_svelte: bool) -> Result<(), String> {
        let mut changed_files = Vec::new();
        let mut added_files = Vec::new();
        let mut removed_files = Vec::new();
        let mut reload_config = if self.has_svelte == has_svelte {
            false
        } else {
            self.has_svelte = has_svelte;
            true
        };

        let (ts_dirty, sv_dirty, changed_assets_opt) = if let Some(prev) = &self.last_graph {
            let delta = compute_graph_delta(prev, graph);
            if delta.config_invalidated {
                reload_config = true;
            }
            (
                delta.dirty_lang_modules.get("ts").cloned().unwrap_or_default(),
                delta
                    .dirty_lang_modules
                    .get("svelte")
                    .cloned()
                    .unwrap_or_default(),
                Some(delta.changed_assets),
            )
        } else {
            let all_mods: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
            (all_mods.clone(), all_mods, None)
        };

        sync_assets_incremental(
            &self.sources,
            graph,
            changed_assets_opt.as_ref(),
            &mut self.written_assets,
        )?;

        if !ts_dirty.is_empty() {
            let projected = TypeScriptLanguageAdapter.project_modules(graph, &ts_dirty)?;
            let mut returned_keys: BTreeSet<(ModuleName, String)> = BTreeSet::new();
            for module in &projected {
                let rel = module
                    .file_path
                    .as_deref()
                    .unwrap_or(&module.file_name)
                    .to_string();
                let mod_key = (module.module_name.clone(), rel.clone());
                returned_keys.insert(mod_key.clone());
                let dest = output_path(&self.sources, &rel)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                verify_canonical_parent_within_root(&self.sources, &dest)?;
                let prev_path = self.written_ts.get(&mod_key).cloned();
                if let Some(old_path) = &prev_path {
                    if old_path == &dest {
                        changed_files.push(dest.clone());
                    } else {
                        remove_file_and_empty_parents(old_path, &self.sources);
                        removed_files.push(old_path.clone());
                        added_files.push(dest.clone());
                    }
                } else {
                    added_files.push(dest.clone());
                }
                fs::write(&dest, &module.code).map_err(|e| e.to_string())?;
                let syn_errs = check_projected_ts_syntax(std::slice::from_ref(module));
                let err_key = ("ts".to_string(), module.module_name.clone(), rel);
                if syn_errs.is_empty() {
                    self.syntax_errors.remove(&err_key);
                } else {
                    self.syntax_errors.insert(err_key, syn_errs);
                }
                self.written_ts.insert(mod_key, dest);
            }
            let stale_ts: Vec<(ModuleName, String)> = self
                .written_ts
                .keys()
                .filter(|(m, _)| ts_dirty.contains(m))
                .filter(|k| !returned_keys.contains(*k))
                .cloned()
                .collect();
            for key in stale_ts {
                if let Some(old_path) = self.written_ts.remove(&key) {
                    remove_file_and_empty_parents(&old_path, &self.sources);
                    removed_files.push(old_path);
                }
                self.syntax_errors
                    .remove(&("ts".to_string(), key.0, key.1));
            }
        }

        if !sv_dirty.is_empty() {
            let projected = SvelteLanguageAdapter.project_modules(graph, &sv_dirty)?;
            let mut returned_keys: BTreeSet<(ModuleName, String)> = BTreeSet::new();
            for mut module in projected {
                let script = script(&module.code)?;
                if script.is_empty() {
                    continue;
                }
                let base_rel = module.file_path.as_deref().unwrap_or(&module.file_name);
                let rel = format!("{base_rel}.ts");
                let mod_key = (module.module_name.clone(), rel.clone());
                returned_keys.insert(mod_key.clone());
                module.file_path = Some(rel.clone());
                module.code = script;
                let dest = output_path(&self.sources, &rel)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                verify_canonical_parent_within_root(&self.sources, &dest)?;
                let prev_path = self.written_svelte.get(&mod_key).cloned();
                if let Some(old_path) = &prev_path {
                    if old_path == &dest {
                        changed_files.push(dest.clone());
                    } else {
                        remove_file_and_empty_parents(old_path, &self.sources);
                        removed_files.push(old_path.clone());
                        added_files.push(dest.clone());
                    }
                } else {
                    added_files.push(dest.clone());
                }
                fs::write(&dest, &module.code).map_err(|e| e.to_string())?;
                self.written_svelte.insert(mod_key, dest);
            }
            let stale_sv: Vec<(ModuleName, String)> = self
                .written_svelte
                .keys()
                .filter(|(m, _)| sv_dirty.contains(m))
                .filter(|k| !returned_keys.contains(*k))
                .cloned()
                .collect();
            for key in stale_sv {
                if let Some(old_path) = self.written_svelte.remove(&key) {
                    remove_file_and_empty_parents(&old_path, &self.sources);
                    removed_files.push(old_path);
                }
            }
        }

        let newly_touched: Vec<PathBuf> = added_files
            .iter()
            .chain(changed_files.iter())
            .cloned()
            .collect();
        if !newly_touched.is_empty() {
            link_dependencies_in(
                &self.root,
                self.original.as_deref(),
                &newly_touched,
                &mut self.linked_dirs,
                &mut self.linked_dep_paths,
                &mut self.dep_links,
            )?;
        }

        self.pending_changed.extend(changed_files);
        self.pending_added.extend(added_files);
        self.pending_removed.extend(removed_files);
        self.pending_reload |= reload_config;
        self.last_graph = Some(graph.clone());
        Ok(())
    }

    fn run_isolated_witnesses(
        &self,
        graph: &SemanticGraph,
        files: &[(ModuleName, String)],
        witnesses: &[Witness],
        lang: &str,
        policy: &SandboxPolicy,
    ) -> Result<Vec<WitnessResult>, String> {
        let ephemeral = tempfile::tempdir().map_err(|e| e.to_string())?;
        let ephemeral_sources = clone_overlay_for_witness(
            &self.root,
            &self.sources,
            ephemeral.path(),
            &self.dep_links,
        )?;
        let wit_policy = self.policy_with_deps(policy);
        run_ts_witnesses_for_files(
            graph,
            &ephemeral_sources,
            files,
            witnesses,
            lang,
            &wit_policy,
        )
    }

    fn verify_witnesses_only(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        lang: &str,
        has_svelte: bool,
        policy: &SandboxPolicy,
    ) -> Result<(Vec<WitnessResult>, f64, f64), String> {
        let t0 = Instant::now();
        self.sync_overlay(graph, has_svelte)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_wit = Instant::now();
        let files: Vec<(ModuleName, String)> = if lang == "svelte" {
            self.written_svelte.keys().cloned().collect()
        } else {
            self.written_ts.keys().cloned().collect()
        };
        let results = self.run_isolated_witnesses(graph, &files, witnesses, lang, policy)?;
        Ok((results, proj_ms, t_wit.elapsed().as_secs_f64() * 1000.0))
    }

    fn verify(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        has_ts: bool,
        has_svelte: bool,
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        self.sync_overlay(graph, has_svelte)?;
        let changed_files = std::mem::take(&mut self.pending_changed);
        let added_files = std::mem::take(&mut self.pending_added);
        let removed_files = std::mem::take(&mut self.pending_removed);
        let reload_config = std::mem::take(&mut self.pending_reload);

        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();

        let mut type_errors: Vec<String> = self
            .syntax_errors
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;

        let has_any_files = !self.written_ts.is_empty() || !self.written_svelte.is_empty();
        if has_any_files {
            if self.cached_configs.is_empty()
                || reload_config
                || !added_files.is_empty()
                || !removed_files.is_empty()
            {
                let all_files: Vec<PathBuf> = self
                    .written_ts
                    .values()
                    .chain(self.written_svelte.values())
                    .cloned()
                    .collect();
                self.cached_configs =
                    ensure_ts_configs(graph, &self.root, &all_files, has_svelte)?;
                self.workers
                    .retain(|cfg, _| self.cached_configs.contains(cfg));
            }
            let configs: Vec<PathBuf> = self.cached_configs.iter().cloned().collect();
            for config in configs {
                let (errs, tel) = self.check_ts_config(
                    &config,
                    &changed_files,
                    &added_files,
                    &removed_files,
                    reload_config,
                    policy,
                )?;
                compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, tel);
                type_errors.extend(errs);
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        if type_errors.is_empty() && !witnesses.is_empty() {
            if has_ts {
                let ts_files: Vec<(ModuleName, String)> =
                    self.written_ts.keys().cloned().collect();
                witness_results.extend(
                    self.run_isolated_witnesses(graph, &ts_files, witnesses, "ts", policy)?,
                );
            }
            if has_svelte {
                let sv_files: Vec<(ModuleName, String)> =
                    self.written_svelte.keys().cloned().collect();
                witness_results.extend(
                    self.run_isolated_witnesses(graph, &sv_files, witnesses, "svelte", policy)?,
                );
            }
        }
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));

        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }

    fn check_ts_config(
        &mut self,
        config: &Path,
        changed: &[PathBuf],
        added: &[PathBuf],
        removed: &[PathBuf],
        reload_config: bool,
        policy: &SandboxPolicy,
    ) -> Result<(Vec<String>, Option<SandboxTelemetry>), String> {
        let dir = config.parent().ok_or("No project directory")?;
        let mut base_policy = self
            .policy_with_deps(policy)
            .for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        if dir != self.root {
            base_policy = base_policy.with_extra_read_path(&self.root);
        }
        let req_timeout = worker_request_timeout(policy);

        if let Some(ts_module) =
            resolve_typescript_module(&self.root, self.original.as_deref(), config)
        {
            let mut worker_policy = base_policy.clone();
            if let Some(ts_pkg_root) = ts_module.parent().and_then(Path::parent) {
                if ts_pkg_root.is_dir() {
                    worker_policy = worker_policy.with_extra_read_path(ts_pkg_root);
                }
            }
            let desired_key = WorkerSandboxKey::from_policy(&worker_policy);
            if self
                .workers
                .get(config)
                .is_some_and(|w| w.sandbox_key != desired_key)
            {
                self.workers.remove(config);
            }
            let was_existing = self.workers.contains_key(config);
            if !was_existing {
                match TsWarmWorker::spawn(&ts_module, config, dir, &worker_policy) {
                    Ok(worker) => {
                        self.workers.insert(config.to_path_buf(), worker);
                    }
                    Err(SandboxSpawnError::Unavailable { message, telemetry }) => {
                        return Ok((vec![message], Some(telemetry)));
                    }
                    Err(SandboxSpawnError::Io(_)) => {}
                }
            }
            if let Some(worker) = self.workers.get_mut(config) {
                match worker.check(changed, added, removed, reload_config, req_timeout) {
                    Ok(errs) => {
                        let tel = worker.telemetry();
                        return Ok((errs, Some(tel)));
                    }
                    Err(first_err) => {
                        self.workers.remove(config);
                        if was_existing {
                            match TsWarmWorker::spawn(&ts_module, config, dir, &worker_policy) {
                                Ok(mut fresh) => {
                                    if let Ok(errs) = fresh.check(&[], &[], &[], true, req_timeout) {
                                        let tel = fresh.telemetry();
                                        self.workers.insert(config.to_path_buf(), fresh);
                                        return Ok((errs, Some(tel)));
                                    }
                                }
                                Err(SandboxSpawnError::Unavailable { message, telemetry }) => {
                                    return Ok((vec![message], Some(telemetry)));
                                }
                                Err(SandboxSpawnError::Io(_)) => {}
                            }
                        } else if first_err.contains("timed out") {
                            return Ok((vec![first_err], None));
                        }
                    }
                }
            }
        }

        let buildinfo = self.root.join(".ket_warm.tsbuildinfo");
        let local = ancestors_in(&self.root, config)
            .map(|base| base.join("node_modules/typescript/bin/tsc"))
            .find(|file| file.is_file());
        let custom = std::env::var("KET_TSC_CMD")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let buildinfo_str = buildinfo.to_string_lossy().into_owned();
        let config_str = config.to_string_lossy().into_owned();
        let args = [
            "--noEmit",
            "--incremental",
            "--tsBuildInfoFile",
            &buildinfo_str,
            "--allowImportingTsExtensions",
            "-p",
            &config_str,
        ];
        let result = if let Some(ref path) = custom {
            let trimmed = path.trim();
            let cmd_policy =
                base_policy.with_extra_read_paths(extra_read_paths_for_tsc_cmd(trimmed));
            if let Some(js_entry) = resolve_tsc_cmd_js_entrypoint(trimmed) {
                let js_str = js_entry.to_string_lossy().into_owned();
                let mut node_args = vec![js_str.as_str()];
                node_args.extend_from_slice(&args);
                run_sandboxed_witness_with_policy("node", &node_args, dir, &cmd_policy)
            } else {
                run_sandboxed_witness_with_policy(trimmed, &args, dir, &cmd_policy)
            }
        } else if let Some(ref tsc) = local {
            let tsc_str = tsc.to_string_lossy().into_owned();
            let mut node_args = vec![tsc_str.as_str()];
            node_args.extend_from_slice(&args);
            run_sandboxed_witness_with_policy("node", &node_args, dir, &base_policy)
        } else if let Some(global_tsc) = global_tsc_js() {
            let mut global_policy = base_policy;
            if let Some(pkg_root) = global_tsc.parent().and_then(Path::parent) {
                if pkg_root.is_dir() {
                    global_policy = global_policy.with_extra_read_path(pkg_root);
                }
            }
            let tsc_str = global_tsc.to_string_lossy().into_owned();
            let mut node_args = vec![tsc_str.as_str()];
            node_args.extend_from_slice(&args);
            run_sandboxed_witness_with_policy("node", &node_args, dir, &global_policy)
        } else {
            let tsc_bin = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
            run_sandboxed_witness_with_policy(tsc_bin, &args, dir, &base_policy).or_else(|e| {
                if std::env::var("KET_TSC_CMD").is_ok() || e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e);
                }
                let npx_bin = if cfg!(windows) { "npx.cmd" } else { "npx" };
                let mut npx_args = vec!["--no-install", "tsc"];
                npx_args.extend_from_slice(&args);
                run_sandboxed_witness_with_policy(npx_bin, &npx_args, dir, &base_policy)
            })
        };
        match result {
            Ok(out) => {
                let tel = Some(out.telemetry);
                if out.success {
                    Ok((Vec::new(), tel))
                } else {
                    let combined = format!("{}{}", out.stdout, out.stderr);
                    let detail = if out.timed_out || combined.trim().is_empty() {
                        out.status_desc
                    } else {
                        format!(
                            "TypeScript compiler exited with {}:\n{}",
                            out.status_desc, combined
                        )
                    };
                    Ok((vec![detail], tel))
                }
            }
            Err(e) => Ok((
                vec![format!(
                    "TypeScript compiler unavailable (fail-closed): {e}"
                )],
                None,
            )),
        }
    }
}

struct RustWarmState {
    _temp: tempfile::TempDir,
    root: PathBuf,
    sources: PathBuf,
    standalone_src: PathBuf,
    incremental_dir: PathBuf,
    project_fingerprint: String,
    last_graph: Option<SemanticGraph>,
    written_rs: BTreeMap<(ModuleName, String), PathBuf>,
    written_standalone: BTreeMap<(ModuleName, String), String>,
    written_assets: BTreeMap<NodeId, PathBuf>,
    cached_cargo_roots: Option<BTreeSet<PathBuf>>,
}

impl std::fmt::Debug for RustWarmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustWarmState")
            .field("root", &self.root)
            .field("rs_modules", &self.written_rs.len())
            .finish_non_exhaustive()
    }
}

impl RustWarmState {
    const MARKERS: &'static [&'static str] = &["Cargo.toml", "Cargo.lock"];

    fn create(graph: &SemanticGraph) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = temp.path().to_owned();
        let (sources, _, project_fingerprint) =
            Workspace::prepare_overlay(&root, graph, Self::MARKERS)?;
        let standalone_src = root.join("__ket_standalone_src__");
        let incremental_dir = root.join("__ket_rustc_inc__");
        Ok(Self {
            _temp: temp,
            root,
            sources,
            standalone_src,
            incremental_dir,
            project_fingerprint,
            last_graph: None,
            written_rs: BTreeMap::new(),
            written_standalone: BTreeMap::new(),
            written_assets: BTreeMap::new(),
            cached_cargo_roots: None,
        })
    }

    fn sync_overlay(&mut self, graph: &SemanticGraph) -> Result<Vec<ket_core::ProjectedModule>, String> {
        let (dirty_mods, changed_assets_opt) = if let Some(prev) = &self.last_graph {
            let delta = compute_graph_delta(prev, graph);
            if delta.config_invalidated {
                self.cached_cargo_roots = None;
            }
            (
                delta.dirty_lang_modules.get("rs").cloned().unwrap_or_default(),
                Some(delta.changed_assets),
            )
        } else {
            (graph.get_modules().into_iter().collect(), None)
        };

        sync_assets_incremental(
            &self.sources,
            graph,
            changed_assets_opt.as_ref(),
            &mut self.written_assets,
        )?;

        let mut projected_dirty = Vec::new();
        if !dirty_mods.is_empty() {
            projected_dirty = RustLanguageAdapter.project_modules(graph, &dirty_mods)?;
            let mut returned_keys: BTreeSet<(ModuleName, String)> = BTreeSet::new();
            for m in &projected_dirty {
                let rel = m
                    .file_path
                    .as_deref()
                    .unwrap_or(&m.file_name)
                    .to_string();
                let key = (m.module_name.clone(), rel.clone());
                returned_keys.insert(key.clone());
                let dest = output_path(&self.sources, &rel)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                verify_canonical_parent_within_root(&self.sources, &dest)?;
                if let Some(old) = self.written_rs.get(&key) {
                    if old != &dest {
                        remove_file_and_empty_parents(old, &self.sources);
                    }
                }
                fs::write(&dest, &m.code).map_err(|e| e.to_string())?;
                self.written_rs.insert(key, dest);
            }
            let stale_rs: Vec<(ModuleName, String)> = self
                .written_rs
                .keys()
                .filter(|(m, _)| dirty_mods.contains(m))
                .filter(|k| !returned_keys.contains(*k))
                .cloned()
                .collect();
            for key in stale_rs {
                if let Some(old) = self.written_rs.remove(&key) {
                    remove_file_and_empty_parents(&old, &self.sources);
                }
            }
        }
        self.last_graph = Some(graph.clone());
        Ok(projected_dirty)
    }

    fn sync_standalone_sources(
        &mut self,
        projected_dirty: &[ket_core::ProjectedModule],
    ) -> Result<(PathBuf, String), String> {
        fs::create_dir_all(&self.standalone_src).map_err(|e| e.to_string())?;
        fs::create_dir_all(&self.incremental_dir).map_err(|e| e.to_string())?;
        let mut standalone_layout_changed = !self.standalone_src.join("lib.rs").is_file();

        let desired_names = crate::rust_lang::assign_standalone_rust_mod_names(
            self.written_rs
                .keys()
                .map(|(m, rel)| (m.as_str(), rel.as_str())),
        );
        let dirty_by_key: BTreeMap<(ModuleName, String), &ket_core::ProjectedModule> =
            projected_dirty
                .iter()
                .map(|m| {
                    let rel = m
                        .file_path
                        .as_deref()
                        .unwrap_or(&m.file_name)
                        .to_string();
                    ((m.module_name.clone(), rel), m)
                })
                .collect();

        let stale_standalone: Vec<((ModuleName, String), String)> = self
            .written_standalone
            .iter()
            .filter(|(k, old_ident)| desired_names.get(*k) != Some(*old_ident))
            .map(|(k, old_ident)| (k.clone(), old_ident.clone()))
            .collect();
        for (key, old_ident) in stale_standalone {
            let _ = fs::remove_file(self.standalone_src.join(format!("{old_ident}.rs")));
            self.written_standalone.remove(&key);
            standalone_layout_changed = true;
        }

        for (key, mod_ident) in desired_names {
            let needs_write =
                dirty_by_key.contains_key(&key) || !self.written_standalone.contains_key(&key);
            if needs_write {
                let raw_code = if let Some(m) = dirty_by_key.get(&key) {
                    m.code.clone()
                } else if let Some(src_path) = self.written_rs.get(&key) {
                    fs::read_to_string(src_path).map_err(|e| e.to_string())?
                } else {
                    continue;
                };
                let standalone: String = raw_code
                    .lines()
                    .filter(|line| !line.trim().starts_with("#[tauri::command"))
                    .collect::<Vec<_>>()
                    .join("\n");
                fs::write(self.standalone_src.join(format!("{mod_ident}.rs")), standalone)
                    .map_err(|e| e.to_string())?;
            }
            if self.written_standalone.insert(key, mod_ident).is_none() {
                standalone_layout_changed = true;
            }
        }

        let lib_path = self.standalone_src.join("lib.rs");
        let lib_header = {
            let mod_decls: Vec<String> = self
                .written_standalone
                .values()
                .map(|m| format!("pub mod {m};"))
                .collect();
            format!(
                "#![allow(dead_code, unused_imports)]\n{}\n",
                mod_decls.join("\n")
            )
        };
        if standalone_layout_changed {
            fs::write(&lib_path, &lib_header).map_err(|e| e.to_string())?;
        }
        Ok((lib_path, lib_header))
    }

    fn run_standalone_witnesses(
        &self,
        graph: &SemanticGraph,
        lib_header: &str,
        rs_witnesses: &[&Witness],
        policy: &SandboxPolicy,
    ) -> Result<Vec<WitnessResult>, String> {
        let mut witness_results = Vec::new();
        if rs_witnesses.is_empty() {
            return Ok(witness_results);
        }
        let inc_arg = format!("incremental={}", self.incremental_dir.display());
        let mod_uses: String = self
            .written_standalone
            .values()
            .map(|m| format!("  use crate::{m}::*;"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut test_fns = Vec::new();
        for (idx, w) in rs_witnesses.iter().enumerate() {
            let code = resolve_template(&w.code, graph, None)?;
            let safe: String = w
                .id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            test_fns.push(format!(
                "  #[test]\n  fn ket_witness_{idx}_{safe}() {{\n{code}\n  }}"
            ));
        }
        let witness_lib_path = self.standalone_src.join("__ket_witness_lib__.rs");
        fs::write(
            &witness_lib_path,
            format!(
                "{lib_header}\n#[cfg(test)]\nmod __ket_witnesses__ {{\n{mod_uses}\n{}\n}}\n",
                test_fns.join("\n\n")
            ),
        )
        .map_err(|e| e.to_string())?;

        let test_bin = self
            .root
            .join(if cfg!(windows) { "ket_test.exe" } else { "ket_test" });
        let test_bin_str = test_bin.to_string_lossy().into_owned();
        let witness_lib_str = witness_lib_path.to_string_lossy().into_owned();
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let compile_out = run_sandboxed_witness_with_policy(
            "rustc",
            &[
                "--test",
                "--edition",
                "2021",
                "-C",
                &inc_arg,
                "-o",
                &test_bin_str,
                &witness_lib_str,
            ],
            &self.root,
            &compiler_policy,
        )
        .map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&witness_lib_path);

        if compile_out.success {
            let ephemeral = tempfile::tempdir().map_err(|e| e.to_string())?;
            let ephemeral_bin = ephemeral
                .path()
                .join(if cfg!(windows) { "ket_test.exe" } else { "ket_test" });
            fs::copy(&test_bin, &ephemeral_bin).map_err(|e| e.to_string())?;
            let _ = fs::remove_file(&test_bin);
            let ephemeral_bin_str = ephemeral_bin.to_string_lossy().to_string();
            let run_out = run_sandboxed_witness_with_policy(
                &ephemeral_bin_str,
                &["--nocapture"],
                ephemeral.path(),
                policy,
            )
            .map_err(|e| e.to_string())?;
            let combined = format!("{}\n{}", run_out.stdout, run_out.stderr);
            let all_ok = run_out.success && combined.contains("test result: ok");
            let err_msg = if run_out.timed_out {
                run_out.status_desc
            } else {
                combined
            };
            for w in rs_witnesses {
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: all_ok,
                    error: if all_ok { None } else { Some(err_msg.clone()) },
                    sandbox: Some(run_out.telemetry.clone()),
                    counterexample: None,
                });
            }
        } else {
            let err = compile_out.stderr.trim();
            let detail = if err.is_empty() {
                compile_out.status_desc
            } else {
                err.to_string()
            };
            for w in rs_witnesses {
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Rust witness compile failed: {detail}")),
                    sandbox: Some(compile_out.telemetry.clone()),
                    counterexample: None,
                });
            }
        }
        Ok(witness_results)
    }

    fn verify_witnesses_only(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<(Vec<String>, Vec<WitnessResult>, f64, f64), String> {
        let t0 = Instant::now();
        let projected_dirty = self.sync_overlay(graph)?;
        if self.written_rs.is_empty() || witnesses.is_empty() {
            return Ok((vec![], vec![], t0.elapsed().as_secs_f64() * 1000.0, 0.0));
        }
        let files: Vec<PathBuf> = self.written_rs.values().cloned().collect();
        let manifests = configs_in(&self.root, &files, "Cargo.toml");
        if !manifests.is_empty() {
            let roots = if let Some(cached) = &self.cached_cargo_roots {
                cached.clone()
            } else {
                let located = locate_cargo_roots(&self.root, &manifests)?;
                self.cached_cargo_roots = Some(located.clone());
                located
            };
            let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let t_wit = Instant::now();
            let mut type_errors = Vec::new();
            let (results, _) = run_cargo_witnesses(
                graph,
                witnesses,
                &self.root,
                &self.sources,
                &files,
                &roots,
                &mut type_errors,
                policy,
            )?;
            return Ok((
                type_errors,
                results,
                proj_ms,
                t_wit.elapsed().as_secs_f64() * 1000.0,
            ));
        }
        let (_, lib_header) = self.sync_standalone_sources(&projected_dirty)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_wit = Instant::now();
        let rs_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "rs"))
            })
            .collect();
        let mut witness_results = Vec::new();
        for w in rs_witnesses {
            witness_results.extend(self.run_standalone_witnesses(
                graph,
                &lib_header,
                &[w],
                policy,
            )?);
        }
        Ok((
            vec![],
            witness_results,
            proj_ms,
            t_wit.elapsed().as_secs_f64() * 1000.0,
        ))
    }

    fn verify(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected_dirty = self.sync_overlay(graph)?;

        if self.written_rs.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }

        let files: Vec<PathBuf> = self.written_rs.values().cloned().collect();
        let manifests = configs_in(&self.root, &files, "Cargo.toml");
        if !manifests.is_empty() {
            let roots = if let Some(cached) = &self.cached_cargo_roots {
                cached.clone()
            } else {
                let located = locate_cargo_roots(&self.root, &manifests)?;
                self.cached_cargo_roots = Some(located.clone());
                located
            };
            let projection_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let t_type = Instant::now();
            let mut type_errors = Vec::new();
            let mut compiler_telemetry: Option<SandboxTelemetry> = None;
            if let Err(reason) = validate_cargo_workspace_safety(&self.root, &roots) {
                type_errors.push(reason);
            } else {
                for root in &roots {
                    let out = run_sandboxed_cargo("check", root, &[], policy)
                        .map_err(|e| format!("Failed to invoke cargo check: {e}"))?;
                    compiler_telemetry =
                        merge_sandbox_telemetry(compiler_telemetry, Some(out.telemetry.clone()));
                    if !out.success {
                        let detail =
                            if out.stderr.trim().is_empty() && out.stdout.trim().is_empty() {
                                out.status_desc
                            } else {
                                format!("{}{}", out.stderr, out.stdout)
                            };
                        type_errors.push(format!("cargo check failed: {detail}"));
                    }
                }
            }
            let typecheck_ms = t_type.elapsed().as_secs_f64() * 1000.0;
            let t_wit = Instant::now();
            let (witness_results, wit_compile_tel) = if type_errors.is_empty() && !witnesses.is_empty()
            {
                run_cargo_witnesses(
                    graph,
                    witnesses,
                    &self.root,
                    &self.sources,
                    &files,
                    &roots,
                    &mut type_errors,
                    policy,
                )?
            } else {
                (vec![], None)
            };
            let sandbox = merge_sandbox_telemetry(
                merge_sandbox_telemetry(compiler_telemetry, wit_compile_tel),
                aggregate_sandbox_telemetry(&witness_results),
            );
            return Ok(VerificationResult {
                ok: type_errors.is_empty() && witness_results.iter().all(|w| w.passed),
                type_errors,
                witness_results,
                timings: VerificationTimings {
                    projection_ms,
                    typecheck_ms,
                    witnesses_ms: t_wit.elapsed().as_secs_f64() * 1000.0,
                    total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    ..VerificationTimings::default()
                },
                sandbox,
            });
        }

        let (lib_path, lib_header) = self.sync_standalone_sources(&projected_dirty)?;

        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let rmeta_path = self.root.join("libket_verify.rmeta");
        let rmeta_str = rmeta_path.to_string_lossy().into_owned();
        let lib_str = lib_path.to_string_lossy().into_owned();
        let inc_arg = format!("incremental={}", self.incremental_dir.display());
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let output = run_sandboxed_witness_with_policy(
            "rustc",
            &[
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit=metadata",
                "-C",
                &inc_arg,
                "-o",
                &rmeta_str,
                &lib_str,
            ],
            &self.root,
            &compiler_policy,
        )
        .map_err(|e| format!("Failed to invoke rustc: {e}"))?;

        let compiler_telemetry = Some(output.telemetry.clone());
        let mut type_errors = Vec::new();
        if !output.success {
            let err = output.stderr.trim();
            type_errors.push(if err.is_empty() {
                output.status_desc
            } else {
                err.to_string()
            });
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let rs_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "rs"))
            })
            .collect();

        let witness_results = if type_errors.is_empty() && !rs_witnesses.is_empty() {
            self.run_standalone_witnesses(graph, &lib_header, &rs_witnesses, policy)?
        } else {
            Vec::new()
        };

        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));

        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}

struct PyWarmState {
    root: PathBuf,
    sources: PathBuf,
    original: Option<PathBuf>,
    project_fingerprint: String,
    last_graph: Option<SemanticGraph>,
    written_py: BTreeMap<(ModuleName, String), PathBuf>,
    written_assets: BTreeMap<NodeId, PathBuf>,
    failing_modules: BTreeSet<ModuleName>,
    pending_check_mods: BTreeSet<ModuleName>,
    workers: BTreeMap<String, PyWarmWorker>,
    /// Drop workers first so Windows releases their working directories before cleanup.
    _temp: tempfile::TempDir,
}

impl std::fmt::Debug for PyWarmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PyWarmState")
            .field("root", &self.root)
            .field("py_modules", &self.written_py.len())
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl PyWarmState {
    const MARKERS: &'static [&'static str] = &["pyproject.toml", ".venv"];

    fn create(graph: &SemanticGraph) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = temp.path().to_owned();
        let (sources, original, project_fingerprint) =
            Workspace::prepare_overlay(&root, graph, Self::MARKERS)?;
        Ok(Self {
            _temp: temp,
            root,
            sources,
            original,
            project_fingerprint,
            last_graph: None,
            written_py: BTreeMap::new(),
            written_assets: BTreeMap::new(),
            failing_modules: BTreeSet::new(),
            pending_check_mods: BTreeSet::new(),
            workers: BTreeMap::new(),
        })
    }

    fn sync_overlay(&mut self, graph: &SemanticGraph) -> Result<(), String> {
        let (dirty_mods, mut check_mods, changed_assets_opt) = if let Some(prev) = &self.last_graph
        {
            let delta = compute_graph_delta(prev, graph);
            let dirty = delta
                .dirty_lang_modules
                .get("py")
                .cloned()
                .unwrap_or_default();
            let mut affected = dirty.clone();
            affected.extend(self.failing_modules.iter().cloned());
            if !delta.changed_ids.is_empty() {
                for id in prev
                    .dirty_cone(&delta.changed_ids)
                    .into_iter()
                    .chain(graph.dirty_cone(&delta.changed_ids))
                {
                    if let Some(node) = graph.get_node(&id).filter(|n| n.language == "py") {
                        affected.insert(node.module.as_str().to_owned());
                    }
                }
            }
            (dirty, affected, Some(delta.changed_assets))
        } else {
            let all: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
            (all.clone(), all, None)
        };

        sync_assets_incremental(
            &self.sources,
            graph,
            changed_assets_opt.as_ref(),
            &mut self.written_assets,
        )?;

        if !dirty_mods.is_empty() {
            let projected = PythonLanguageAdapter.project_modules(graph, &dirty_mods)?;
            let mut returned_keys: BTreeSet<(ModuleName, String)> = BTreeSet::new();
            let mut returned_mods = BTreeSet::new();
            for m in &projected {
                let rel = m
                    .file_path
                    .as_deref()
                    .unwrap_or(&m.file_name)
                    .to_string();
                let key = (m.module_name.clone(), rel.clone());
                returned_keys.insert(key.clone());
                returned_mods.insert(m.module_name.clone());
                let dest = output_path(&self.sources, &rel)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                verify_canonical_parent_within_root(&self.sources, &dest)?;
                if let Some(old) = self.written_py.get(&key) {
                    if old != &dest {
                        remove_file_and_empty_parents(old, &self.sources);
                    }
                }
                fs::write(&dest, &m.code).map_err(|e| e.to_string())?;
                if dest.extension().and_then(|e| e.to_str()) == Some("pyi") {
                    let companion_py = dest.with_extension("py");
                    if !companion_py.exists() {
                        fs::write(&companion_py, &m.code).map_err(|e| e.to_string())?;
                    }
                }
                self.written_py.insert(key, dest);
            }
            let stale_py: Vec<(ModuleName, String)> = self
                .written_py
                .keys()
                .filter(|(m, _)| dirty_mods.contains(m))
                .filter(|k| !returned_keys.contains(*k))
                .cloned()
                .collect();
            for key in stale_py {
                if let Some(old) = self.written_py.remove(&key) {
                    remove_file_and_empty_parents(&old, &self.sources);
                }
            }
            for dirty_mod in &dirty_mods {
                if !returned_mods.contains(dirty_mod) {
                    self.failing_modules.remove(dirty_mod);
                    self.pending_check_mods.remove(dirty_mod);
                    check_mods.remove(dirty_mod);
                }
            }
        }
        self.pending_check_mods.extend(check_mods);
        self.last_graph = Some(graph.clone());
        Ok(())
    }

    fn run_isolated_witnesses(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<Vec<WitnessResult>, String> {
        let ephemeral = tempfile::tempdir().map_err(|e| e.to_string())?;
        let ephemeral_sources = clone_overlay_for_witness(
            &self.root,
            &self.sources,
            ephemeral.path(),
            &BTreeMap::new(),
        )?;
        let module_names: Vec<ModuleName> = self
            .written_py
            .keys()
            .map(|(m, _)| m.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let first_rel = self
            .written_py
            .values()
            .next()
            .and_then(|p| p.strip_prefix(&self.root).ok())
            .map_or_else(
                || ephemeral_sources.clone(),
                |rel| ephemeral.path().join(rel),
            );
        run_python_witnesses(
            graph,
            ephemeral.path(),
            &ephemeral_sources,
            self.original.as_deref(),
            &module_names,
            &first_rel,
            witnesses,
            policy,
        )
    }

    fn verify_witnesses_only(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<(Vec<WitnessResult>, f64, f64), String> {
        let t0 = Instant::now();
        self.sync_overlay(graph)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if self.written_py.is_empty() || witnesses.is_empty() {
            return Ok((vec![], proj_ms, 0.0));
        }
        let t_wit = Instant::now();
        let results = self.run_isolated_witnesses(graph, witnesses, policy)?;
        Ok((results, proj_ms, t_wit.elapsed().as_secs_f64() * 1000.0))
    }

    fn verify(
        &mut self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        self.sync_overlay(graph)?;
        let check_mods = std::mem::take(&mut self.pending_check_mods);

        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if self.written_py.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: proj_ms,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: proj_ms,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }

        let t_type = Instant::now();
        let mut type_errors = Vec::new();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;
        let mut groups: BTreeMap<(String, PathBuf, bool), Vec<(ModuleName, PathBuf)>> =
            BTreeMap::new();
        for module in &check_mods {
            for ((written_mod, _), file) in &self.written_py {
                if written_mod != module {
                    continue;
                }
                let interpreter = python_interpreter_in(&self.root, self.original.as_deref(), file);
                let project = ancestors_in(&self.root, file)
                    .find(|dir| dir.join("pyproject.toml").is_file())
                    .map(Path::to_path_buf);
                let check_imports = project.is_some() || Path::new(&interpreter).is_absolute();
                let cwd = project.unwrap_or_else(|| self.root.clone());
                groups
                    .entry((interpreter, cwd, check_imports))
                    .or_default()
                    .push((module.clone(), file.clone()));
            }
        }

        for ((interpreter, cwd, check_imports), items) in groups {
            let paths: Vec<PathBuf> = items.iter().map(|(_, p)| p.clone()).collect();
            let file_to_mod: BTreeMap<String, ModuleName> = items
                .iter()
                .map(|(m, p)| (p.to_string_lossy().into_owned(), m.clone()))
                .collect();
            match self.check_py_group(&interpreter, &cwd, check_imports, &paths, policy) {
                Ok((reply, tel)) => {
                    compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, tel);
                    for (m, _) in &items {
                        self.failing_modules.remove(m);
                    }
                    if !reply.ok {
                        let had_errors = !reply.errors.is_empty();
                        for err in reply.errors {
                            if let Some(m) = file_to_mod.get(&err.file) {
                                self.failing_modules.insert(m.clone());
                            }
                            type_errors.push(format!("{}: {}", err.file, err.error));
                        }
                        if !had_errors {
                            for (m, _) in &items {
                                self.failing_modules.insert(m.clone());
                            }
                            type_errors.push(
                                "Python verifier returned ok: false without diagnostics".to_owned(),
                            );
                        }
                    }
                }
                Err((msg, tel)) => {
                    compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, tel);
                    for (m, _) in &items {
                        self.failing_modules.insert(m.clone());
                    }
                    type_errors.push(msg);
                    break;
                }
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let witness_results = if type_errors.is_empty() && !witnesses.is_empty() {
            self.run_isolated_witnesses(graph, witnesses, policy)?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));

        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }

    fn check_py_group(
        &mut self,
        interpreter: &str,
        cwd: &Path,
        check_imports: bool,
        files: &[PathBuf],
        policy: &SandboxPolicy,
    ) -> Result<(PyWorkerReply, Option<SandboxTelemetry>), (String, Option<SandboxTelemetry>)> {
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let req_timeout = worker_request_timeout(policy);
        let use_worker = std::env::var("KET_PYTHON_CMD")
            .ok()
            .is_none_or(|v| v.trim().is_empty());
        if use_worker {
            let worker_policy = policy
                .for_compiler(DEFAULT_WORKER_REQUEST_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
            let desired_key = WorkerSandboxKey::from_policy(&worker_policy);
            if self
                .workers
                .get(interpreter)
                .is_some_and(|w| w.sandbox_key != desired_key)
            {
                self.workers.remove(interpreter);
            }
            let was_existing = self.workers.contains_key(interpreter);
            if !was_existing {
                match PyWarmWorker::spawn(interpreter, &self.root, &worker_policy) {
                    Ok(worker) => {
                        self.workers.insert(interpreter.to_owned(), worker);
                    }
                    Err(SandboxSpawnError::Unavailable { message, telemetry }) => {
                        return Err((message, Some(telemetry)));
                    }
                    Err(SandboxSpawnError::Io(_)) => {}
                }
            }
            if let Some(worker) = self.workers.get_mut(interpreter) {
                match worker.check(files, cwd, check_imports, req_timeout) {
                    Ok(reply) => {
                        let tel = worker.telemetry();
                        return Ok((reply, Some(tel)));
                    }
                    Err(first_err) => {
                        self.workers.remove(interpreter);
                        if was_existing {
                            match PyWarmWorker::spawn(interpreter, &self.root, &worker_policy) {
                                Ok(mut fresh) => {
                                    if let Ok(reply) =
                                        fresh.check(files, cwd, check_imports, req_timeout)
                                    {
                                        let tel = fresh.telemetry();
                                        self.workers.insert(interpreter.to_owned(), fresh);
                                        return Ok((reply, Some(tel)));
                                    }
                                }
                                Err(SandboxSpawnError::Unavailable { message, telemetry }) => {
                                    return Err((message, Some(telemetry)));
                                }
                                Err(SandboxSpawnError::Io(_)) => {}
                            }
                        } else if first_err.contains("timed out") {
                            return Err((first_err, None));
                        }
                    }
                }
            }
        }

        let cwd_str = cwd.to_string_lossy().into_owned();
        let file_strs: Vec<String> = files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let mut batch_args: Vec<&str> = vec![
            "-I",
            "-B",
            "-c",
            PY_BATCH_SCRIPT,
            if check_imports { "1" } else { "0" },
            &cwd_str,
        ];
        for fs_path in &file_strs {
            batch_args.push(fs_path.as_str());
        }
        let out = run_sandboxed_witness_with_policy(
            interpreter,
            &batch_args,
            &self.root,
            &compiler_policy,
        )
        .map_err(|e| {
            (
                format!("Python interpreter unavailable (fail-closed): {e}"),
                None,
            )
        })?;
        let batch_tel = Some(out.telemetry.clone());
        if !out.telemetry.violations.is_empty() && !out.success {
            return Err((
                if out.stderr.trim().is_empty() {
                    out.status_desc
                } else {
                    out.stderr.trim().to_string()
                },
                batch_tel,
            ));
        }
        if let Ok(reply) = serde_json::from_str::<PyWorkerReply>(&out.stdout) {
            return Ok((reply, batch_tel));
        }
        if out.success {
            return Ok((
                PyWorkerReply {
                    ok: true,
                    errors: Vec::new(),
                },
                batch_tel,
            ));
        }

        let mut errors = Vec::new();
        let mut merged_tel = batch_tel;
        for file in files {
            let file_str = file.to_string_lossy().into_owned();
            let run = if check_imports {
                run_sandboxed_witness_with_policy(
                    interpreter,
                    &["-I", "-B", "-c", CHECK_PROJECT_IMPORTS, &file_str, &cwd_str],
                    &self.root,
                    &compiler_policy,
                )
            } else {
                run_sandboxed_witness_with_policy(
                    interpreter,
                    &["-I", "-B", "-c", CHECK_SYNTAX_ONLY, &file_str],
                    &self.root,
                    &compiler_policy,
                )
            };
            match run {
                Ok(o) => {
                    merged_tel = merge_sandbox_telemetry(merged_tel, Some(o.telemetry));
                    if !o.success {
                        let msg = format!("{}\n{}", o.stdout, o.stderr).trim().to_string();
                        errors.push(PyCheckError {
                            file: file_str,
                            error: if o.timed_out || msg.is_empty() {
                                o.status_desc
                            } else {
                                msg
                            },
                        });
                    }
                }
                Err(e) => {
                    return Err((
                        format!("Python interpreter unavailable (fail-closed): {e}"),
                        merged_tel,
                    ));
                }
            }
        }
        Ok((
            PyWorkerReply {
                ok: errors.is_empty(),
                errors,
            },
            merged_tel,
        ))
    }
}

/// Reusable warm polyglot verification session for a single workspace or track scope.
#[derive(Debug, Default)]
pub struct WarmVerifier {
    last_graph: Option<SemanticGraph>,
    lang_counts: BTreeMap<String, usize>,
    ts: Option<TsWarmState>,
    rust: Option<RustWarmState>,
    python: Option<PyWarmState>,
    blood: Option<Box<crate::blood::Overlay>>,
}

impl WarmVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all cached warm workspaces and shut down persistent compiler workers.
    pub fn reset(&mut self) {
        self.last_graph = None;
        self.lang_counts.clear();
        self.blood = None;
        self.ts = None;
        self.rust = None;
        self.python = None;
    }

    fn verify_adapter(
        &mut self,
        registry: &LanguageRegistry,
        adapter: &dyn LanguageAdapter,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        if adapter.id() == "blood" && registry.native_blood() {
            Ok(self
                .blood
                .get_or_insert_with(Box::default)
                .verify(graph, witnesses, policy))
        } else {
            adapter.verify_with_sandbox(graph, witnesses, policy)
        }
    }

    fn update_present_languages(&mut self, graph: &SemanticGraph) -> BTreeSet<String> {
        if let Some(prev) = &self.last_graph {
            for id in prev.diff_node_ids(graph) {
                if let Some(old) = prev.get_node(&id) {
                    if old.kind != NodeKind::Asset
                        && !old.kind.is_polyglot_resource()
                        && !old.kind.is_secret()
                        && !old.is_opaque_scope()
                        && !old.kind.is_resource_semantic()
                    {
                        if let Some(count) = self.lang_counts.get_mut(old.language.as_str()) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                self.lang_counts.remove(old.language.as_str());
                            }
                        }
                    }
                }
                if let Some(new) = graph.get_node(&id) {
                    if new.kind != NodeKind::Asset
                        && !new.kind.is_polyglot_resource()
                        && !new.kind.is_secret()
                        && !new.is_opaque_scope()
                        && !new.kind.is_resource_semantic()
                    {
                        *self
                            .lang_counts
                            .entry(new.language.as_str().to_owned())
                            .or_insert(0) += 1;
                    }
                }
            }
        } else {
            self.lang_counts.clear();
            self.blood = None;
            for node in graph.nodes.values() {
                if node.kind != NodeKind::Asset
                    && !node.kind.is_polyglot_resource()
                    && !node.kind.is_secret()
                    && !node.is_opaque_scope()
                    && !node.kind.is_resource_semantic()
                {
                    *self
                        .lang_counts
                        .entry(node.language.as_str().to_owned())
                        .or_insert(0) += 1;
                }
            }
        }
        self.last_graph = Some(graph.clone());
        self.lang_counts.keys().cloned().collect()
    }

    /// Incrementally verify `graph` and `witnesses`, syncing only dirty modules and assets
    /// and reusing warm compiler state across calls.
    pub fn verify(
        &mut self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(registry, graph, witnesses, &SandboxPolicy::default())
    }

    /// Incrementally verify `graph` and `witnesses` under `policy`.
    pub fn verify_with_sandbox(
        &mut self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let _workers = crate::official::Scope::enter(registry, graph)?;
        let present_langs = self.update_present_languages(graph);

        let mut all_ok = true;
        let mut type_errors = Vec::new();
        let mut witness_results = Vec::new();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;
        let mut proj_ms = 0.0;
        let mut type_ms = 0.0;
        let mut wit_ms = 0.0;
        let mut total_ms = 0.0;

        let has_ts = present_langs.contains("ts") && registry.has_adapter("ts");
        let has_svelte = present_langs.contains("svelte") && registry.has_adapter("svelte");
        if present_langs.contains("ts") && !has_ts {
            all_ok = false;
            type_errors.push(
                "Incomplete verification (fail-closed): no language adapter available for \"ts\""
                    .to_owned(),
            );
        }
        if present_langs.contains("svelte") && !has_svelte {
            all_ok = false;
            type_errors.push(
                "Incomplete verification (fail-closed): no language adapter available for \"svelte\""
                    .to_owned(),
            );
        }
        if has_ts || has_svelte {
            let fp = Workspace::project_fingerprint(graph, TsWarmState::MARKERS)?;
            let needs_rebuild = self
                .ts
                .as_ref()
                .is_none_or(|state| state.project_fingerprint != fp);
            if needs_rebuild {
                self.ts = Some(TsWarmState::create(graph)?);
            }
            let res = self
                .ts
                .as_mut()
                .unwrap()
                .verify(graph, witnesses, has_ts, has_svelte, policy)?;
            all_ok &= res.ok;
            if !res.ok
                && res.type_errors.is_empty()
                && res.witness_results.iter().all(|w| w.passed)
            {
                type_errors.push(
                    "Verifier for language \"ts+svelte\" returned ok: false without diagnostics"
                        .to_owned(),
                );
            }
            type_errors.extend(res.type_errors);
            witness_results.extend(res.witness_results);
            compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
            proj_ms += res.timings.projection_ms;
            type_ms += res.timings.typecheck_ms;
            wit_ms += res.timings.witnesses_ms;
            total_ms += res.timings.total_ms;
        } else {
            self.ts = None;
        }

        if present_langs.contains("rs") {
            if registry.has_adapter("rs") {
                let fp = Workspace::project_fingerprint(graph, RustWarmState::MARKERS)?;
                let needs_rebuild = self
                    .rust
                    .as_ref()
                    .is_none_or(|state| state.project_fingerprint != fp);
                if needs_rebuild {
                    self.rust = Some(RustWarmState::create(graph)?);
                }
                let res = self.rust.as_mut().unwrap().verify(graph, witnesses, policy)?;
                all_ok &= res.ok;
                if !res.ok
                    && res.type_errors.is_empty()
                    && res.witness_results.iter().all(|w| w.passed)
                {
                    type_errors.push(
                        "Verifier for language \"rs\" returned ok: false without diagnostics"
                            .to_owned(),
                    );
                }
                type_errors.extend(res.type_errors);
                witness_results.extend(res.witness_results);
                compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                proj_ms += res.timings.projection_ms;
                type_ms += res.timings.typecheck_ms;
                wit_ms += res.timings.witnesses_ms;
                total_ms += res.timings.total_ms;
            } else {
                self.rust = None;
                all_ok = false;
                type_errors.push(
                    "Incomplete verification (fail-closed): no language adapter available for \"rs\""
                        .to_owned(),
                );
            }
        } else {
            self.rust = None;
        }

        if present_langs.contains("py") {
            if registry.has_adapter("py") {
                let fp = Workspace::project_fingerprint(graph, PyWarmState::MARKERS)?;
                let needs_rebuild = self
                    .python
                    .as_ref()
                    .is_none_or(|state| state.project_fingerprint != fp);
                if needs_rebuild {
                    self.python = Some(PyWarmState::create(graph)?);
                }
                let res = self
                    .python
                    .as_mut()
                    .unwrap()
                    .verify(graph, witnesses, policy)?;
                all_ok &= res.ok;
                if !res.ok
                    && res.type_errors.is_empty()
                    && res.witness_results.iter().all(|w| w.passed)
                {
                    type_errors.push(
                        "Verifier for language \"py\" returned ok: false without diagnostics"
                            .to_owned(),
                    );
                }
                type_errors.extend(res.type_errors);
                witness_results.extend(res.witness_results);
                compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                proj_ms += res.timings.projection_ms;
                type_ms += res.timings.typecheck_ms;
                wit_ms += res.timings.witnesses_ms;
                total_ms += res.timings.total_ms;
            } else {
                self.python = None;
                all_ok = false;
                type_errors.push(
                    "Incomplete verification (fail-closed): no language adapter available for \"py\""
                        .to_owned(),
                );
            }
        } else {
            self.python = None;
        }

        for lang in present_langs {
            if matches!(lang.as_str(), "ts" | "svelte" | "rs" | "py") {
                continue;
            }
            match registry.get_adapter(&lang) {
                Ok(adapter) => {
                    let res =
                        self.verify_adapter(registry, adapter.as_ref(), graph, witnesses, policy)?;
                    all_ok &= res.ok;
                    if !res.ok
                        && res.type_errors.is_empty()
                        && res.witness_results.iter().all(|w| w.passed)
                    {
                        type_errors.push(format!(
                            "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                        ));
                    }
                    type_errors.extend(res.type_errors);
                    witness_results.extend(res.witness_results);
                    compiler_telemetry = merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                    proj_ms += res.timings.projection_ms;
                    type_ms += res.timings.typecheck_ms;
                    wit_ms += res.timings.witnesses_ms;
                    total_ms += res.timings.total_ms;
                }
                Err(err) => {
                    all_ok = false;
                    type_errors.push(format!(
                        "Incomplete verification (fail-closed): no language adapter available for \"{lang}\": {err}"
                    ));
                }
            }
        }

        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));
        let ok = all_ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
        Ok(VerificationResult {
            ok,
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }

    /// Verify `graph` and `witnesses` using the content-addressed [`VerificationCache`] with
    /// warm incremental fallback on misses.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached(
        &mut self,
        registry: &LanguageRegistry,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
    ) -> Result<VerificationResult, String> {
        self.verify_cached_with_sandbox(
            registry,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            &SandboxPolicy::default(),
        )
    }

    /// Verify `graph` and `witnesses` under `policy` using the content-addressed
    /// [`VerificationCache`] with warm incremental fallback on misses.
    ///
    /// Unsandboxed or network-enabled witness runs bypass the witness cache per the determinism
    /// tier boundary while deterministic static typechecks continue to reuse cache entries.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached_with_sandbox(
        &mut self,
        registry: &LanguageRegistry,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        self.verify_cached_with_sandbox_options(
            registry,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            policy,
            false,
        )
    }

    /// Verify `graph` and `witnesses` under `policy`, optionally skipping static typechecking
    /// when `skip_typecheck` is `true` (used by on-demand `testsOnly` runs).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached_with_sandbox_options(
        &mut self,
        registry: &LanguageRegistry,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
        policy: &SandboxPolicy,
        skip_typecheck: bool,
    ) -> Result<VerificationResult, String> {
        let t_all = Instant::now();
        let _workers = crate::official::Scope::enter(registry, graph)?;
        let present_langs = self.update_present_languages(graph);
        let changed_ids = base.map_or_default(|b| b.diff_node_ids(graph));
        let salt = Some(cache.effective_salt_for_policy(policy));

        let mut all_ok = true;
        let mut type_errors = Vec::new();
        let mut witness_results = Vec::new();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;
        let mut proj_ms = 0.0;
        let mut type_ms = 0.0;
        let mut wit_ms = 0.0;
        let mut cache_hits = 0u32;
        let mut cache_misses = 0u32;
        let mut evidence = VerificationEvidenceSummary::default();

        let has_ts = present_langs.contains("ts") && registry.has_adapter("ts");
        let has_svelte = present_langs.contains("svelte") && registry.has_adapter("svelte");
        if present_langs.contains("ts") && !has_ts {
            all_ok = false;
            type_errors.push(
                "Incomplete verification (fail-closed): no language adapter available for \"ts\""
                    .to_owned(),
            );
        }
        if present_langs.contains("svelte") && !has_svelte {
            all_ok = false;
            type_errors.push(
                "Incomplete verification (fail-closed): no language adapter available for \"svelte\""
                    .to_owned(),
            );
        }
        let typecheck_bypass_reason = if policy.has_redactions() {
            Some(EvidenceReason::ConfidentialOrSecretBypass)
        } else if policy.bypass_verification_cache {
            Some(EvidenceReason::FreshBypass)
        } else if policy.force_unavailable_for_test {
            Some(EvidenceReason::PolicyChanged)
        } else {
            None
        };
        if has_ts || has_svelte {
            let langs: &[&str] = &["ts", "svelte"];
            let cfg_digest = config_and_asset_digest_checked(graph, TsWarmState::MARKERS, None);
            let ts_ok = if skip_typecheck {
                true
            } else {
                let tc_outcome = cached_typecheck_for_lang(
                    cache,
                    "ts+svelte",
                    langs,
                    base,
                    base_known_clean,
                    &changed_ids,
                    graph,
                    cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                    salt.as_deref(),
                    policy,
                    typecheck_bypass_reason,
                    || {
                        self.ensure_ts_state(graph)?;
                        let res = self
                            .ts
                            .as_mut()
                            .unwrap()
                            .verify(graph, &[], has_ts, has_svelte, policy)?;
                        let mut errs = res.type_errors;
                        if !res.ok && errs.is_empty() {
                            errs.push(
                                "Verifier for language \"ts+svelte\" returned ok: false without diagnostics"
                                    .to_owned(),
                            );
                        }
                        Ok((
                            errs,
                            res.timings.projection_ms,
                            res.timings.typecheck_ms,
                            res.sandbox,
                        ))
                    },
                )?;
                proj_ms += tc_outcome.proj_ms;
                type_ms += tc_outcome.type_ms;
                cache_hits += tc_outcome.hits;
                cache_misses += tc_outcome.misses;
                evidence.record(tc_outcome.decision);
                compiler_telemetry =
                    merge_sandbox_telemetry(compiler_telemetry, tc_outcome.sandbox);
                let ok = tc_outcome.type_errors.is_empty();
                type_errors.extend(tc_outcome.type_errors);
                ok
            };

            if ts_ok && !witnesses.is_empty() {
                if has_ts {
                    let wit = cached_witnesses_for_lang(
                        cache,
                        "ts",
                        langs,
                        graph,
                        witnesses,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        |missed| {
                            self.ensure_ts_state(graph)?;
                            let (res, p, w) = self
                                .ts
                                .as_mut()
                                .unwrap()
                                .verify_witnesses_only(graph, missed, "ts", has_svelte, policy)?;
                            Ok((Vec::new(), res, p, w))
                        },
                    )?;
                    proj_ms += wit.proj_ms;
                    wit_ms += wit.wit_ms;
                    cache_hits += wit.hits;
                    cache_misses += wit.misses;
                    evidence.merge(wit.evidence);
                    witness_results.extend(wit.results);
                }
                if has_svelte {
                    let wit = cached_witnesses_for_lang(
                        cache,
                        "svelte",
                        langs,
                        graph,
                        witnesses,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        |missed| {
                            self.ensure_ts_state(graph)?;
                            let (res, p, w) = self
                                .ts
                                .as_mut()
                                .unwrap()
                                .verify_witnesses_only(
                                    graph, missed, "svelte", has_svelte, policy,
                                )?;
                            Ok((Vec::new(), res, p, w))
                        },
                    )?;
                    proj_ms += wit.proj_ms;
                    wit_ms += wit.wit_ms;
                    cache_hits += wit.hits;
                    cache_misses += wit.misses;
                    evidence.merge(wit.evidence);
                    witness_results.extend(wit.results);
                }
            }
        } else {
            self.ts = None;
        }

        if present_langs.contains("rs") {
            if registry.has_adapter("rs") {
                let langs: &[&str] = &["rs"];
                let cfg_digest = config_and_asset_digest_checked(graph, RustWarmState::MARKERS, None);
                let rs_ok = if skip_typecheck {
                    true
                } else {
                    let tc_outcome = cached_typecheck_for_lang(
                        cache,
                        "rs",
                        langs,
                        base,
                        base_known_clean,
                        &changed_ids,
                        graph,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        typecheck_bypass_reason,
                        || {
                            self.ensure_rust_state(graph)?;
                            let res = self.rust.as_mut().unwrap().verify(graph, &[], policy)?;
                            let mut errs = res.type_errors;
                            if !res.ok && errs.is_empty() {
                                errs.push(
                                    "Verifier for language \"rs\" returned ok: false without diagnostics"
                                        .to_owned(),
                                );
                            }
                            Ok((
                                errs,
                                res.timings.projection_ms,
                                res.timings.typecheck_ms,
                                res.sandbox,
                            ))
                        },
                    )?;
                    proj_ms += tc_outcome.proj_ms;
                    type_ms += tc_outcome.type_ms;
                    cache_hits += tc_outcome.hits;
                    cache_misses += tc_outcome.misses;
                    evidence.record(tc_outcome.decision);
                    compiler_telemetry =
                        merge_sandbox_telemetry(compiler_telemetry, tc_outcome.sandbox);
                    let ok = tc_outcome.type_errors.is_empty();
                    type_errors.extend(tc_outcome.type_errors);
                    ok
                };

                if rs_ok && !witnesses.is_empty() {
                    let wit = cached_witnesses_for_lang(
                        cache,
                        "rs",
                        langs,
                        graph,
                        witnesses,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        |missed| {
                            self.ensure_rust_state(graph)?;
                            self.rust
                                .as_mut()
                                .unwrap()
                                .verify_witnesses_only(graph, missed, policy)
                        },
                    )?;
                    proj_ms += wit.proj_ms;
                    wit_ms += wit.wit_ms;
                    cache_hits += wit.hits;
                    cache_misses += wit.misses;
                    evidence.merge(wit.evidence);
                    type_errors.extend(wit.extra_errors);
                    witness_results.extend(wit.results);
                }
            } else {
                self.rust = None;
                all_ok = false;
                type_errors.push(
                    "Incomplete verification (fail-closed): no language adapter available for \"rs\""
                        .to_owned(),
                );
            }
        } else {
            self.rust = None;
        }

        if present_langs.contains("py") {
            if registry.has_adapter("py") {
                let langs: &[&str] = &["py"];
                let cfg_digest = config_and_asset_digest_checked(graph, PyWarmState::MARKERS, None);
                let py_ok = if skip_typecheck {
                    true
                } else {
                    let tc_outcome = cached_typecheck_for_lang(
                        cache,
                        "py",
                        langs,
                        base,
                        base_known_clean,
                        &changed_ids,
                        graph,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        typecheck_bypass_reason,
                        || {
                            self.ensure_py_state(graph)?;
                            let res = self.python.as_mut().unwrap().verify(graph, &[], policy)?;
                            let mut errs = res.type_errors;
                            if !res.ok && errs.is_empty() {
                                errs.push(
                                    "Verifier for language \"py\" returned ok: false without diagnostics"
                                        .to_owned(),
                                );
                            }
                            Ok((
                                errs,
                                res.timings.projection_ms,
                                res.timings.typecheck_ms,
                                res.sandbox,
                            ))
                        },
                    )?;
                    proj_ms += tc_outcome.proj_ms;
                    type_ms += tc_outcome.type_ms;
                    cache_hits += tc_outcome.hits;
                    cache_misses += tc_outcome.misses;
                    evidence.record(tc_outcome.decision);
                    compiler_telemetry =
                        merge_sandbox_telemetry(compiler_telemetry, tc_outcome.sandbox);
                    let ok = tc_outcome.type_errors.is_empty();
                    type_errors.extend(tc_outcome.type_errors);
                    ok
                };

                if py_ok && !witnesses.is_empty() {
                    let wit = cached_witnesses_for_lang(
                        cache,
                        "py",
                        langs,
                        graph,
                        witnesses,
                        cfg_digest.as_ref().map(String::as_str).map_err(|r| *r),
                        salt.as_deref(),
                        policy,
                        |missed| {
                            self.ensure_py_state(graph)?;
                            let (res, p, w) = self
                                .python
                                .as_mut()
                                .unwrap()
                                .verify_witnesses_only(graph, missed, policy)?;
                            Ok((Vec::new(), res, p, w))
                        },
                    )?;
                    proj_ms += wit.proj_ms;
                    wit_ms += wit.wit_ms;
                    cache_hits += wit.hits;
                    cache_misses += wit.misses;
                    evidence.merge(wit.evidence);
                    witness_results.extend(wit.results);
                }
            } else {
                self.python = None;
                all_ok = false;
                type_errors.push(
                    "Incomplete verification (fail-closed): no language adapter available for \"py\""
                        .to_owned(),
                );
            }
        } else {
            self.python = None;
        }

        for lang in present_langs {
            if matches!(lang.as_str(), "ts" | "svelte" | "rs" | "py") {
                continue;
            }
            if skip_typecheck
                && !witnesses.iter().any(|w| {
                    w.target_nodes.is_empty()
                        || w.target_nodes
                            .iter()
                            .any(|id| graph.get_node(id).is_some_and(|n| n.language == lang))
                })
            {
                continue;
            }
            match registry.get_adapter(&lang) {
                Ok(adapter) => {
                    let langs_arr = [lang.as_str()];
                    let (sub_digest, has_net) =
                        full_language_subgraph_digest(graph, &lang, &langs_arr);
                    let lang_ids: BTreeSet<NodeId> = graph
                        .nodes
                        .values()
                        .filter(|n| n.kind != NodeKind::Asset && n.language == lang)
                        .map(|n| n.id.clone())
                        .collect();
                    let bypass_info = if has_net {
                        Some((
                            CheckDeterminismClass::NonDeterministic,
                            EvidenceReason::NonDeterministicCheck,
                        ))
                    } else if let Some(r) = subgraph_nondeterminism_reason(graph, &lang_ids) {
                        Some(r)
                    } else {
                        sandbox_policy_bypass_reason(policy)
                    };
                    let check_id = format!("adapter:{lang}");
                    let key_res = if bypass_info.is_none() {
                        let tier = DeterminismTier::DeterministicUnit;
                        let fp = verifier_fingerprint_for_adapter_checked(
                            "adapter",
                            adapter.as_ref(),
                            graph,
                            tier,
                            salt.as_deref(),
                            policy,
                        );
                        let cfg = config_and_asset_digest_checked(graph, &[], None);
                        fp.and_then(|verifier_fingerprint| {
                            cfg.map(|config_and_asset_digest| VerificationCacheKey {
                                verifier_fingerprint,
                                witness_or_suite_hash: hash_witness_batch(&lang, witnesses),
                                transitive_subgraph_digest: sub_digest,
                                config_and_asset_digest,
                            })
                        })
                    } else {
                        Err(EvidenceReason::UnknownInput)
                    };
                    if let Some((class, reason)) = bypass_info {
                        cache.record_bypass();
                        let res = self.verify_adapter(
                            registry,
                            adapter.as_ref(),
                            graph,
                            witnesses,
                            policy,
                        )?;
                        all_ok &= res.ok;
                        if !res.ok
                            && res.type_errors.is_empty()
                            && res.witness_results.iter().all(|w| w.passed)
                        {
                            type_errors.push(format!(
                                "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                            ));
                        }
                        type_errors.extend(res.type_errors);
                        witness_results.extend(res.witness_results);
                        compiler_telemetry =
                            merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                        proj_ms += res.timings.projection_ms;
                        type_ms += res.timings.typecheck_ms;
                        wit_ms += res.timings.witnesses_ms;
                        evidence.record(EvidenceDecision {
                            check_id,
                            class,
                            outcome: EvidenceOutcome::Bypassed,
                            reason,
                            actual_executed: true,
                            detail: None,
                        });
                    } else if let Err(reason) = key_res {
                        cache.record_bypass();
                        let res = self.verify_adapter(
                            registry,
                            adapter.as_ref(),
                            graph,
                            witnesses,
                            policy,
                        )?;
                        all_ok &= res.ok;
                        if !res.ok
                            && res.type_errors.is_empty()
                            && res.witness_results.iter().all(|w| w.passed)
                        {
                            type_errors.push(format!(
                                "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                            ));
                        }
                        type_errors.extend(res.type_errors);
                        witness_results.extend(res.witness_results);
                        compiler_telemetry =
                            merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                        proj_ms += res.timings.projection_ms;
                        type_ms += res.timings.typecheck_ms;
                        wit_ms += res.timings.witnesses_ms;
                        evidence.record(EvidenceDecision {
                            check_id,
                            class: CheckDeterminismClass::EnvironmentDependent,
                            outcome: EvidenceOutcome::Bypassed,
                            reason,
                            actual_executed: true,
                            detail: None,
                        });
                    } else if let Ok(key) = key_res {
                        let tier = DeterminismTier::DeterministicUnit;
                        match cache.get_detailed(&key, tier) {
                            CacheLookupResult::Hit(payload)
                                if matches!(
                                    *payload,
                                    CachedVerificationPayload::FullVerification { .. }
                                ) =>
                            {
                                let CachedVerificationPayload::FullVerification {
                                    ok: cached_ok,
                                    type_errors: errs,
                                    witness_results: wrs,
                                    sandbox: cached_sandbox,
                                } = *payload
                                else {
                                    unreachable!();
                                };
                                cache_hits += 1;
                                all_ok &= cached_ok;
                                if !cached_ok
                                    && errs.is_empty()
                                    && wrs.iter().all(|w| w.passed)
                                {
                                    type_errors.push(format!(
                                        "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                                    ));
                                }
                                type_errors.extend(errs);
                                witness_results.extend(wrs);
                                compiler_telemetry =
                                    merge_sandbox_telemetry(compiler_telemetry, cached_sandbox);
                                evidence.record(EvidenceDecision {
                                    check_id,
                                    class: CheckDeterminismClass::EnvironmentDependent,
                                    outcome: EvidenceOutcome::Reused,
                                    reason: if cached_ok {
                                        EvidenceReason::CacheHitFull
                                    } else {
                                        EvidenceReason::CacheHitNegative
                                    },
                                    actual_executed: false,
                                    detail: None,
                                });
                            }
                            lookup => {
                                let (outcome, reason) = match lookup {
                                    CacheLookupResult::Corrupt => {
                                        cache_misses += 1;
                                        (
                                            EvidenceOutcome::Recomputed,
                                            EvidenceReason::TamperedOrCorrupt,
                                        )
                                    }
                                    CacheLookupResult::Expired => {
                                        cache_misses += 1;
                                        (EvidenceOutcome::Recomputed, EvidenceReason::ExpiredTtl)
                                    }
                                    CacheLookupResult::Bypassed(r) => {
                                        (EvidenceOutcome::Bypassed, r)
                                    }
                                    CacheLookupResult::Miss | CacheLookupResult::Hit(_) => {
                                        cache_misses += 1;
                                        (EvidenceOutcome::Recomputed, EvidenceReason::CacheMiss)
                                    }
                                };
                                let res = self.verify_adapter(
                                    registry,
                                    adapter.as_ref(),
                                    graph,
                                    witnesses,
                                    policy,
                                )?;
                                let mut errs = res.type_errors;
                                if !res.ok
                                    && errs.is_empty()
                                    && res.witness_results.iter().all(|w| w.passed)
                                {
                                    errs.push(format!(
                                        "Verifier for language \"{lang}\" returned ok: false without diagnostics"
                                    ));
                                }
                                all_ok &= res.ok;
                                if outcome != EvidenceOutcome::Bypassed {
                                    cache.put(
                                        &key,
                                        tier,
                                        CachedVerificationPayload::FullVerification {
                                            ok: res.ok,
                                            type_errors: errs.clone(),
                                            witness_results: res.witness_results.clone(),
                                            sandbox: res.sandbox.clone(),
                                        },
                                    );
                                }
                                type_errors.extend(errs);
                                witness_results.extend(res.witness_results);
                                compiler_telemetry =
                                    merge_sandbox_telemetry(compiler_telemetry, res.sandbox);
                                proj_ms += res.timings.projection_ms;
                                type_ms += res.timings.typecheck_ms;
                                wit_ms += res.timings.witnesses_ms;
                                evidence.record(EvidenceDecision {
                                    check_id,
                                    class: CheckDeterminismClass::EnvironmentDependent,
                                    outcome,
                                    reason,
                                    actual_executed: true,
                                    detail: None,
                                });
                            }
                        }
                    }
                }
                Err(err) => {
                    all_ok = false;
                    type_errors.push(format!(
                        "Incomplete verification (fail-closed): no language adapter available for \"{lang}\": {err}"
                    ));
                }
            }
        }

        let sandbox =
            merge_sandbox_telemetry(compiler_telemetry, aggregate_sandbox_telemetry(&witness_results));
        let ok = all_ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
        let mut result = VerificationResult {
            ok,
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t_all.elapsed().as_secs_f64() * 1000.0,
                cache_hits,
                cache_misses,
                evidence,
                runner_breakdown: None,
            },
            sandbox,
        };
        if policy.has_redactions() {
            let mut reg = policy.redaction_registry();
            reg.register_graph_opaque_nodes(graph);
            crate::secrets::scrub_verification_result_with_registry(&mut result, &reg);
        }
        Ok(result)
    }

    fn ensure_ts_state(&mut self, graph: &SemanticGraph) -> Result<(), String> {
        let fp = Workspace::project_fingerprint(graph, TsWarmState::MARKERS)?;
        let needs_rebuild = self
            .ts
            .as_ref()
            .is_none_or(|state| state.project_fingerprint != fp);
        if needs_rebuild {
            self.ts = Some(TsWarmState::create(graph)?);
        }
        Ok(())
    }

    fn ensure_rust_state(&mut self, graph: &SemanticGraph) -> Result<(), String> {
        let fp = Workspace::project_fingerprint(graph, RustWarmState::MARKERS)?;
        let needs_rebuild = self
            .rust
            .as_ref()
            .is_none_or(|state| state.project_fingerprint != fp);
        if needs_rebuild {
            self.rust = Some(RustWarmState::create(graph)?);
        }
        Ok(())
    }

    fn ensure_py_state(&mut self, graph: &SemanticGraph) -> Result<(), String> {
        let fp = Workspace::project_fingerprint(graph, PyWarmState::MARKERS)?;
        let needs_rebuild = self
            .python
            .as_ref()
            .is_none_or(|state| state.project_fingerprint != fp);
        if needs_rebuild {
            self.python = Some(PyWarmState::create(graph)?);
        }
        Ok(())
    }
}

struct CachedTypecheckOutcome {
    type_errors: Vec<String>,
    proj_ms: f64,
    type_ms: f64,
    hits: u32,
    misses: u32,
    sandbox: Option<SandboxTelemetry>,
    decision: EvidenceDecision,
}

type WarmTypecheckResult = Result<(Vec<String>, f64, f64, Option<SandboxTelemetry>), String>;

#[allow(clippy::too_many_arguments)]
fn cached_typecheck_for_lang(
    cache: &VerificationCache,
    lang_group: &str,
    langs: &[&str],
    base: Option<&SemanticGraph>,
    base_known_clean: bool,
    changed_ids: &BTreeSet<NodeId>,
    graph: &SemanticGraph,
    cfg_digest: Result<&str, EvidenceReason>,
    salt: Option<&str>,
    policy: &SandboxPolicy,
    bypass_reason: Option<EvidenceReason>,
    run_warm: impl FnOnce() -> WarmTypecheckResult,
) -> Result<CachedTypecheckOutcome, String> {
    let tier = DeterminismTier::DeterministicTypecheck;
    let check_id = format!("typecheck:{lang_group}");
    if let Some(reason) = bypass_reason {
        cache.record_bypass();
        let (errs, proj_ms, type_ms, sandbox) = run_warm()?;
        return Ok(CachedTypecheckOutcome {
            type_errors: errs,
            proj_ms,
            type_ms,
            hits: 0,
            misses: 0,
            sandbox,
            decision: EvidenceDecision {
                check_id,
                class: CheckDeterminismClass::EnvironmentDependent,
                outcome: EvidenceOutcome::Bypassed,
                reason,
                actual_executed: true,
                detail: None,
            },
        });
    }
    let cfg_digest = match cfg_digest {
        Ok(d) => d,
        Err(reason) => {
            cache.record_bypass();
            let (errs, proj_ms, type_ms, sandbox) = run_warm()?;
            return Ok(CachedTypecheckOutcome {
                type_errors: errs,
                proj_ms,
                type_ms,
                hits: 0,
                misses: 0,
                sandbox,
                decision: EvidenceDecision {
                    check_id,
                    class: CheckDeterminismClass::EnvironmentDependent,
                    outcome: EvidenceOutcome::Bypassed,
                    reason,
                    actual_executed: true,
                    detail: None,
                },
            });
        }
    };

    let (full_digest, full_has_net) = full_language_subgraph_digest(graph, lang_group, langs);
    let fp = match verifier_fingerprint_for_lang_checked(
        "typecheck",
        lang_group,
        graph,
        tier,
        salt,
        policy,
    ) {
        Ok(fp) => fp,
        Err(reason) => {
            cache.record_bypass();
            let (errs, proj_ms, type_ms, sandbox) = run_warm()?;
            return Ok(CachedTypecheckOutcome {
                type_errors: errs,
                proj_ms,
                type_ms,
                hits: 0,
                misses: 0,
                sandbox,
                decision: EvidenceDecision {
                    check_id,
                    class: CheckDeterminismClass::EnvironmentDependent,
                    outcome: EvidenceOutcome::Bypassed,
                    reason,
                    actual_executed: true,
                    detail: None,
                },
            });
        }
    };
    if base_known_clean {
        if let Some(prev) = base {
            if !changed_ids.is_empty()
                && !changed_touches_langs_or_assets(prev, graph, changed_ids, langs)
            {
                return Ok(CachedTypecheckOutcome {
                    type_errors: Vec::new(),
                    proj_ms: 0.0,
                    type_ms: 0.0,
                    hits: 1,
                    misses: 0,
                    sandbox: None,
                    decision: EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Reused,
                        reason: EvidenceReason::CacheHitDirtyCone,
                        actual_executed: false,
                        detail: Some("unchanged language group on verified base".to_owned()),
                    },
                });
            }
        }
    }

    let full_key = VerificationCacheKey {
        verifier_fingerprint: fp.clone(),
        witness_or_suite_hash: hash_typecheck_spec(lang_group, "full"),
        transitive_subgraph_digest: full_digest,
        config_and_asset_digest: cfg_digest.to_owned(),
    };

    let dirty_info = base.and_then(|prev| {
        if changed_ids.is_empty()
            || !changed_touches_langs_or_assets(prev, graph, changed_ids, langs)
            || dirty_cone_requires_full_graph(prev, graph, changed_ids, langs)
        {
            return None;
        }
        let cone = dirty_cone_for_langs(prev, graph, changed_ids, langs);
        if cone.is_empty() {
            return None;
        }
        let cone_has_net = graph.has_effect_in_subgraph(&cone, &EdgeKind::EffectNet);
        let cone_key = VerificationCacheKey {
            verifier_fingerprint: fp,
            witness_or_suite_hash: hash_typecheck_spec(lang_group, "dirty_cone"),
            transitive_subgraph_digest: graph.subgraph_digest(&cone),
            config_and_asset_digest: cfg_digest.to_owned(),
        };
        Some((cone_key, cone_has_net))
    });

    let bypass_net = if base_known_clean {
        dirty_info
            .as_ref()
            .map_or(full_has_net, |(_, cone_net)| *cone_net)
    } else {
        full_has_net
    };
    if bypass_net {
        cache.record_bypass();
        let (errs, proj_ms, type_ms, sandbox) = run_warm()?;
        return Ok(CachedTypecheckOutcome {
            type_errors: errs,
            proj_ms,
            type_ms,
            hits: 0,
            misses: 0,
            sandbox,
            decision: EvidenceDecision {
                check_id,
                class: CheckDeterminismClass::NonDeterministic,
                outcome: EvidenceOutcome::Bypassed,
                reason: EvidenceReason::NonDeterministicCheck,
                actual_executed: true,
                detail: None,
            },
        });
    }

    let mut miss_reason = EvidenceReason::CacheMiss;
    let mut cache_disabled = false;
    match cache.get_detailed(&full_key, tier) {
        CacheLookupResult::Hit(payload) => {
            if let CachedVerificationPayload::Typecheck { type_errors } = *payload {
                let reason = if type_errors.is_empty() {
                    EvidenceReason::CacheHitFull
                } else {
                    EvidenceReason::CacheHitNegative
                };
                return Ok(CachedTypecheckOutcome {
                    type_errors,
                    proj_ms: 0.0,
                    type_ms: 0.0,
                    hits: 1,
                    misses: 0,
                    sandbox: None,
                    decision: EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Reused,
                        reason,
                        actual_executed: false,
                        detail: None,
                    },
                });
            }
        }
        CacheLookupResult::Corrupt => {
            miss_reason = EvidenceReason::TamperedOrCorrupt;
        }
        CacheLookupResult::Expired => {
            miss_reason = EvidenceReason::ExpiredTtl;
        }
        CacheLookupResult::Bypassed(r) => {
            miss_reason = r;
            cache_disabled = true;
        }
        CacheLookupResult::Miss => {}
    }

    if !cache_disabled && base_known_clean {
        if let Some((ref cone_key, false)) = dirty_info {
            match cache.get_detailed(cone_key, tier) {
                CacheLookupResult::Hit(payload) => {
                    if let CachedVerificationPayload::Typecheck { type_errors } = *payload {
                        let reason = if type_errors.is_empty() {
                            EvidenceReason::CacheHitDirtyCone
                        } else {
                            EvidenceReason::CacheHitNegative
                        };
                        return Ok(CachedTypecheckOutcome {
                            type_errors,
                            proj_ms: 0.0,
                            type_ms: 0.0,
                            hits: 1,
                            misses: 0,
                            sandbox: None,
                            decision: EvidenceDecision {
                                check_id,
                                class: CheckDeterminismClass::EnvironmentDependent,
                                outcome: EvidenceOutcome::Reused,
                                reason,
                                actual_executed: false,
                                detail: None,
                            },
                        });
                    }
                }
                CacheLookupResult::Corrupt => {
                    miss_reason = EvidenceReason::TamperedOrCorrupt;
                }
                CacheLookupResult::Expired if miss_reason == EvidenceReason::CacheMiss => {
                    miss_reason = EvidenceReason::ExpiredTtl;
                }
                _ => {}
            }
        }
    }

    let (errs, proj_ms, type_ms, sandbox) = run_warm()?;
    let payload = CachedVerificationPayload::Typecheck {
        type_errors: errs.clone(),
    };
    if !cache_disabled {
        if !full_has_net {
            cache.put(&full_key, tier, payload.clone());
        }
        if let Some((ref cone_key, false)) = dirty_info {
            if base_known_clean || errs.is_empty() {
                cache.put(cone_key, tier, payload);
            }
        }
    }
    Ok(CachedTypecheckOutcome {
        type_errors: errs,
        proj_ms,
        type_ms,
        hits: 0,
        misses: u32::from(!cache_disabled),
        sandbox,
        decision: EvidenceDecision {
            check_id,
            class: CheckDeterminismClass::EnvironmentDependent,
            outcome: if cache_disabled {
                EvidenceOutcome::Bypassed
            } else {
                EvidenceOutcome::Recomputed
            },
            reason: miss_reason,
            actual_executed: true,
            detail: None,
        },
    })
}

struct CachedWitnessOutcome {
    extra_errors: Vec<String>,
    results: Vec<WitnessResult>,
    proj_ms: f64,
    wit_ms: f64,
    hits: u32,
    misses: u32,
    evidence: VerificationEvidenceSummary,
}

enum WitnessSlot {
    Hit(Box<WitnessResult>),
    Miss(usize, Option<VerificationCacheKey>, EvidenceDecision),
}

#[allow(clippy::too_many_arguments)]
fn cached_witnesses_for_lang(
    cache: &VerificationCache,
    sub_lang: &str,
    closure_langs: &[&str],
    graph: &SemanticGraph,
    witnesses: &[Witness],
    cfg_digest: Result<&str, EvidenceReason>,
    salt: Option<&str>,
    policy: &SandboxPolicy,
    run_missed: impl FnOnce(&[Witness]) -> Result<(Vec<String>, Vec<WitnessResult>, f64, f64), String>,
) -> Result<CachedWitnessOutcome, String> {
    let relevant: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == sub_lang))
        })
        .collect();
    if relevant.is_empty() {
        return Ok(CachedWitnessOutcome {
            extra_errors: Vec::new(),
            results: Vec::new(),
            proj_ms: 0.0,
            wit_ms: 0.0,
            hits: 0,
            misses: 0,
            evidence: VerificationEvidenceSummary::default(),
        });
    }

    let tier = DeterminismTier::DeterministicUnit;
    let fp_res = verifier_fingerprint_for_lang_checked("witness", sub_lang, graph, tier, salt, policy);
    let policy_bypass = sandbox_policy_bypass_reason(policy);
    let mut slots = Vec::with_capacity(relevant.len());
    let mut pending_witnesses = Vec::new();
    let mut hit_count = 0u32;
    let mut miss_count = 0u32;
    let mut evidence = VerificationEvidenceSummary::default();

    for w in relevant {
        let check_id = format!("witness:{}", w.id);
        let cone = witness_subgraph_nodes(graph, w, Some(closure_langs));
        let nondet_reason = subgraph_nondeterminism_reason(graph, &cone);
        if let Some((class, reason)) = nondet_reason.or(policy_bypass) {
            cache.record_bypass();
            let idx = pending_witnesses.len();
            pending_witnesses.push(w.clone());
            slots.push(WitnessSlot::Miss(
                idx,
                None,
                EvidenceDecision {
                    check_id,
                    class,
                    outcome: EvidenceOutcome::Bypassed,
                    reason,
                    actual_executed: true,
                    detail: None,
                },
            ));
            continue;
        }
        let (fp, cfg) = match (fp_res.as_deref().map_err(|r| *r), cfg_digest) {
            (Ok(fp), Ok(cfg)) => (fp.to_owned(), cfg),
            (Err(reason), _) | (_, Err(reason)) => {
                cache.record_bypass();
                let idx = pending_witnesses.len();
                pending_witnesses.push(w.clone());
                slots.push(WitnessSlot::Miss(
                    idx,
                    None,
                    EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Bypassed,
                        reason,
                        actual_executed: true,
                        detail: None,
                    },
                ));
                continue;
            }
        };
        let key = VerificationCacheKey {
            verifier_fingerprint: fp,
            witness_or_suite_hash: hash_inline_witness(sub_lang, w),
            transitive_subgraph_digest: graph.subgraph_digest(&cone),
            config_and_asset_digest: cfg.to_owned(),
        };
        match cache.get_detailed(&key, tier) {
            CacheLookupResult::Hit(payload)
                if matches!(*payload, CachedVerificationPayload::InlineWitness { .. }) =>
            {
                let CachedVerificationPayload::InlineWitness { result } = *payload else {
                    unreachable!();
                };
                hit_count += 1;
                let reason = if result.passed {
                    EvidenceReason::CacheHitFull
                } else {
                    EvidenceReason::CacheHitNegative
                };
                evidence.record(EvidenceDecision {
                    check_id,
                    class: CheckDeterminismClass::EnvironmentDependent,
                    outcome: EvidenceOutcome::Reused,
                    reason,
                    actual_executed: false,
                    detail: None,
                });
                slots.push(WitnessSlot::Hit(Box::new(result)));
            }
            lookup => {
                let (outcome, reason, key_opt) = match lookup {
                    CacheLookupResult::Corrupt => {
                        miss_count += 1;
                        (
                            EvidenceOutcome::Recomputed,
                            EvidenceReason::TamperedOrCorrupt,
                            Some(key),
                        )
                    }
                    CacheLookupResult::Expired => {
                        miss_count += 1;
                        (
                            EvidenceOutcome::Recomputed,
                            EvidenceReason::ExpiredTtl,
                            Some(key),
                        )
                    }
                    CacheLookupResult::Bypassed(r) => (EvidenceOutcome::Bypassed, r, None),
                    CacheLookupResult::Miss | CacheLookupResult::Hit(_) => {
                        miss_count += 1;
                        (
                            EvidenceOutcome::Recomputed,
                            EvidenceReason::CacheMiss,
                            Some(key),
                        )
                    }
                };
                let idx = pending_witnesses.len();
                pending_witnesses.push(w.clone());
                slots.push(WitnessSlot::Miss(
                    idx,
                    key_opt,
                    EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome,
                        reason,
                        actual_executed: true,
                        detail: None,
                    },
                ));
            }
        }
    }

    if pending_witnesses.is_empty() {
        let results = slots
            .into_iter()
            .filter_map(|s| match s {
                WitnessSlot::Hit(r) => Some(*r),
                WitnessSlot::Miss(_, _, _) => None,
            })
            .collect();
        return Ok(CachedWitnessOutcome {
            extra_errors: Vec::new(),
            results,
            proj_ms: 0.0,
            wit_ms: 0.0,
            hits: hit_count,
            misses: miss_count,
            evidence,
        });
    }

    let (extra_errors, fresh_results, proj_ms, wit_ms) = run_missed(&pending_witnesses)?;
    let mut results = Vec::with_capacity(slots.len());
    for slot in slots {
        match slot {
            WitnessSlot::Hit(r) => results.push(*r),
            WitnessSlot::Miss(idx, key_opt, decision) => {
                evidence.record(decision);
                if let Some(res) = fresh_results.get(idx).cloned() {
                    if extra_errors.is_empty() {
                        if let Some(key) = key_opt {
                            cache.put(
                                &key,
                                tier,
                                CachedVerificationPayload::InlineWitness {
                                    result: res.clone(),
                                },
                            );
                        }
                    }
                    results.push(res);
                }
            }
        }
    }
    Ok(CachedWitnessOutcome {
        extra_errors,
        results,
        proj_ms,
        wit_ms,
        hits: hit_count,
        misses: miss_count,
        evidence,
    })
}

fn is_graph_typecheck_cached_clean_with_salt(
    graph: &SemanticGraph,
    cache: &VerificationCache,
    policy: &SandboxPolicy,
    salt: &str,
) -> bool {
    if sandbox_policy_bypass_reason(policy).is_some() {
        return false;
    }
    let mut has_ts_or_svelte = false;
    let mut has_rs = false;
    let mut has_py = false;
    let mut has_other = false;
    for node in graph.nodes.values() {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
            || node.kind.is_resource_semantic()
        {
            continue;
        }
        match node.language.as_str() {
            "ts" | "svelte" => has_ts_or_svelte = true,
            "rs" => has_rs = true,
            "py" => has_py = true,
            _ => has_other = true,
        }
    }
    if has_other {
        return false;
    }
    let tier = DeterminismTier::DeterministicTypecheck;
    let check_group = |lang_group: &str, langs: &[&str], markers: &[&str]| -> bool {
        let (full_digest, has_net) = full_language_subgraph_digest(graph, lang_group, langs);
        if has_net {
            return false;
        }
        let Ok(verifier_fingerprint) = verifier_fingerprint_for_lang_checked(
            "typecheck",
            lang_group,
            graph,
            tier,
            Some(salt),
            policy,
        ) else {
            return false;
        };
        let Ok(config_and_asset_digest) = config_and_asset_digest_checked(graph, markers, None)
        else {
            return false;
        };
        let key = VerificationCacheKey {
            verifier_fingerprint,
            witness_or_suite_hash: hash_typecheck_spec(lang_group, "full"),
            transitive_subgraph_digest: full_digest,
            config_and_asset_digest,
        };
        cache.has_positive_entry(&key, tier)
    };
    if has_ts_or_svelte && !check_group("ts+svelte", &["ts", "svelte"], TsWarmState::MARKERS) {
        return false;
    }
    if has_rs && !check_group("rs", &["rs"], RustWarmState::MARKERS) {
        return false;
    }
    if has_py && !check_group("py", &["py"], PyWarmState::MARKERS) {
        return false;
    }
    true
}

/// Compute a token binding an in-process "verified clean" memo to the current environment.
///
/// Covers the toolchain, environment variables, extra read inputs, generated/native inputs, and
/// official adapter identities of every code language group present in `graph`.
///
/// Fails closed with [`EvidenceReason::UnknownInput`] whenever any input cannot be fingerprinted,
/// so callers never memoize or trust a clean verdict under an uncertain environment.
pub fn graph_verification_environment_token(
    graph: &SemanticGraph,
    policy: &SandboxPolicy,
    salt: &str,
) -> Result<String, EvidenceReason> {
    use sha2::Digest as _;
    let mut groups: BTreeSet<(String, &'static [&'static str])> = BTreeSet::new();
    for node in graph.nodes.values() {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
            || node.kind.is_resource_semantic()
        {
            continue;
        }
        let group: (String, &'static [&'static str]) = match node.language.as_str() {
            "ts" | "svelte" => ("ts+svelte".to_owned(), TsWarmState::MARKERS),
            "rs" => ("rs".to_owned(), RustWarmState::MARKERS),
            "py" => ("py".to_owned(), PyWarmState::MARKERS),
            other => (other.to_owned(), &[]),
        };
        groups.insert(group);
    }
    let mut h = sha2::Sha256::new();
    h.update(b"ket-clean-root-env-v1:");
    for (group, markers) in &groups {
        for (kind, tier) in [
            ("typecheck", DeterminismTier::DeterministicTypecheck),
            ("witness", DeterminismTier::DeterministicUnit),
        ] {
            let fp =
                verifier_fingerprint_for_lang_checked(kind, group, graph, tier, Some(salt), policy)?;
            h.update((fp.len() as u64).to_be_bytes());
            h.update(fp.as_bytes());
        }
        let cfg = config_and_asset_digest_checked(graph, markers, None)?;
        h.update((cfg.len() as u64).to_be_bytes());
        h.update(cfg.as_bytes());
    }
    Ok(hex::encode(h.finalize()))
}

/// Returns `true` when every code language group present in `graph` already has a verified
/// positive full-graph typecheck entry in `cache` for the explicit `policy`.
pub fn is_graph_typecheck_cached_clean_for_policy(
    graph: &SemanticGraph,
    cache: &VerificationCache,
    policy: &SandboxPolicy,
) -> bool {
    let salt = cache.effective_salt_for_policy(policy);
    is_graph_typecheck_cached_clean_with_salt(graph, cache, policy, &salt)
}

/// Returns `true` when every code language group present in `graph` already has a verified
/// positive full-graph typecheck entry in `cache`.
pub fn is_graph_typecheck_cached_clean(graph: &SemanticGraph, cache: &VerificationCache) -> bool {
    let default_policy = SandboxPolicy::default();
    let salt = cache.effective_salt_for_default_policy();
    is_graph_typecheck_cached_clean_with_salt(graph, cache, &default_policy, &salt)
}

type SessionEntry = (u64, Arc<Mutex<WarmVerifier>>);

/// Thread-safe pool of [`WarmVerifier`] sessions keyed by workspace or track scope.
#[derive(Debug, Default)]
pub struct WarmVerificationPool {
    sessions: Mutex<BTreeMap<String, SessionEntry>>,
    clock: Mutex<u64>,
}

impl WarmVerificationPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the warm verifier session for `scope` (bound to the active worker isolation
    /// trust boundary when present), evicting the least-recently-used scope if the pool
    /// exceeds `MAX_POOLED_SCOPES`.
    ///
    /// On a service worker thread without an explicit non-standalone scope, returns a fresh
    /// unpooled verifier instead of falling back to any shared standalone session.
    pub fn session(&self, scope: &str) -> Arc<Mutex<WarmVerifier>> {
        let Ok(active_scope) = crate::worker_pool::current_worker_scope_checked() else {
            return Arc::new(Mutex::new(WarmVerifier::new()));
        };
        let effective_key = if active_scope.is_standalone() {
            scope.to_owned()
        } else {
            format!(
                "{scope}@{}#{}",
                active_scope.actor_id, active_scope.trust_boundary_digest
            )
        };
        let tick = {
            let mut clk = self
                .clock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *clk += 1;
            *clk
        };
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((last_used, verifier)) = map.get_mut(&effective_key) {
            *last_used = tick;
            return Arc::clone(verifier);
        }
        if map.len() >= MAX_POOLED_SCOPES {
            if let Some(evict_key) = map
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(k, _)| k.clone())
            {
                map.remove(&evict_key);
            }
        }
        let verifier = Arc::new(Mutex::new(WarmVerifier::new()));
        map.insert(effective_key, (tick, Arc::clone(&verifier)));
        verifier
    }

    /// Verify `graph` and `witnesses` using the warm session associated with `scope`.
    pub fn verify(
        &self,
        registry: &LanguageRegistry,
        scope: &str,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(registry, scope, graph, witnesses, &SandboxPolicy::default())
    }

    /// Verify `graph` and `witnesses` under `policy` using the warm session associated with `scope`.
    pub fn verify_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        scope: &str,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let session = self.session(scope);
        let mut guard = session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.verify_with_sandbox(registry, graph, witnesses, policy)
    }

    /// Verify `graph` and `witnesses` using both `cache` and the warm session for `scope`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached(
        &self,
        registry: &LanguageRegistry,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
    ) -> Result<VerificationResult, String> {
        self.verify_cached_with_sandbox(
            registry,
            scope,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            &SandboxPolicy::default(),
        )
    }

    /// Verify `graph` and `witnesses` under `policy` using both `cache` and the warm session
    /// for `scope`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached_with_sandbox(
        &self,
        registry: &LanguageRegistry,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        self.verify_cached_with_sandbox_options(
            registry,
            scope,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            policy,
            false,
        )
    }

    /// Verify `graph` and `witnesses` under `policy` using both `cache` and the warm session
    /// for `scope`, optionally skipping static typechecking when `skip_typecheck` is `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_cached_with_sandbox_options(
        &self,
        registry: &LanguageRegistry,
        scope: &str,
        base: Option<&SemanticGraph>,
        base_known_clean: bool,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        cache: &VerificationCache,
        policy: &SandboxPolicy,
        skip_typecheck: bool,
    ) -> Result<VerificationResult, String> {
        let session = self.session(scope);
        let mut guard = session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.verify_cached_with_sandbox_options(
            registry,
            base,
            base_known_clean,
            graph,
            witnesses,
            cache,
            policy,
            skip_typecheck,
        )
    }

    /// Clear all pooled sessions and shut down any running compiler workers.
    pub fn clear(&self) {
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.clear();
    }

    /// Clear all pooled warm verification sessions matching `actor_id` (used on revocation).
    pub fn clear_for_actor(&self, actor_id: &str) -> usize {
        let marker = format!("@{actor_id}#");
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = map.len();
        map.retain(|k, _| !k.contains(&marker));
        before.saturating_sub(map.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_default_language_registry;
    use ket_core::{apply_patch_set, CausalPatch, GraphOp};

    fn make_patch(id: &str, ops: Vec<GraphOp>) -> CausalPatch {
        CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: id.to_string(),
            author: "tester".to_string(),
            intent: id.to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: ops,
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        }
    }

    #[test]
    fn warm_python_verification_tracks_dirty_cone_deletes_stale_files_and_matches_cold() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("a.py"),
            "def base_val(x: int) -> int:\n    return x + 1\n",
        )
        .unwrap();
        fs::write(
            root.join("b.py"),
            "from a import base_val\n\ndef compute(x: int) -> int:\n    return base_val(x) * 2\n",
        )
        .unwrap();
        fs::write(
            root.join("c.py"),
            "def leaf() -> int:\n    return 7\n",
        )
        .unwrap();

        let reg = create_default_language_registry();
        let base = reg.ingest_polyglot_repo(root).unwrap().graph;
        let pool = WarmVerificationPool::new();
        let compute_id = base
            .find_by_module_and_name("b", "compute")
            .unwrap()
            .id
            .clone();
        let base_val_id = base
            .find_by_module_and_name("a", "base_val")
            .unwrap()
            .id
            .clone();
        let leaf_id = base.find_by_module_and_name("c", "leaf").unwrap().id.clone();

        let witness = Witness {
            id: "w_py".into(),
            description: "compute returns (x+1)*2".into(),
            target_nodes: vec![compute_id.clone()],
            code: format!("assert @{{{compute_id}}}(5) == 12"),
        };

        let warm_ok = reg
            .verify_polyglot_graph_warm(&pool, "py", &base, std::slice::from_ref(&witness))
            .unwrap();
        let cold_ok = reg
            .verify_polyglot_graph(&base, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm_ok.ok && cold_ok.ok, "warm={warm_ok:?} cold={cold_ok:?}");
        assert_eq!(warm_ok.witness_results.len(), 1);
        assert!(warm_ok.witness_results[0].passed);

        let broken_a = apply_patch_set(
            &base,
            &[make_patch(
                "p_bad_a",
                vec![GraphOp::MutateBody {
                    node_id: base_val_id.clone(),
                    new_body: "def @{self}(x: int) -> int:\n    return (".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let warm_bad = reg
            .verify_polyglot_graph_warm(&pool, "py", &broken_a, &[])
            .unwrap();
        let cold_bad = reg.verify_polyglot_graph(&broken_a, &[]).unwrap();
        assert!(!warm_bad.ok && !cold_bad.ok);

        let broken_a_edit_c = apply_patch_set(
            &broken_a,
            &[make_patch(
                "p_c",
                vec![GraphOp::MutateBody {
                    node_id: leaf_id,
                    new_body: "def @{self}() -> int:\n    return 9".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let still_bad = reg
            .verify_polyglot_graph_warm(&pool, "py", &broken_a_edit_c, &[])
            .unwrap();
        assert!(
            !still_bad.ok,
            "warm python verifier must stay fail-closed when another module remains broken"
        );

        let renamed = apply_patch_set(
            &base,
            &[make_patch(
                "p_ren",
                vec![GraphOp::RenameSymbol {
                    node_id: base_val_id.clone(),
                    new_name: "calc_base".into(),
                }],
            )],
        )
        .graph;
        let warm_ren = reg
            .verify_polyglot_graph_warm(&pool, "py", &renamed, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm_ren.ok, "renamed warm verify failed: {warm_ren:?}");

        let deleted_a = apply_patch_set(
            &base,
            &[make_patch(
                "p_del_a",
                vec![GraphOp::RemoveNode {
                    node_id: base_val_id,
                }],
            )],
        )
        .graph;
        let warm_del = reg.verify_polyglot_graph_warm(&pool, "py", &deleted_a, &[]);
        let cold_del = reg.verify_polyglot_graph(&deleted_a, &[]);
        assert!(
            warm_del.is_err() || !warm_del.as_ref().unwrap().ok,
            "deleted callee must fail closed: warm={warm_del:?} cold={cold_del:?}"
        );
        assert!(cold_del.is_err() || !cold_del.as_ref().unwrap().ok);

        let session = pool.session("py");
        let mut guard = session.lock().unwrap();
        let py_state = guard.python.as_ref().unwrap();
        assert!(
            !py_state.sources.join("_ket_witness_0.py").exists(),
            "temporary witness harness must be cleaned up"
        );
        let scratch = py_state.root.clone();
        guard.reset();
        assert!(!scratch.try_exists().unwrap(), "worker scratch leaked: {scratch:?}");
    }

    #[test]
    fn warm_rust_standalone_and_cargo_verification_catch_signature_breaks_and_deletions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/pricing.rs"),
            "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/checkout.rs"),
            "use crate::pricing::compute_tax;\n\npub fn total(subtotal: i64) -> i64 {\n    subtotal + compute_tax(subtotal)\n}\n",
        )
        .unwrap();

        let reg = create_default_language_registry();
        let base = reg.ingest_polyglot_repo(root).unwrap().graph;
        let pool = WarmVerificationPool::new();
        let tax_id = base
            .find_by_module_and_name("pricing", "compute_tax")
            .unwrap()
            .id
            .clone();
        let total_id = base
            .find_by_module_and_name("checkout", "total")
            .unwrap()
            .id
            .clone();

        let witness = Witness {
            id: "w_rs".into(),
            description: "total includes 8% tax".into(),
            target_nodes: vec![total_id.clone()],
            code: format!("assert_eq!(@{{{total_id}}}(1000), 1080);"),
        };

        let warm1 = reg
            .verify_polyglot_graph_warm(&pool, "rs", &base, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm1.ok, "initial warm rust verify failed: {warm1:?}");

        let broken_sig = apply_patch_set(
            &base,
            &[make_patch(
                "p_sig",
                vec![GraphOp::ChangeContract {
                    node_id: tax_id.clone(),
                    new_contract: ket_core::Contract {
                        signature: "pub fn @{self}(subtotal: i64, rate: i64) -> i64".into(),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    new_body: "pub fn @{self}(subtotal: i64, rate: i64) -> i64 {\n    subtotal * rate / 100\n}".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let warm_sig = reg
            .verify_polyglot_graph_warm(&pool, "rs", &broken_sig, &[])
            .unwrap();
        let cold_sig = reg.verify_polyglot_graph(&broken_sig, &[]).unwrap();
        assert!(!warm_sig.ok && !cold_sig.ok);

        let renamed = apply_patch_set(
            &base,
            &[make_patch(
                "p_ren",
                vec![GraphOp::RenameSymbol {
                    node_id: tax_id.clone(),
                    new_name: "sales_tax".into(),
                }],
            )],
        )
        .graph;
        let warm_ren = reg
            .verify_polyglot_graph_warm(&pool, "rs", &renamed, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm_ren.ok, "warm rust rename failed: {warm_ren:?}");

        let deleted = apply_patch_set(
            &base,
            &[make_patch(
                "p_del",
                vec![GraphOp::RemoveNode { node_id: tax_id }],
            )],
        )
        .graph;
        let warm_del = reg.verify_polyglot_graph_warm(&pool, "rs", &deleted, &[]);
        assert!(warm_del.is_err() || !warm_del.as_ref().unwrap().ok);

        let cargo_tmp = tempfile::tempdir().unwrap();
        let croot = cargo_tmp.path();
        fs::create_dir_all(croot.join("src")).unwrap();
        fs::write(
            croot.join("Cargo.toml"),
            "[package]\nname='warm_crate'\nversion='0.1.0'\nedition='2021'\n",
        )
        .unwrap();
        fs::write(
            croot.join("src/lib.rs"),
            "mod helper;\nuse crate::helper::one;\npub fn answer() -> i32 { 41 + one() }\n",
        )
        .unwrap();
        fs::write(croot.join("src/helper.rs"), "pub fn one() -> i32 { 1 }\n").unwrap();

        let cargo_graph = reg.ingest_polyglot_repo(croot).unwrap().graph;
        let ans_id = cargo_graph
            .find_by_module_and_name("lib", "answer")
            .unwrap()
            .id
            .clone();
        let one_id = cargo_graph
            .find_by_module_and_name("helper", "one")
            .unwrap()
            .id
            .clone();
        let cw = Witness {
            id: "w_cargo".into(),
            description: "answer is 42".into(),
            target_nodes: vec![ans_id.clone()],
            code: "assert_eq!(answer(), 42);".into(),
        };
        let c_warm1 = reg
            .verify_polyglot_graph_warm(&pool, "cargo", &cargo_graph, std::slice::from_ref(&cw))
            .unwrap();
        assert!(c_warm1.ok, "warm cargo failed: {c_warm1:?}");

        let cargo_bad = apply_patch_set(
            &cargo_graph,
            &[make_patch(
                "p_cbad",
                vec![GraphOp::MutateBody {
                    node_id: one_id.clone(),
                    new_body: "pub fn @{self}() -> i32 { \"bad\" }".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let c_bad = reg
            .verify_polyglot_graph_warm(&pool, "cargo", &cargo_bad, &[])
            .unwrap();
        assert!(!c_bad.ok);

        let cargo_fixed = apply_patch_set(
            &cargo_graph,
            &[make_patch(
                "p_cfix",
                vec![GraphOp::MutateBody {
                    node_id: one_id,
                    new_body: "pub fn @{self}() -> i32 { 2 }".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let cw2 = Witness {
            id: "w_cargo_43".into(),
            description: "answer is 43".into(),
            target_nodes: vec![ans_id],
            code: "assert_eq!(answer(), 43);".into(),
        };
        let c_warm2 = reg
            .verify_polyglot_graph_warm(&pool, "cargo", &cargo_fixed, std::slice::from_ref(&cw2))
            .unwrap();
        assert!(c_warm2.ok, "warm cargo second edit failed: {c_warm2:?}");
        assert!(!croot.join("target").exists());
    }

    #[test]
    fn warm_typescript_verification_agrees_with_cold_on_errors_renames_and_deletions() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("math.ts"),
            "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("app.ts"),
            "import { add } from \"./math.ts\";\n\nexport function run(): number {\n  return add(20, 22);\n}\n",
        )
        .unwrap();

        let reg = create_default_language_registry();
        let base = reg.ingest_polyglot_repo(root).unwrap().graph;
        let pool = WarmVerificationPool::new();
        let cold_base = reg.verify_polyglot_graph(&base, &[]).unwrap();
        let warm_base = reg.verify_polyglot_graph_warm(&pool, "ts", &base, &[]).unwrap();
        assert_eq!(warm_base.ok, cold_base.ok, "warm={warm_base:?} cold={cold_base:?}");

        if !cold_base.ok {
            assert!(!warm_base.type_errors.is_empty());
            return;
        }

        let add_id = base.find_by_module_and_name("math", "add").unwrap().id.clone();
        let run_id = base.find_by_module_and_name("app", "run").unwrap().id.clone();
        let witness = Witness {
            id: "w_ts".into(),
            description: "run returns 42".into(),
            target_nodes: vec![run_id.clone()],
            code: format!("if (@{{{run_id}}}() !== 42) {{ throw new Error('bad'); }}"),
        };
        let warm_wit = reg
            .verify_polyglot_graph_warm(&pool, "ts", &base, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm_wit.ok, "{warm_wit:?}");
        assert_eq!(warm_wit.witness_results.len(), 1);
        assert!(warm_wit.witness_results[0].passed);

        let broken_body = apply_patch_set(
            &base,
            &[make_patch(
                "p_bad_body",
                vec![GraphOp::MutateBody {
                    node_id: add_id.clone(),
                    new_body: "export function @{self}(a: number, b: number): number { return \"bad\"; }".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let warm_bad = reg
            .verify_polyglot_graph_warm(&pool, "ts", &broken_body, &[])
            .unwrap();
        assert!(!warm_bad.ok);
        assert!(warm_bad.type_errors.join("\n").contains("TS2322"), "{warm_bad:?}");

        let broken_sig = apply_patch_set(
            &base,
            &[make_patch(
                "p_bad_sig",
                vec![GraphOp::ChangeContract {
                    node_id: add_id.clone(),
                    new_contract: ket_core::Contract {
                        signature: "export function @{self}(a: number, b: number, c: number): number".into(),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    new_body: "export function @{self}(a: number, b: number, c: number): number { return a + b + c; }".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        )
        .graph;
        let warm_sig = reg
            .verify_polyglot_graph_warm(&pool, "ts", &broken_sig, &[])
            .unwrap();
        assert!(!warm_sig.ok);
        assert!(warm_sig.type_errors.join("\n").contains("TS2554"), "{warm_sig:?}");

        let renamed = apply_patch_set(
            &base,
            &[make_patch(
                "p_ren_ts",
                vec![GraphOp::RenameSymbol {
                    node_id: add_id.clone(),
                    new_name: "sum".into(),
                }],
            )],
        )
        .graph;
        let warm_ren = reg
            .verify_polyglot_graph_warm(&pool, "ts", &renamed, std::slice::from_ref(&witness))
            .unwrap();
        assert!(warm_ren.ok, "{warm_ren:?}");

        let deleted = apply_patch_set(
            &base,
            &[make_patch(
                "p_del_ts",
                vec![GraphOp::RemoveNode { node_id: add_id }],
            )],
        )
        .graph;
        let warm_del = reg.verify_polyglot_graph_warm(&pool, "ts", &deleted, &[]);
        assert!(warm_del.is_err() || !warm_del.as_ref().unwrap().ok);

        let session = pool.session("ts");
        let mut guard = session.lock().unwrap();
        let ts_state = guard.ts.as_ref().unwrap();
        assert!(
            !ts_state.sources.join("__ket_witness_0.mts").exists(),
            "temporary TS witness harness must be cleaned up"
        );
        let scratch = ts_state.root.clone();
        guard.reset();
        assert!(!scratch.try_exists().unwrap(), "worker scratch leaked: {scratch:?}");
    }

    #[test]
    fn local_bin_tsc_without_lib_does_not_bypass_to_global_typescript() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("node_modules/typescript/bin")).unwrap();
        fs::write(root.join("node_modules/typescript/bin/tsc"), "process.exit(0);\n").unwrap();
        let config = root.join("tsconfig.json");
        fs::write(&config, "{}").unwrap();
        assert_eq!(resolve_typescript_module(root, Some(root), &config), None);
    }

    #[test]
    fn wedged_py_warm_worker_times_out_gets_killed_and_respawns_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("ok_mod.py"),
            "def add_two(x: int) -> int:\n    return x + 2\n",
        )
        .unwrap();

        let reg = create_default_language_registry();
        let graph = reg.ingest_polyglot_repo(root).unwrap().graph;
        let mut state = PyWarmState::create(&graph).unwrap();
        let interp = python_interpreter_in(&state.root, state.original.as_deref(), &state.root);

        let caps = crate::sandbox::probe_sandbox_capabilities_uncached();
        let short_policy = SandboxPolicy::for_timeout(Duration::from_millis(400))
            .with_unsafe_allow_unsandboxed(!caps.full_isolation());
        let worker_policy = short_policy
            .for_compiler(DEFAULT_WORKER_REQUEST_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let sandbox_key = WorkerSandboxKey::from_policy(&worker_policy);

        let wedged_script = concat!(
            "import json, sys, time\n",
            "sys.stdout.write(json.dumps({'ready': True}) + '\\n')\n",
            "sys.stdout.flush()\n",
            "for _ in sys.stdin:\n",
            "    time.sleep(60)\n",
        );
        let mut wedged_child = spawn_sandboxed_interactive(
            &interp,
            &["-I", "-B", "-c", wedged_script],
            &state.root,
            &worker_policy,
        )
        .unwrap();
        let ready = wedged_child
            .read_line_timeout(Duration::from_secs(5))
            .unwrap();
        assert!(ready.contains("\"ready\""));

        state.workers.insert(
            interp.clone(),
            PyWarmWorker {
                child: wedged_child,
                interpreter: interp,
                sandbox_key,
            },
        );

        let started = Instant::now();
        let res = state.verify(&graph, &[], &short_policy).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "warm worker recovery must not hang on wedged worker: {:?}",
            started.elapsed()
        );
        assert!(
            res.ok,
            "warm verifier should kill wedged worker, respawn cleanly, and succeed: {res:?}"
        );
    }
}
