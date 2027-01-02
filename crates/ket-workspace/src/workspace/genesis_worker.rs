//! Short-lived genesis ingestion worker isolating initial graph construction,
//! checkpointing, and derived index generation out of long-lived workspace hosts.
//!
//! Long-lived foreground MCP servers (`ket serve`) and persistent daemon hosts
//! (`ket daemon start`) opt into this isolation path so multi-gigabyte initial
//! ingestion heaps are reclaimed 100% by the OS upon worker exit before the
//! host opens the published file-backed state. Short-lived standalone CLI
//! commands exit naturally and bypass child spawning.

use super::{
    identity, read_optional_bytes, search_index::SearchIndexCache, witness_index,
    PersistedKetConfig, Transaction,
};
use crate::object_store::ContentObjectStore;
use ket_crypto::persistence::{sweep_stale_staging_dirs, WorkspaceLock};
use ket_crypto::schema;
use ket_lang::{
    create_default_language_registry, sandbox::spawn_managed_child,
    unsafe_unsandboxed_env_enabled, LanguageRegistry, StorageCodecRegistry,
    UNSAFE_UNSANDBOXED_ENV,
};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Environment variable disabling child-isolated genesis materialization (`=1`).
pub const GENESIS_IN_PROCESS_ENV: &str = "KET_GENESIS_IN_PROCESS";

/// Internal marker set only when the parent attaches a stdin lifeline pipe.
const GENESIS_LIFELINE_ENV: &str = "KET_GENESIS_PARENT_LIFELINE";

/// Maximum stderr bytes captured from a genesis worker child process.
const MAX_WORKER_STDERR_BYTES: usize = 64 * 1024;

/// Maximum time a concurrent genesis worker waits for a sibling initializer's lock.
const CONCURRENT_GENESIS_LOCK_TIMEOUT: Duration = Duration::from_secs(600);

/// Safe OS bootstrap environment variables forwarded to the genesis child.
const SAFE_OS_ENV_KEYS: &[&str] = &[
    "PATH",
    "Path",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "DEVELOPER_DIR",
    "XDG_RUNTIME_DIR",
    "NODE_PATH",
];

/// Non-secret Ket ingestion, sandbox, and profiling variables forwarded to the genesis child.
///
/// Explicitly excludes `KET_HOME`, `KET_DAEMON_TOKEN`, `KET_WEBHOOK_SECRET`,
/// `KET_REMOTE_*`, `KET_OIDC_TOKEN`, `KET_SERVER_ADMIN_TOKEN*`, `KET_SIGNING_KEY`,
/// `KET_ENCRYPTION_KEY`, `KET_RUNNER_TOKEN`, `KET_RELEASE_SIGNING_TOKEN`,
/// `KET_PLUGIN_TOKEN_*`, and all arbitrary parent credentials.
const SAFE_KET_ENV_KEYS: &[&str] = &[
    UNSAFE_UNSANDBOXED_ENV,
    "KET_TSC_CMD",
    "KET_PYTHON_CMD",
    "KET_DERIVED_TOOLS",
    "KET_TRUST_PROJECT_RUNNERS",
    "KET_CI_DIAGNOSTICS",
    "KET_PROFILE_STARTUP",
    "KET_PROFILE_WORKSPACE",
    "KET_OFFLINE",
    "KET_WORKER_IDLE_TIMEOUT_SECS",
    "KET_WORKSPACE_CACHE_BUDGET_BYTES",
    "KET_WORKSPACE_CACHE_MODE",
];

static GENESIS_STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct GenesisStagingDir {
    path: PathBuf,
}

impl GenesisStagingDir {
    fn create(ket_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(ket_dir).map_err(|e| format!("{}: {e}", ket_dir.display()))?;
        let seq = GENESIS_STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = ket_dir.join(format!(".staging-genesis-{pid}-{seq}"));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&path);
        created.map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for GenesisStagingDir {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

static GENESIS_WORKER_EXE: OnceLock<PathBuf> = OnceLock::new();
static GENESIS_UNSAFE_UNSANDBOXED: AtomicBool = AtomicBool::new(false);

/// Opt this long-lived host process into short-lived child genesis materialization.
pub fn use_genesis_worker_process() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Resolve current executable: {e}"))?;
    let _ = GENESIS_WORKER_EXE.set(exe);
    Ok(())
}

/// Propagate CLI `--unsafe-unsandboxed-witnesses` to the genesis worker when enabled.
pub fn set_genesis_worker_unsafe_unsandboxed(enabled: bool) {
    GENESIS_UNSAFE_UNSANDBOXED.store(enabled, Ordering::Relaxed);
}

pub(crate) fn active_worker_exe() -> Option<PathBuf> {
    if std::env::var_os(GENESIS_IN_PROCESS_ENV).as_deref() == Some(OsStr::new("1")) {
        return None;
    }
    GENESIS_WORKER_EXE.get().cloned()
}

pub(crate) fn active_unsafe_unsandboxed() -> bool {
    GENESIS_UNSAFE_UNSANDBOXED.load(Ordering::Relaxed) || unsafe_unsandboxed_env_enabled()
}

/// Return `true` when `.ket/checkpoints/genesis.json` and `.ket/checkpoints/genesis.pack`
/// are already published as regular files.
pub fn genesis_already_published(store_root: &Path) -> bool {
    let checkpoints = store_root.join(".ket").join("checkpoints");
    is_regular_non_symlink(&checkpoints.join("genesis.json"))
        && is_regular_non_symlink(&checkpoints.join("genesis.pack"))
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.is_symlink())
}

fn is_stale_genesis_temp_name(name: &str) -> bool {
    name.starts_with(".tmp")
        || name.starts_with(".ket-kgraph-tmp-")
        || name.starts_with(".ket-pack-tmp-")
        || name.starts_with(".ket-sseg-tmp-")
}

fn sweep_temp_files_in_dir(dir: &Path) {
    if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_stale_genesis_temp_name(&name) {
            continue;
        }
        let path = entry.path();
        if is_regular_non_symlink(&path) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Remove stale staging directories, orphaned temp files, and (when `remove_unpublished_pack`
/// is set and `genesis.json` does not exist) an orphaned `genesis.pack` under `.ket/`.
///
/// Callers must hold [`WorkspaceLock`] so active writers are never disturbed.
pub fn sweep_stale_genesis_artifacts(ket_dir: &Path, remove_unpublished_pack: bool) {
    sweep_stale_staging_dirs(ket_dir);
    sweep_stale_staging_dirs(&ket_dir.join("objects"));
    sweep_stale_staging_dirs(&ket_dir.join("chunks"));

    if let Ok(entries) = fs::read_dir(ket_dir) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.starts_with(".staging-genesis-") {
                continue;
            }
            let path = entry.path();
            if fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.is_dir() && !meta.is_symlink())
            {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }

    for dir in [
        ket_dir.to_path_buf(),
        ket_dir.join("checkpoints"),
        ket_dir.join("graph"),
        ket_dir.join("objects").join("packs"),
        ket_dir.join("search"),
    ] {
        sweep_temp_files_in_dir(&dir);
    }

    if remove_unpublished_pack {
        let checkpoints = ket_dir.join("checkpoints");
        let manifest = checkpoints.join("genesis.json");
        let pack = checkpoints.join("genesis.pack");
        if !manifest.exists() && is_regular_non_symlink(&pack) {
            let _ = fs::remove_file(&pack);
        }
    }
}

/// Construct the scrubbed, credential-free environment allowlist for a genesis worker child.
pub fn scrubbed_genesis_env(unsafe_unsandboxed_witnesses: bool) -> Vec<(OsString, OsString)> {
    let mut env_pairs: Vec<(OsString, OsString)> = Vec::new();
    for key in SAFE_OS_ENV_KEYS
        .iter()
        .chain(SAFE_KET_ENV_KEYS.iter())
        .chain(ket_core::INGEST_BUDGET_ENV_KEYS.iter())
    {
        if let Some(val) = std::env::var_os(key) {
            env_pairs.push((OsString::from(key), val));
        }
    }
    if unsafe_unsandboxed_witnesses
        && !env_pairs
            .iter()
            .any(|(k, _)| k == OsStr::new(UNSAFE_UNSANDBOXED_ENV))
    {
        env_pairs.push((
            OsString::from(UNSAFE_UNSANDBOXED_ENV),
            OsString::from("1"),
        ));
    }
    env_pairs.push((OsString::from(GENESIS_LIFELINE_ENV), OsString::from("1")));
    #[cfg(target_os = "linux")]
    {
        let budget = ket_core::IngestBudgetConfig::from_env();
        let defaults: Option<(&str, &str)> = match budget.profile {
            ket_core::IngestHostProfile::Budget8Gib => Some(("4", "1048576")),
            ket_core::IngestHostProfile::Standard16Gib => Some(("8", "4194304")),
            ket_core::IngestHostProfile::Workstation32PlusGib => None,
        };
        if let Some((arena_max, threshold)) = defaults {
            for (key, default_val) in [
                ("MALLOC_ARENA_MAX", arena_max),
                ("MALLOC_MMAP_THRESHOLD_", threshold),
                ("MALLOC_TRIM_THRESHOLD_", threshold),
            ] {
                let val = std::env::var_os(key).unwrap_or_else(|| OsString::from(default_val));
                env_pairs.push((OsString::from(key), val));
            }
        } else {
            let arena_max = std::env::var_os("MALLOC_ARENA_MAX")
                .unwrap_or_else(|| OsString::from("12"));
            env_pairs.push((OsString::from("MALLOC_ARENA_MAX"), arena_max));
            for key in ["MALLOC_MMAP_THRESHOLD_", "MALLOC_TRIM_THRESHOLD_"] {
                if let Some(val) = std::env::var_os(key) {
                    env_pairs.push((OsString::from(key), val));
                }
            }
        }
    }
    env_pairs
}

/// Ensure the genesis checkpoint and companion file-backed indexes are published on disk
/// using a short-lived child process before a long-lived host opens the workspace.
///
/// Returns `Ok(true)` if a child worker ran, or `Ok(false)` if genesis was already published
/// or deferred to in-process authentication (when `.ket/config.json` pins external plugins
/// requiring `KET_HOME` trust-anchor verification).
pub fn ensure_genesis_in_child_if_needed(
    worker_exe: &Path,
    source_dir: &Path,
    store_root: &Path,
    key_home: Option<&Path>,
    unsafe_unsandboxed_witnesses: bool,
    cancel: Option<&AtomicBool>,
) -> Result<bool, String> {
    if genesis_already_published(store_root) {
        return Ok(false);
    }

    let ket_dir = store_root.join(".ket");
    if ket_dir.join("transaction.json").exists() {
        let lock = WorkspaceLock::acquire(&ket_dir)?;
        Transaction::recover_with_key_home(store_root, key_home)?;
        drop(lock);
        if genesis_already_published(store_root) {
            return Ok(false);
        }
    }

    let config_path = ket_dir.join("config.json");
    if let Some(raw) = read_optional_bytes(&config_path)? {
        let cfg: PersistedKetConfig =
            schema::decode(&raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
        cfg.validate_version()?;
        if !cfg.external_plugins.is_empty() {
            return Ok(false);
        }
    }

    let t_child = Instant::now();
    let args = vec![
        OsString::from("genesis-worker"),
        OsString::from("--"),
        source_dir.as_os_str().to_os_string(),
        store_root.as_os_str().to_os_string(),
    ];
    let env_pairs = scrubbed_genesis_env(unsafe_unsandboxed_witnesses);
    let mut child = spawn_managed_child(worker_exe, &args, &env_pairs, MAX_WORKER_STDERR_BYTES)
        .map_err(|e| format!("Spawn genesis worker {}: {e}", worker_exe.display()))?;
    let output = child.wait_with_cancel(cancel)?;
    ket_core::startup_profile_span("workspace.genesis_child_total", t_child, "");

    if !output.success {
        let stderr = output.stderr.trim();
        let code_desc = output
            .exit_code
            .map_or_else(|| "terminated by signal".to_string(), |c| format!("exit code {c}"));
        if stderr.is_empty() {
            return Err(format!("Genesis worker failed ({code_desc})"));
        }
        return Err(format!("Genesis worker failed ({code_desc}): {stderr}"));
    }

    if !genesis_already_published(store_root) {
        return Err(
            "Genesis worker exited successfully without publishing .ket/checkpoints/genesis.json"
                .into(),
        );
    }

    Ok(true)
}

struct RetireWorkersGuard<'a> {
    registry: &'a LanguageRegistry,
}

impl Drop for RetireWorkersGuard<'_> {
    fn drop(&mut self) {
        let _ = self.registry.retire_idle_workers();
    }
}

fn spawn_parent_lifeline_monitor() -> Arc<AtomicBool> {
    let cancelled = Arc::new(AtomicBool::new(false));
    if std::env::var_os(GENESIS_LIFELINE_ENV).as_deref() != Some(OsStr::new("1")) {
        return cancelled;
    }
    let flag = Arc::clone(&cancelled);
    let _ = std::thread::Builder::new()
        .name("ket-genesis-lifeline".into())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 64];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        flag.store(true, Ordering::Relaxed);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    cancelled
}

fn acquire_genesis_lock(
    ket_dir: &Path,
    cancelled: &AtomicBool,
) -> Result<WorkspaceLock, String> {
    let start = Instant::now();
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err("Genesis worker cancelled while waiting for workspace lock".into());
        }
        if let Some(lock) = WorkspaceLock::try_acquire(ket_dir)? {
            return Ok(lock);
        }
        if start.elapsed() >= CONCURRENT_GENESIS_LOCK_TIMEOUT {
            return Err(format!(
                "Workspace busy: timed out after {CONCURRENT_GENESIS_LOCK_TIMEOUT:?} waiting for genesis lock in {}",
                ket_dir.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Execute isolated fresh genesis ingestion, checkpointing, and companion index generation.
///
/// Acquires `.ket/lock`, rechecks whether a concurrent initializer already published genesis
/// (avoiding duplicate ingestion), sweeps stale temporary artifacts, writes `.kpack`/blobs,
/// `.kgraph`, `genesis.pack`, `witness-index.bin`, and v3 search index before atomically
/// committing `genesis.json` as the single publication point, and retires all language
/// workers prior to exit.
pub fn run_genesis_worker(source_dir: &Path, store_root: &Path) -> Result<(), String> {
    run_genesis_worker_inner(source_dir, store_root, false)
}

/// Dedicated subprocess variant of [`run_genesis_worker`] that skips transient heap drops on exit.
///
/// After atomic publication, worker retirement, and lock release, leaks the transient in-memory
/// graph and staged checkpoint so the OS reclaims the worker address space in `O(1)` on exit.
pub fn run_genesis_worker_for_exit(source_dir: &Path, store_root: &Path) -> Result<(), String> {
    run_genesis_worker_inner(source_dir, store_root, true)
}

/// Output of unified streaming genesis publication shared by both standalone in-process
/// loading and isolated `ket genesis-worker` execution.
pub(crate) struct PublishedGenesis {
    pub(crate) checkpoint: crate::object_store::FrontierCheckpoint,
    pub(crate) graph: Option<ket_core::SemanticGraph>,
}

fn cleanup_aborted_fresh_genesis(
    store_root: &Path,
    created_pack_path: Option<&Path>,
    created_pack_id: Option<&str>,
) {
    let ket_dir = store_root.join(".ket");
    if genesis_already_published(store_root) {
        sweep_stale_genesis_artifacts(&ket_dir, false);
        return;
    }
    if let Some(pack_path) = created_pack_path {
        if is_regular_non_symlink(pack_path) {
            let _ = fs::remove_file(pack_path);
        }
    }
    if let Some(pack_id) = created_pack_id {
        let graph_dir = ket_dir.join("graph");
        if let Ok(entries) = fs::read_dir(&graph_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name
                    .to_str()
                    .is_some_and(|n| n.contains(pack_id) && n.ends_with(".kgraph"))
                {
                    let p = entry.path();
                    if is_regular_non_symlink(&p) {
                        let _ = fs::remove_file(p);
                    }
                }
            }
        }
    }
    let witness_path = ket_dir.join("witness-index.bin");
    if is_regular_non_symlink(&witness_path) {
        let _ = fs::remove_file(&witness_path);
    }
    let search_dir = ket_dir.join("search");
    if fs::symlink_metadata(&search_dir).is_ok_and(|meta| meta.is_dir()) {
        for entry in fs::read_dir(&search_dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if (name == "index.v1.bin" || super::search_index_v3::is_search_segment_filename(name))
                && is_regular_non_symlink(&entry.path())
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    sweep_stale_genesis_artifacts(&ket_dir, true);
}

/// Unified bounded streaming fresh genesis ingestion and atomic publication pipeline.
///
/// Used identically by standalone in-process initialization and isolated `ket genesis-worker`
/// processes so standalone and shared hosting always produce byte-identical graph state,
/// Merkle roots, checkpoints, search indexes, and witness indexes while staying within
/// configured ingestion memory and temporary-space budgets.
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_streaming_genesis_locked(
    source_dir: &Path,
    store_root: &Path,
    registry: &LanguageRegistry,
    object_store: &ContentObjectStore,
    search_index: &SearchIndexCache,
    return_graph: bool,
    strict_companions: bool,
    skip_transient_drops_on_exit: bool,
    cancel: Option<&AtomicBool>,
) -> Result<PublishedGenesis, String> {
    let ket_dir = store_root.join(".ket");
    let budget = ket_core::IngestBudgetConfig::from_env();
    if fs::symlink_metadata(ket_dir.join("search")).is_ok_and(|meta| meta.is_symlink()) {
        return Err("Refusing to publish genesis through a symlinked search directory".into());
    }
    let staging = GenesisStagingDir::create(&ket_dir)?;

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err("Genesis cancelled before ingestion".into());
    }

    let t_ingest = Instant::now();
    let codecs = StorageCodecRegistry::default();
    let staged_ingest = match registry.ingest_polyglot_to_spool(
        source_dir,
        staging.path(),
        Some(object_store.chunk_store()),
        &codecs,
        &budget,
        cancel,
    ) {
        Ok(res) => res,
        Err(e) => {
            drop(staging);
            cleanup_aborted_fresh_genesis(store_root, None, None);
            return Err(e);
        }
    };
    let _ = registry.retire_idle_workers();
    let total_nodes = staged_ingest.total_node_count();
    ket_core::startup_profile_span(
        "workspace.genesis_ingest",
        t_ingest,
        &format!(
            "files={} assets={} nodes={} spool_bytes={}",
            staged_ingest.summary.files_ingested,
            staged_ingest.summary.assets_ingested,
            total_nodes,
            staged_ingest.spool.compressed_bytes_on_disk()
        ),
    );

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        drop(staged_ingest);
        drop(staging);
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err("Genesis cancelled after ingestion".into());
    }

    let use_streaming_spool_pack = staged_ingest.fallback_graph.is_none()
        && !staged_ingest.spool.has_secret_or_confidential()
        && total_nodes >= budget.spool_node_threshold
        && total_nodes > 0;

    if use_streaming_spool_pack {
        let mut staged_ingest = staged_ingest;
        let t_persist_all = Instant::now();
        let pack_stage = match object_store.stage_genesis_from_spool_locked(
            &mut staged_ingest.spool,
            &staged_ingest.links,
            budget.max_workers,
            cancel,
        ) {
            Ok(stage) => stage,
            Err(e) => {
                drop(staged_ingest);
                drop(staging);
                cleanup_aborted_fresh_genesis(store_root, None, None);
                return Err(e);
            }
        };
        drop(staged_ingest);

        let created_pack_path = pack_stage.pack_path.clone();
        let created_pack_id = pack_stage.pack_id.clone();

        let abort_cleanup = |err: String| {
            cleanup_aborted_fresh_genesis(
                store_root,
                Some(created_pack_path.as_path()),
                Some(created_pack_id.as_str()),
            );
            Err(err)
        };

        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            drop(staging);
            return abort_cleanup("Genesis cancelled after pack creation".into());
        }

        let t_kgraph = Instant::now();
        let backed_graph = match crate::graph_store::build_and_open_streaming_file_backed_graph(
            store_root,
            &pack_stage.pack_path,
            &pack_stage.pack_id,
            &pack_stage.merkle_root_hex,
            budget.max_workers,
            cancel,
        ) {
            Ok(graph) => graph.with_project_root(source_dir).with_store_root(store_root),
            Err(e) => {
                drop(staging);
                return abort_cleanup(e);
            }
        };
        ket_core::startup_profile_span("workspace.genesis_kgraph", t_kgraph, "");

        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            drop(staging);
            return abort_cleanup("Genesis cancelled after kgraph build".into());
        }

        let mut pack_stage = pack_stage;
        let t_search = Instant::now();
        let search_res = search_index.prewarm_from_kpack_streaming_strict(
            &pack_stage.pack_path,
            &pack_stage.pack_id,
            &pack_stage.merkle_root_hex,
            &backed_graph,
            &pack_stage.doc_order,
            staging.path(),
            &budget,
            cancel,
        );
        ket_core::startup_profile_span("workspace.genesis_search_index", t_search, "");
        pack_stage.doc_order = Vec::new();
        if let Err(e) = search_res {
            if strict_companions || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                drop(staging);
                return abort_cleanup(e);
            }
        }

        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            drop(staging);
            return abort_cleanup("Genesis cancelled after search index build".into());
        }

        let t_wit = Instant::now();
        let wit_res = witness_index::build_and_persist_genesis_streaming_strict(
            store_root,
            registry,
            &backed_graph,
            &pack_stage.pack_path,
            &pack_stage.pack_id,
            budget.max_workers,
            cancel,
        );
        ket_core::startup_profile_span("workspace.genesis_witness_index", t_wit, "");
        if let Err(e) = wit_res {
            if strict_companions || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                drop(staging);
                return abort_cleanup(e);
            }
        }

        drop(staging);
        ket_core::startup_profile_span("workspace.genesis_streaming_persist", t_persist_all, "");

        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return abort_cleanup("Genesis cancelled before atomic publication".into());
        }

        let staged_cp =
            pack_stage.into_staged_checkpoint(return_graph.then_some(backed_graph));
        if let Err(e) = object_store.commit_genesis_manifest_locked(&staged_cp) {
            return abort_cleanup(e);
        }

        if return_graph {
            if let Some(ref g) = staged_cp.backed_graph {
                search_index.attach_indexed_graph(g);
            }
        }

        return Ok(PublishedGenesis {
            checkpoint: staged_cp.checkpoint,
            graph: staged_cp.backed_graph,
        });
    }

    let mut graph = match staged_ingest.into_materialized_graph(source_dir, cancel) {
        Ok(g) => g.with_store_root(store_root),
        Err(e) => {
            drop(staging);
            cleanup_aborted_fresh_genesis(store_root, None, None);
            return Err(e);
        }
    };
    drop(staging);

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err("Genesis cancelled before checkpoint staging".into());
    }

    let t_persist_all = Instant::now();
    let t_cp = Instant::now();
    let staged = match object_store.stage_genesis_checkpoint_locked(
        &graph,
        return_graph,
        strict_companions,
    ) {
        Ok(s) => s,
        Err(e) => {
            cleanup_aborted_fresh_genesis(store_root, None, None);
            return Err(e);
        }
    };
    ket_core::startup_profile_span("workspace.genesis_checkpoint", t_cp, "");

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err("Genesis cancelled after checkpoint staging".into());
    }

    let t_search = Instant::now();
    let search_res = search_index.prewarm_to_disk_strict(&graph, skip_transient_drops_on_exit);
    ket_core::startup_profile_span("workspace.genesis_search_index", t_search, "");
    if let Err(e) = search_res {
        if strict_companions {
            cleanup_aborted_fresh_genesis(store_root, None, None);
            return Err(e);
        }
    }

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err("Genesis cancelled after search index build".into());
    }

    let t_wit = Instant::now();
    let wit_res = witness_index::build_and_persist_genesis_strict(store_root, registry, &graph);
    ket_core::startup_profile_span("workspace.genesis_witness_index", t_wit, "");
    if let Err(e) = wit_res {
        if strict_companions {
            cleanup_aborted_fresh_genesis(store_root, None, None);
            return Err(e);
        }
    }
    ket_core::startup_profile_span("workspace.genesis_sequential_persist", t_persist_all, "");

    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err("Genesis cancelled before atomic publication".into());
    }

    if let Err(e) = object_store.commit_genesis_manifest_locked(&staged) {
        cleanup_aborted_fresh_genesis(store_root, None, None);
        return Err(e);
    }

    let final_graph = if return_graph {
        let g = if let Some(backed) = staged.backed_graph {
            let _ = std::thread::Builder::new()
                .name("ket-genesis-reclaim".into())
                .spawn(move || drop(graph));
            backed
                .with_project_root(source_dir)
                .with_store_root(store_root)
        } else {
            graph.clear_lazy_indexes();
            graph
        };
        search_index.attach_indexed_graph(&g);
        Some(g)
    } else {
        if skip_transient_drops_on_exit {
            std::mem::forget(graph);
            std::mem::forget(staged.backed_graph);
        }
        None
    };

    Ok(PublishedGenesis {
        checkpoint: staged.checkpoint,
        graph: final_graph,
    })
}

fn run_genesis_worker_inner(
    source_dir: &Path,
    store_root: &Path,
    skip_transient_drops_on_exit: bool,
) -> Result<(), String> {
    let cancelled = spawn_parent_lifeline_monitor();
    let ket_dir = store_root.join(".ket");
    let lock = acquire_genesis_lock(&ket_dir, &cancelled)?;

    let genesis_json_exists = is_regular_non_symlink(&ket_dir.join("checkpoints/genesis.json"));
    sweep_stale_genesis_artifacts(&ket_dir, !genesis_json_exists);

    let object_store = ContentObjectStore::open(store_root)?;
    if object_store.load_checkpoint_meta("genesis")?.is_some()
        && is_regular_non_symlink(&ket_dir.join("checkpoints/genesis.pack"))
    {
        return Ok(());
    }

    let mut registry = create_default_language_registry();
    let config_path = ket_dir.join("config.json");
    if let Some(raw) = read_optional_bytes(&config_path)? {
        let cfg: PersistedKetConfig =
            schema::decode(&raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
        cfg.validate_version()?;
        if let Some(ref id) = cfg.key_id {
            if !identity::is_valid_key_id(id) {
                return Err("Invalid keyId in .ket/config.json".into());
            }
        }
        if !cfg.external_plugins.is_empty() {
            return Err(
                "Genesis worker refuses unauthenticated external plugin pins without trust key"
                    .into(),
            );
        }
        registry.formatters.clone_from(&cfg.formatters);
        registry.set_opaque_paths(&cfg.superposition.opaque_paths);
    }

    let portable_plugins_path = source_dir.join(crate::plugins::FILE);
    if portable_plugins_path.is_file() {
        let bytes = fs::read(&portable_plugins_path).map_err(|e| e.to_string())?;
        let mut portable = crate::plugins::Contract::decode(&bytes)?.registry(false)?;
        portable.inherit_settings(&registry);
        registry = portable;
    }

    let retire_guard = RetireWorkersGuard {
        registry: &registry,
    };

    let cache_budgets = ket_core::WorkspaceCacheBudgets::from_env();
    let search_index = SearchIndexCache::new(Some(ket_dir.join("search")));
    search_index.set_budgets(cache_budgets);
    object_store.set_pack_catalog_budget_bytes(cache_budgets.pack_catalog_bytes);

    let published = publish_streaming_genesis_locked(
        source_dir,
        store_root,
        &registry,
        &object_store,
        &search_index,
        false,
        true,
        skip_transient_drops_on_exit,
        Some(&cancelled),
    )?;

    drop(retire_guard);
    drop(lock);
    if skip_transient_drops_on_exit {
        std::mem::forget(published);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn scrubbed_env_allowlists_bootstrap_and_strips_all_credentials() {
        let env_pairs = scrubbed_genesis_env(true);
        let keys: BTreeSet<String> = env_pairs
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for forbidden in [
            "KET_HOME",
            "KET_DAEMON_TOKEN",
            "KET_WEBHOOK_SECRET",
            "KET_REMOTE_TOKEN",
            "KET_REMOTE_CERT",
            "KET_REMOTE_KEY",
            "KET_REMOTE_CERT_CHAIN",
            "KET_OIDC_TOKEN",
            "KET_SERVER_ADMIN_TOKEN",
            "KET_SERVER_ADMIN_TOKEN_FILE",
            "KET_SIGNING_KEY",
            "KET_ENCRYPTION_KEY",
            "KET_RUNNER_TOKEN",
            "KET_RELEASE_SIGNING_TOKEN",
            "KET_SECURITY_WEBHOOK_SECRET",
        ] {
            assert!(
                !keys.contains(forbidden),
                "genesis worker env must never inherit secret variable {forbidden}"
            );
        }
        assert!(keys.contains(UNSAFE_UNSANDBOXED_ENV));
        assert!(keys.contains(GENESIS_LIFELINE_ENV));
        for key in &keys {
            assert!(
                !key.starts_with("KET_PLUGIN_TOKEN_"),
                "genesis worker env must never inherit plugin token {key}"
            );
        }
    }

    #[test]
    fn sweep_stale_genesis_artifacts_cleans_temps_and_preserves_symlinks_and_published_files() {
        let dir = tempfile::tempdir().unwrap();
        let ket_dir = dir.path().join(".ket");
        let checkpoints = ket_dir.join("checkpoints");
        let graph = ket_dir.join("graph");
        let packs = ket_dir.join("objects/packs");
        let search = ket_dir.join("search");
        for d in [&checkpoints, &graph, &packs, &search] {
            fs::create_dir_all(d).unwrap();
        }

        let staging = ket_dir.join(".staging-objects-crashed");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("partial"), b"partial").unwrap();

        let tmp_checkpoint = checkpoints.join(".tmpabcdef");
        let tmp_kgraph = graph.join(".ket-kgraph-tmp-123");
        let tmp_pack = packs.join(".ket-pack-tmp-456");
        let tmp_search_seg = search.join(".ket-sseg-tmp-789");
        let orphan_pack = checkpoints.join("genesis.pack");
        for f in [
            &tmp_checkpoint,
            &tmp_kgraph,
            &tmp_pack,
            &tmp_search_seg,
            &orphan_pack,
        ] {
            fs::write(f, b"stale").unwrap();
        }

        let outside = dir.path().join("outside-keep");
        fs::write(&outside, b"keep-me").unwrap();
        #[cfg(unix)]
        let symlink_tmp = {
            let link = checkpoints.join(".tmp-symlink");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            link
        };

        sweep_stale_genesis_artifacts(&ket_dir, true);

        assert!(!staging.exists());
        assert!(!tmp_checkpoint.exists());
        assert!(!tmp_kgraph.exists());
        assert!(!tmp_pack.exists());
        assert!(!tmp_search_seg.exists());
        assert!(!orphan_pack.exists());
        assert_eq!(fs::read(&outside).unwrap(), b"keep-me");
        #[cfg(unix)]
        assert!(fs::symlink_metadata(&symlink_tmp).is_ok());

        fs::write(checkpoints.join("genesis.json"), b"{}").unwrap();
        fs::write(checkpoints.join("genesis.pack"), b"{}").unwrap();
        sweep_stale_genesis_artifacts(&ket_dir, true);
        assert!(checkpoints.join("genesis.json").is_file());
        assert!(checkpoints.join("genesis.pack").is_file());
    }

    #[test]
    fn interrupted_companion_write_aborts_without_publishing_genesis_and_recovers_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("repo");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.path_buf_join("calc.py"),
            "def add(a, b):\n    return a + b\n",
        )
        .unwrap();

        let blocking_search_index = src.join(".ket/search/index.v1.bin");
        fs::create_dir_all(&blocking_search_index).unwrap();

        let err = run_genesis_worker(&src, &src).unwrap_err();
        assert!(!err.is_empty());
        assert!(
            !genesis_already_published(&src),
            "genesis.json must never be published when search index write fails"
        );
        assert!(
            !src.join(".ket/checkpoints/genesis.pack").exists(),
            "orphaned genesis.pack must be removed on failed publication"
        );

        fs::remove_dir_all(&blocking_search_index).unwrap();
        run_genesis_worker(&src, &src).unwrap();
        assert!(genesis_already_published(&src));
        assert!(src.join(".ket/search/index.v1.bin").is_file());
    }

    trait PathJoinExt {
        fn path_buf_join(&self, rel: &str) -> PathBuf;
    }

    impl PathJoinExt for Path {
        fn path_buf_join(&self, rel: &str) -> PathBuf {
            self.join(rel)
        }
    }
}
