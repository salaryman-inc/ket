//! Local dependency installations are never part of a signed graph or a witness sandbox.
use super::{KetWorkspaceServer, VerificationResult, VerificationTimings, WorkspaceLock};
use ket_core::{NodeKind, SemanticGraph};
use ket_lang::SandboxPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

const CHANGED: &str =
    "deps_changed: Dependency manifest changed; run ket deps sync or enable deps.autoUpdateOnCheck";
const fn timeout() -> u64 {
    180
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyConfig {
    #[serde(default)]
    commands: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    auto_update_on_check: bool,
    #[serde(default = "timeout")]
    timeout_seconds: u64,
}

impl DependencyConfig {
    /// Configured per-ecosystem installer commands.
    pub const fn commands(&self) -> &BTreeMap<String, Vec<String>> {
        &self.commands
    }

    /// Whether checks automatically run dependency updates when manifests drift.
    pub const fn auto_update_on_check(&self) -> bool {
        self.auto_update_on_check
    }

    /// Configured dependency installer timeout in seconds.
    pub const fn timeout_seconds(&self) -> u64 {
        self.timeout_seconds
    }
}

/// Strictly non-mutating snapshot of persisted `.ket/deps-state.json` and installed caches.
#[derive(Debug, Clone, Default)]
pub(super) struct DepsPersistedSnapshot {
    pub(super) installations: BTreeMap<String, String>,
    pub(super) last_synced: BTreeMap<String, String>,
}

/// Inspect `.ket/deps-state.json` strictly read-only without creating locks or directories,
/// rejecting symlinks/reparse points/FIFOs and enforcing a hard byte cap.
pub(super) fn read_deps_state_readonly(ket_dir: &Path) -> Result<DepsPersistedSnapshot, String> {
    use std::io::Read as _;
    const MAX_DEPS_STATE_BYTES: u64 = 2 * 1024 * 1024;
    let state_path = ket_dir.join("deps-state.json");
    let deps_dir = ket_dir.join("deps");
    if let Ok(meta) = fs::symlink_metadata(&deps_dir) {
        if ket_lang::filesystem::is_meta_link_or_reparse(&meta) || !meta.is_dir() {
            return Err("Unsafe dependency state symlink or non-directory at .ket/deps".into());
        }
    }
    let (file, meta) =
        match ket_lang::filesystem::open_regular_file_nonblocking_nofollow(&state_path) {
            Ok(pair) => pair,
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::NotFound => {
                return Ok(DepsPersistedSnapshot::default());
            }
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::ContainmentViolation => {
                return Err(format!("Unsafe dependency state symlink or non-regular file: {err}"));
            }
            Err(err) if err.kind == ket_lang::MaterializationErrorKind::PermissionDenied => {
                return Err(format!("Permission denied reading deps-state.json: {err}"));
            }
            Err(err) => return Err(err.to_string()),
        };
    if meta.len() > MAX_DEPS_STATE_BYTES {
        return Err(format!(
            "Size limit exceeded reading deps-state.json (max {MAX_DEPS_STATE_BYTES} B)"
        ));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_DEPS_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_DEPS_STATE_BYTES {
        return Err(format!(
            "Size limit exceeded reading deps-state.json (max {MAX_DEPS_STATE_BYTES} B)"
        ));
    }
    let parsed: State = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid deps-state.json: {e}"))?;
    Ok(DepsPersistedSnapshot {
        installations: parsed.installations,
        last_synced: parsed.last_synced,
    })
}

/// Check whether `hash` has a valid non-symlink installation directory under `.ket/deps/`.
pub(super) fn is_dep_hash_installed(
    ket_dir: &Path,
    snapshot: &DepsPersistedSnapshot,
    hash: &str,
) -> bool {
    let Some(name) = snapshot.installations.get(hash) else {
        return false;
    };
    if !name.starts_with(&format!("{hash}-"))
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return false;
    }
    let dir = ket_dir.join("deps").join(name);
    dir.is_dir() && !dir.is_symlink()
}

type Fingerprints = BTreeMap<String, String>;

pub(super) fn ecosystem(path: &str) -> Option<&'static str> {
    match path.rsplit('/').next()? {
        "package.json"
        | "package-lock.json"
        | "pnpm-lock.yaml"
        | "bun.lock"
        | "yarn.lock"
        | "bun.lockb"
        | "npm-shrinkwrap.json" => Some("npm"),
        "Cargo.toml" | "Cargo.lock" => Some("cargo"),
        "pyproject.toml" | "uv.lock" | "poetry.lock" => Some("python"),
        name if name.starts_with("requirements")
            && Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")) =>
        {
            Some("python")
        }
        _ => None,
    }
}

/// Use the graph's asset index, including proposed edits, never a walk of the live checkout.
/// Blob pointers already authenticate large lockfiles by content, independent of storage codec.
pub fn fingerprints(graph: &SemanticGraph) -> Fingerprints {
    let mut files = BTreeMap::new();
    for node in graph.get_nodes_by_module("__assets__") {
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        if node.kind == NodeKind::Asset {
            if let Some(key) = ecosystem(path) {
                files.insert((key, path), node);
            }
        }
    }
    let mut hashes = BTreeMap::new();
    for ((key, path), node) in files {
        let h = hashes.entry(key).or_insert_with(Sha384::new);
        h.update((path.len() as u64).to_be_bytes());
        h.update(path);
        if let Some(blob) = &node.blob_ref {
            h.update([1]);
            h.update(&blob.sha512);
        } else {
            h.update([0]);
            h.update((node.body.len() as u64).to_be_bytes());
            h.update(&node.body);
        }
    }
    hashes
        .into_iter()
        .map(|(k, h)| (k.to_owned(), hex::encode(h.finalize())))
        .collect()
}

/// A networked installer must not see the checkout, the key store, unrelated sources or
/// decrypted graph contents. Cargo needs target paths for workspace discovery, not their code.
fn project_inputs(graph: &SemanticGraph, key: &str, dir: &Path) -> Result<(), String> {
    let store = graph.store_root().map(ket_lang::ChunkStore::open_readonly);
    let codecs = ket_lang::StorageCodecRegistry::default();
    for node in graph.nodes.values() {
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        if node.kind == NodeKind::Asset && ecosystem(path) == Some(key) {
            if node.is_confidential() {
                return Err("deps_changed: cannot stage a confidential manifest".into());
            }
            ket_lang::write_asset_with_store(dir, node, store.as_ref(), &codecs)?;
        } else if key == "cargo" && node.language == "rs" && node.file_path.is_some() {
            ket_lang::write_output_file(dir, path, [])?;
        }
    }
    let manifest = dir.join("Cargo.toml");
    if key == "cargo" && manifest.is_file() {
        let mut text = fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
        if !text
            .lines()
            .any(|line| line.trim_start().starts_with("[workspace"))
        {
            text.push_str("\n[workspace]\n");
            fs::write(manifest, text).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    installations: BTreeMap<String, String>,
    last_synced: Fingerprints,
}

#[derive(Debug)]
pub(super) struct Dependencies {
    dir: PathBuf,
    genesis: SemanticGraph,
    host: OnceLock<Fingerprints>,
    pub(super) config: Option<DependencyConfig>,
    pub(super) signed: bool,
    pub(super) cert_grants: BTreeMap<String, bool>,
}

impl Clone for Dependencies {
    fn clone(&self) -> Self {
        let host = OnceLock::new();
        if let Some(existing) = self.host.get() {
            let _ = host.set(existing.clone());
        }
        Self {
            dir: self.dir.clone(),
            genesis: self.genesis.clone(),
            host,
            config: self.config.clone(),
            signed: self.signed,
            cert_grants: self.cert_grants.clone(),
        }
    }
}

impl Dependencies {
    pub(super) fn new(dir: &Path, genesis: &SemanticGraph) -> Self {
        Self {
            dir: dir.to_owned(),
            genesis: genesis.clone(),
            host: OnceLock::new(),
            config: None,
            signed: true,
            cert_grants: BTreeMap::new(),
        }
    }

    pub(super) fn host_fingerprints(&self) -> &Fingerprints {
        self.host.get_or_init(|| fingerprints(&self.genesis))
    }

    pub(super) fn has_dependencies(&self, graph: &SemanticGraph) -> bool {
        !self.wanted(graph).is_empty()
    }

    pub(super) fn wanted(&self, graph: &SemanticGraph) -> Fingerprints {
        let mut wanted = fingerprints(graph);
        for key in self.host_fingerprints().keys() {
            wanted
                .entry(key.clone())
                .or_insert_with(|| hex::encode(Sha384::digest(format!("empty:{key}"))));
        }
        wanted
    }

    fn state(&self) -> Result<State, String> {
        let path = self.dir.join("deps-state.json");
        if path.is_symlink() || self.dir.join("deps").is_symlink() {
            return Err("Unsafe dependency state symlink".into());
        }
        match fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("Invalid deps-state.json: {e}"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn installed(&self, state: &State, hash: &str) -> Option<PathBuf> {
        let name = state.installations.get(hash)?;
        if !name.starts_with(&format!("{hash}-"))
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let dir = self.dir.join("deps").join(name);
        (dir.is_dir() && !dir.is_symlink()).then_some(dir)
    }

    fn missing<'a>(&self, state: &State, wanted: &'a Fingerprints) -> Vec<&'a str> {
        let host = self.host_fingerprints();
        wanted
            .iter()
            .filter(|(k, h)| host.get(*k) != Some(*h) && self.installed(state, h).is_none())
            .map(|(k, _)| k.as_str())
            .collect()
    }

    fn sync(
        &self,
        graph: &SemanticGraph,
        wanted: &Fingerprints,
        explicit: bool,
        authorized: bool,
    ) -> Result<State, String> {
        if !authorized {
            return Err(format!("{CHANGED} (allowNewNetworkEffect required)"));
        }
        let cfg = self
            .config
            .as_ref()
            .filter(|c| explicit || c.auto_update_on_check)
            .ok_or(CHANGED)?;
        if !self.signed {
            return Err(format!(
                "{CHANGED} (signed ket_check depsSignature required)"
            ));
        }
        if std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() != Some("1".as_ref()) {
            return Err(format!(
                "{CHANGED} (review project and set KET_TRUST_PROJECT_RUNNERS=1)"
            ));
        }
        if !(1..=3600).contains(&cfg.timeout_seconds) {
            return Err("deps.timeoutSeconds must be 1..=3600".into());
        }
        let cache = self.dir.join("deps");
        let _lock = WorkspaceLock::acquire(&cache)?;
        let mut state = self.state()?;
        let mut keys = self.missing(&state, wanted);
        if explicit && keys.is_empty() {
            keys.extend(
                wanted
                    .keys()
                    .filter(|key| cfg.commands.contains_key(*key))
                    .map(String::as_str),
            );
            if keys.is_empty() && !wanted.is_empty() {
                return Err(format!(
                    "{CHANGED} (configure deps.commands for this workspace)"
                ));
            }
        }
        let present = fingerprints(graph);
        for key in keys {
            let hash = &wanted[key];
            let staging = tempfile::Builder::new()
                .prefix(&format!("{hash}-"))
                .tempdir_in(&cache)
                .map_err(|e| e.to_string())?;
            if !present.contains_key(key) {
                let path = staging.keep();
                state.installations.insert(
                    hash.clone(),
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                );
                continue;
            }
            let (program, args) = cfg
                .commands
                .get(key)
                .and_then(|v| v.split_first())
                .filter(|(p, _)| !p.is_empty())
                .ok_or_else(|| format!("{CHANGED} (configure deps.commands.{key})"))?;
            project_inputs(graph, key, staging.path())?;
            let cwd = staging.path().canonicalize().map_err(|e| e.to_string())?;
            let mut policy = SandboxPolicy::for_timeout(Duration::from_secs(cfg.timeout_seconds))
                .with_allow_network(true)
                .with_unsafe_allow_unsandboxed(false)
                .with_extra_env("HOME", cwd.to_string_lossy())
                .with_extra_env("UV_CACHE_DIR", cwd.join(".uv-cache").to_string_lossy());
            if key == "cargo" {
                policy =
                    policy.with_extra_env("CARGO_HOME", cwd.join(".cargo-home").to_string_lossy());
            }
            let output = ket_lang::run_sandboxed_witness_with_policy(
                program,
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
                &cwd,
                &policy,
            )
            .map_err(|e| format!("deps_changed: {key} sync: {e}"))?;
            if output.timed_out {
                return Err(format!("deps_changed: {key} sync timed out"));
            }
            if !output.success {
                return Err(format!(
                    "deps_changed: {key} sync failed ({})",
                    output.status_desc
                ));
            }
            let name = staging
                .keep()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            state.installations.insert(hash.clone(), name);
        }
        state.last_synced.clone_from(wanted);
        crate::write_atomic(
            &self.dir.join("deps-state.json"),
            &serde_json::to_vec(&state).map_err(|e| e.to_string())?,
        )?;
        Ok(state)
    }

    pub(super) fn prepare(
        &self,
        base: &SemanticGraph,
        graph: &SemanticGraph,
        allowed: impl FnOnce() -> bool,
        policy: &mut SandboxPolicy,
    ) -> Result<SemanticGraph, String> {
        let wanted = self.wanted(graph);
        let changed = !std::ptr::eq(base, graph) && wanted != self.wanted(base);
        let mut candidate = graph.clone();
        if wanted.is_empty() && !changed {
            return Ok(candidate);
        }
        let mut state = self.state()?;
        let missing = !self.missing(&state, &wanted).is_empty();
        if (changed || missing) && !allowed() {
            return Err(format!("{CHANGED} (allowNewNetworkEffect required)"));
        }
        if missing {
            state = self.sync(graph, &wanted, false, true)?;
        }
        for (key, hash) in &wanted {
            if let Some(root) = self.installed(&state, hash) {
                let root = root.canonicalize().map_err(|e| e.to_string())?;
                if key == "cargo" {
                    let home = root.join(".cargo-home");
                    if home.is_symlink() {
                        return Err("Unsafe Cargo cache symlink".into());
                    }
                    if home.is_dir() {
                        *policy = policy
                            .clone()
                            .with_extra_env("CARGO_HOME", home.to_string_lossy())
                            .with_extra_read_paths([home]);
                    }
                }
                candidate = candidate.with_dependency_root(key, &root);
                policy.allow_network = false;
            }
        }
        if changed {
            policy.allow_network = false;
        }
        Ok(candidate)
    }
}

pub(super) fn diagnostic(errors: &[String]) -> Option<String> {
    errors
        .iter()
        .any(|e| e.starts_with("deps_changed:"))
        .then(|| "deps_changed".to_owned())
}

pub(super) fn failure(error: String) -> VerificationResult {
    VerificationResult {
        ok: false,
        type_errors: vec![error],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

impl KetWorkspaceServer {
    pub(super) fn deps_for_patches(
        &self,
        certs: &BTreeMap<String, (ket_crypto::ShortLivedCert, String)>,
    ) -> Dependencies {
        let mut deps = self.deps.clone();
        for (id, (cert, _)) in certs {
            let granted = self
                .cert_policy(cert.clone())
                .policy
                .allow_new_network_effect;
            deps.cert_grants.insert(id.clone(), granted);
        }
        deps
    }

    pub(super) fn signed_dependency_check(&mut self, actor: &str, args: &Value) -> bool {
        let Some(signature) = args["depsSignature"].as_str() else {
            return false;
        };
        let Ok((key, effective)) = self.resolve_actor_authority(actor, &args["cert"]) else {
            return false;
        };
        if !effective.policy.allow_new_network_effect {
            return false;
        }
        let mut target = args.clone();
        for field in ["depsSignature", "nonce", "timestamp"] {
            target.as_object_mut().unwrap().remove(field);
        }
        matches!(
            self.prepare_or_verify_rpc_action(
                "ket_check_deps",
                actor,
                &key,
                &target,
                args,
                Some(signature)
            ),
            Ok(None)
        )
    }

    pub(super) fn local_deps_allowed(&self, actor: Option<&str>) -> bool {
        self.local_deps_allowed_with_cert(actor, None)
    }

    pub(super) fn local_deps_allowed_with_cert(
        &self,
        actor: Option<&str>,
        cert: Option<&ket_crypto::ShortLivedCert>,
    ) -> bool {
        let cert_val = cert.map_or(Value::Null, |c| json!(c));
        self.local_signer()
            .ok()
            .filter(|key| actor.is_none_or(|id| id == key.actor_id))
            .and_then(|key| self.resolve_actor_authority(&key.actor_id, &cert_val).ok())
            .is_some_and(|(_, p)| p.policy.allow_new_network_effect)
    }

    /// Capture an immutable, revision-consistent snapshot for dependency inspection/sync
    /// under a brief `.ket/lock`, releasing the lock before slow working-copy ingestion or
    /// package-manager installation runs.
    pub fn prepare_dependencies_snapshot(&mut self) -> Result<DependenciesSnapshot, String> {
        let _lock = if self.read_only {
            None
        } else {
            Some(self.lock_current()?)
        };
        Ok(DependenciesSnapshot {
            registry: std::sync::Arc::clone(&self.registry),
            graph: self.repo.graph.clone(),
            store_root: self.store_root.clone(),
            deps: self.deps.clone(),
            local_deps_allowed: self.local_deps_allowed(None),
        })
    }

    /// Inspect the current Frontier and working copy (optionally installing dependencies)
    /// without holding `.ket/lock` across working-tree ingestion or package managers.
    pub fn dependencies_detached(
        &mut self,
        dir: &Path,
        sync: bool,
        frontier: bool,
    ) -> Result<Value, String> {
        let snapshot = self.prepare_dependencies_snapshot()?;
        snapshot.execute(dir, sync, frontier)
    }

    /// Inspect the current Frontier and working copy, optionally installing the selected snapshot.
    pub fn dependencies(&self, dir: &Path, sync: bool, frontier: bool) -> Result<Value, String> {
        DependenciesSnapshot {
            registry: std::sync::Arc::clone(&self.registry),
            graph: self.repo.graph.clone(),
            store_root: self.store_root.clone(),
            deps: self.deps.clone(),
            local_deps_allowed: self.local_deps_allowed(None),
        }
        .execute(dir, sync, frontier)
    }
}

/// Immutable, revision-consistent snapshot used to inspect or sync local dependencies
/// completely outside `.ket/lock` and workspace mutexes.
#[derive(Clone)]
pub struct DependenciesSnapshot {
    registry: std::sync::Arc<ket_lang::LanguageRegistry>,
    graph: SemanticGraph,
    store_root: PathBuf,
    deps: Dependencies,
    local_deps_allowed: bool,
}

impl std::fmt::Debug for DependenciesSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DependenciesSnapshot")
            .field("store_root", &self.store_root)
            .field("local_deps_allowed", &self.local_deps_allowed)
            .finish_non_exhaustive()
    }
}

impl DependenciesSnapshot {
    /// Run dependency inspection and optional installation without holding `.ket/lock`.
    pub fn execute(self, dir: &Path, sync: bool, frontier: bool) -> Result<Value, String> {
        let chunk_store = if sync {
            Some(ket_lang::ChunkStore::open(&self.store_root)?)
        } else {
            None
        };
        let working = self
            .registry
            .ingest_polyglot_repo_with_store(
                dir,
                chunk_store.as_ref(),
                &ket_lang::StorageCodecRegistry::default(),
            )?
            .graph
            .with_store_root(&self.store_root);
        let current = self.deps.wanted(&self.graph);
        let local = self.deps.wanted(&working);
        let (graph, wanted) = if frontier {
            (&self.graph, &current)
        } else {
            (&working, &local)
        };
        let previous = self.deps.state()?;
        let state = if sync {
            self.deps
                .sync(graph, wanted, true, self.local_deps_allowed)?
        } else {
            previous
        };
        let missing = self.deps.missing(&state, wanted);
        Ok(json!({
            "status": if missing.is_empty() { "synced" } else { "deps_changed" },
            "missing": missing,
            "frontier": current,
            "working": local,
            "frontierSynced": self.deps.missing(&state, &current).is_empty(),
            "lastSynced": state.last_synced,
        }))
    }
}
