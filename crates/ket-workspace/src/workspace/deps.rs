//! Local dependency installations are never part of a signed graph or a witness sandbox.

mod fingerprint;
mod leases;
mod state;

use super::{KetWorkspaceServer, VerificationResult, VerificationTimings, WorkspaceLock};
use ket_core::{NodeKind, SemanticGraph};
use ket_lang::SandboxPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::Duration,
};

pub use fingerprint::{
    fingerprints, host_abi, normalize_manifest_path, sanitize_for_persistence,
    ComputedEnvironmentFingerprint, DependencyConfig, DependencyInstallPolicy,
    FingerprintInputsSummary, FingerprintPlatformContext,
};
pub use leases::{
    active_dependency_environment_lease_count, dependency_coalescing_stats,
    DependencyCoalescingStats, GenerationLeaseGuard, GenerationLeaseRecord,
};
pub use state::{
    EnvironmentOrigin, EnvironmentRecord, LensDepsState, LensEcosystemBinding, ProvisioningFailure,
};

pub(super) use fingerprint::{
    compute_environment_fingerprints_from_files, ecosystem, readiness_graph_environment_fingerprints,
};
pub(super) use state::{
    canonical_lens_identity, is_dep_hash_installed, read_deps_state_readonly,
    DepsPersistedSnapshot,
};

use fingerprint::{
    compute_empty_ecosystem_fingerprint, compute_graph_environment_fingerprints,
    layout_config_ecosystem,
};
use leases::{
    acquire_generation_lease, active_leases_readonly, coalesce_install, is_generation_leased,
    reap_stale_leases,
};
use state::{
    failures_path, journal_dir, now_unix_secs, read_failures_readonly, runtime_dir, staging_dir,
    validate_install_dir, verify_published_generation_dir, State, SwitchJournalEntry,
    ENV_META_FILENAME,
};

const CHANGED: &str =
    "deps_changed: Dependency manifest changed; run ket deps sync or enable deps.autoUpdateOnCheck";

static STAGING_NONCE: AtomicU64 = AtomicU64::new(1);

type Fingerprints = BTreeMap<String, String>;

/// Summary of crash-recovery cleanup actions performed on `.ket/deps` and `.ket/deps-runtime`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashRecoveryReport {
    pub removed_staging_dirs: usize,
    pub rolled_back_journals: usize,
    pub reaped_leases: usize,
    pub removed_orphan_dirs: usize,
}

/// Summary of safe dependency generation pruning respecting active lenses and live leases.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneGenerationsReport {
    pub removed_generations: Vec<String>,
    pub retained_generations: Vec<String>,
    pub retained_by_lease: Vec<String>,
    pub recovery: CrashRecoveryReport,
}

/// Verification-ready candidate graph paired with active RAII leases for every mounted generation.
#[derive(Debug)]
pub(super) struct PreparedDependencyEnv {
    pub(super) graph: SemanticGraph,
    _leases: Vec<GenerationLeaseGuard>,
}

/// A networked installer must not see the checkout, the key store, unrelated sources or
/// decrypted graph contents. Cargo needs target paths for workspace discovery, not their code.
fn project_inputs(graph: &SemanticGraph, key: &str, dir: &Path) -> Result<(), String> {
    let store = graph.store_root().map(ket_lang::ChunkStore::open_readonly);
    let codecs = ket_lang::StorageCodecRegistry::default();
    for node in graph.nodes.values() {
        let path = node.file_path.as_deref().unwrap_or(&node.name);
        let is_primary = node.kind == NodeKind::Asset && ecosystem(path) == Some(key);
        let is_layout = node.kind == NodeKind::Asset && layout_config_ecosystem(path) == Some(key);
        if is_primary || is_layout {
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

fn write_state_atomic(ket_dir: &Path, state: &mut State) -> Result<(), String> {
    state.upgrade_legacy_schema_before_write(ket_dir);
    crate::write_atomic(
        &ket_dir.join("deps-state.json"),
        &serde_json::to_vec(state).map_err(|e| e.to_string())?,
    )
}

fn parse_staging_creator_pid(name: &str) -> Option<u32> {
    let (_, rest) = name.split_once("-p")?;
    let (pid_str, _) = rest.split_once('-')?;
    pid_str.parse::<u32>().ok()
}

fn recover_from_crash_locked(ket_dir: &Path, state: &State) -> CrashRecoveryReport {
    let mut report = CrashRecoveryReport::default();
    let now = now_unix_secs();
    report.reaped_leases = reap_stale_leases(ket_dir, now);

    let stage_root = staging_dir(ket_dir);
    if let Ok(rd) = fs::read_dir(&stage_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let owner_dead = parse_staging_creator_pid(&name_str)
                .is_none_or(|pid| !crate::remote::is_local_pid_alive(pid));
            if owner_dead && fs::remove_dir_all(&path).is_ok() {
                report.removed_staging_dirs += 1;
            }
        }
    }

    let live_leases = active_leases_readonly(ket_dir, now);
    let leased_dirs: BTreeSet<&str> = live_leases.iter().map(|l| l.dir_name.as_str()).collect();

    let j_root = journal_dir(ket_dir);
    if let Ok(rd) = fs::read_dir(&j_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let parsed = fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<SwitchJournalEntry>(&b).ok());
            let dead = parsed
                .as_ref()
                .is_none_or(|j| !crate::remote::is_local_pid_alive(j.pid));
            if dead {
                if let Some(ref j) = parsed {
                    let is_committed = state
                        .installations
                        .get(&j.target_fingerprint)
                        .is_some_and(|d| d == &j.target_dir_name)
                        || state.environments.contains_key(&j.target_generation);
                    if !is_committed
                        && !is_generation_leased(ket_dir, &j.target_generation, now)
                        && !leased_dirs.contains(j.target_dir_name.as_str())
                    {
                        let candidate = ket_dir.join("deps").join(&j.target_dir_name);
                        if candidate.is_dir() && !candidate.is_symlink() {
                            let _ = fs::remove_dir_all(&candidate);
                            report.removed_orphan_dirs += 1;
                        }
                    }
                }
                if fs::remove_file(&path).is_ok() {
                    report.rolled_back_journals += 1;
                }
            }
        }
    }

    let deps_root = ket_dir.join("deps");
    if let Ok(rd) = fs::read_dir(&deps_root) {
        let known_dirs: BTreeSet<&str> = state
            .installations
            .values()
            .map(String::as_str)
            .chain(state.environments.values().map(|e| e.dir_name.as_str()))
            .collect();
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !known_dirs.contains(name_str.as_ref())
                && !leased_dirs.contains(name_str.as_ref())
                && fs::remove_dir_all(&path).is_ok()
            {
                report.removed_orphan_dirs += 1;
            }
        }
    }

    report
}

#[allow(clippy::too_many_arguments)]
fn record_provisioning_failure(
    ket_dir: &Path,
    lens_id: &str,
    ecosystem_key: &str,
    desired_fingerprint: &str,
    stage: &str,
    raw_message: &str,
    rolled_back: bool,
    extra_secrets: &[String],
) {
    let rt = runtime_dir(ket_dir);
    if fs::create_dir_all(&rt).is_err() {
        return;
    }
    let mut failure_store = read_failures_readonly(ket_dir);
    failure_store
        .lenses
        .entry(lens_id.to_owned())
        .or_default()
        .insert(
            ecosystem_key.to_owned(),
            ProvisioningFailure {
                ecosystem: ecosystem_key.to_owned(),
                desired_fingerprint: desired_fingerprint.to_owned(),
                stage: stage.to_owned(),
                message: sanitize_for_persistence(raw_message, extra_secrets),
                rolled_back,
                occurred_at_unix: now_unix_secs(),
            },
        );
    if let Ok(bytes) = serde_json::to_vec(&failure_store) {
        let _ = crate::write_atomic(&failures_path(ket_dir), &bytes);
    }
}

fn clear_provisioning_failure(ket_dir: &Path, lens_id: &str, ecosystem_key: &str) {
    let path = failures_path(ket_dir);
    if !path.is_file() {
        return;
    }
    let mut state = read_failures_readonly(ket_dir);
    let mut changed = false;
    if let Some(map) = state.lenses.get_mut(lens_id) {
        if map.remove(ecosystem_key).is_some() {
            changed = true;
        }
        if map.is_empty() {
            state.lenses.remove(lens_id);
        }
    }
    if changed {
        if state.lenses.is_empty() {
            let _ = fs::remove_file(&path);
        } else if let Ok(bytes) = serde_json::to_vec(&state) {
            let _ = crate::write_atomic(&path, &bytes);
        }
    }
}

/// Remove a closed lens's durable dependency binding without deleting shared environments used by
/// other lenses or active generation leases.
pub(crate) fn unregister_lens_dependency_state(store_root: &Path, lens_dir: &Path) {
    let ket_dir = store_root.join(".ket");
    let state_path = ket_dir.join("deps-state.json");
    let (lens_id, _) = canonical_lens_identity(store_root, Some(lens_dir));
    if lens_id == "workspace" {
        return;
    }
    let f_path = failures_path(&ket_dir);
    if f_path.is_file() {
        let mut f_state = read_failures_readonly(&ket_dir);
        if f_state.lenses.remove(&lens_id).is_some() {
            if f_state.lenses.is_empty() {
                let _ = fs::remove_file(&f_path);
            } else if let Ok(bytes) = serde_json::to_vec(&f_state) {
                let _ = crate::write_atomic(&f_path, &bytes);
            }
        }
    }
    if !state_path.is_file() {
        return;
    }
    let Ok(_lock) = WorkspaceLock::acquire(&runtime_dir(&ket_dir)) else {
        return;
    };
    let Ok(bytes) = fs::read(&state_path) else {
        return;
    };
    let Ok(mut state) = serde_json::from_slice::<State>(&bytes) else {
        return;
    };
    if state.lenses.remove(&lens_id).is_some() {
        if let Ok(encoded) = serde_json::to_vec(&state) {
            let _ = crate::write_atomic(&state_path, &encoded);
        }
    }
}

#[derive(Debug)]
pub(super) struct Dependencies {
    dir: PathBuf,
    source_root: PathBuf,
    genesis: SemanticGraph,
    host: OnceLock<Fingerprints>,
    pub(super) config: Option<DependencyConfig>,
    pub(super) signed: bool,
    pub(super) cert_grants: BTreeMap<String, bool>,
    pub(super) lens_dir: Option<PathBuf>,
    pub(super) trust_scope_override: Option<String>,
    pub(super) offline: bool,
    pub(super) extra_secrets: Vec<String>,
    pub(super) platform: FingerprintPlatformContext,
}

impl Clone for Dependencies {
    fn clone(&self) -> Self {
        let host = OnceLock::new();
        if let Some(existing) = self.host.get() {
            let _ = host.set(existing.clone());
        }
        Self {
            dir: self.dir.clone(),
            source_root: self.source_root.clone(),
            genesis: self.genesis.clone(),
            host,
            config: self.config.clone(),
            signed: self.signed,
            cert_grants: self.cert_grants.clone(),
            lens_dir: self.lens_dir.clone(),
            trust_scope_override: self.trust_scope_override.clone(),
            offline: self.offline,
            extra_secrets: self.extra_secrets.clone(),
            platform: self.platform.clone(),
        }
    }
}

impl Dependencies {
    pub(super) fn new(dir: &Path, genesis: &SemanticGraph) -> Self {
        let source_root = dir.parent().unwrap_or(dir).to_owned();
        Self {
            dir: dir.to_owned(),
            source_root,
            genesis: genesis.clone(),
            host: OnceLock::new(),
            config: None,
            signed: true,
            cert_grants: BTreeMap::new(),
            lens_dir: None,
            trust_scope_override: None,
            offline: false,
            extra_secrets: Vec::new(),
            platform: FingerprintPlatformContext::host(),
        }
    }

    pub(super) fn with_source_root(mut self, source_root: PathBuf) -> Self {
        self.source_root = source_root;
        self
    }

    pub(super) fn with_lens_dir(mut self, lens_dir: Option<PathBuf>) -> Self {
        self.lens_dir = lens_dir;
        self
    }

    pub(super) fn with_trust_scope(mut self, trust_scope: Option<String>) -> Self {
        self.trust_scope_override = trust_scope;
        self.host = OnceLock::new();
        self
    }

    pub(super) fn with_extra_secrets(mut self, secrets: Vec<String>) -> Self {
        self.extra_secrets = secrets;
        self
    }

    pub(super) const fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub(super) fn reset_host_cache(&mut self) {
        self.host = OnceLock::new();
    }

    fn effective_offline(&self) -> bool {
        self.offline
            || self.config.as_ref().is_some_and(|c| c.policy.offline)
            || std::env::var_os("KET_OFFLINE").as_deref() == Some("1".as_ref())
    }

    fn allow_host_fallback(&self) -> bool {
        self.config.as_ref().is_none_or(|c| {
            c.policy.allow_host_fallback && !c.policy.require_verified_install
        })
    }

    fn computed_for_graph(
        &self,
        graph: &SemanticGraph,
    ) -> BTreeMap<String, ComputedEnvironmentFingerprint> {
        compute_graph_environment_fingerprints(
            graph,
            self.config.as_ref(),
            &self.platform,
            self.trust_scope_override.as_deref(),
            &self.extra_secrets,
            self.effective_offline(),
        )
    }

    pub(super) fn host_fingerprints(&self) -> &Fingerprints {
        self.host.get_or_init(|| {
            self.computed_for_graph(&self.genesis)
                .into_iter()
                .map(|(k, c)| (k, c.env_fingerprint))
                .collect()
        })
    }

    pub(super) fn has_dependencies(&self, graph: &SemanticGraph) -> bool {
        !self.wanted(graph).is_empty()
    }

    pub(super) fn wanted_detailed(
        &self,
        graph: &SemanticGraph,
    ) -> BTreeMap<String, ComputedEnvironmentFingerprint> {
        let mut computed = self.computed_for_graph(graph);
        let offline = self.effective_offline();
        for key in self.host_fingerprints().keys() {
            computed.entry(key.clone()).or_insert_with(|| {
                compute_empty_ecosystem_fingerprint(
                    key,
                    self.config.as_ref(),
                    &self.platform,
                    self.trust_scope_override.as_deref(),
                    &self.extra_secrets,
                    offline,
                )
            });
        }
        computed
    }

    pub(super) fn wanted(&self, graph: &SemanticGraph) -> Fingerprints {
        self.wanted_detailed(graph)
            .into_iter()
            .map(|(k, c)| (k, c.env_fingerprint))
            .collect()
    }

    fn lens_identity(&self, override_dir: Option<&Path>) -> (String, String) {
        let target = override_dir.or(self.lens_dir.as_deref());
        let anchor = self.dir.parent().unwrap_or(&self.source_root);
        canonical_lens_identity(anchor, target)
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

    fn installed(&self, state: &State, hash: &str) -> Option<(PathBuf, String, String)> {
        verify_published_generation_dir(
            &self.dir,
            state.schema_version,
            &state.installations,
            &state.fingerprint_to_generation,
            &state.environments,
            &state.legacy_installations,
            hash,
        )
    }

    fn is_host_fallback_allowed_for(&self, state: &State, eco: &str, hash: &str) -> bool {
        self.allow_host_fallback()
            && self.host_fingerprints().get(eco).map(String::as_str) == Some(hash)
            && self.installed(state, hash).is_none()
    }

    fn missing<'a>(&self, state: &State, wanted: &'a Fingerprints) -> Vec<&'a str> {
        wanted
            .iter()
            .filter(|(k, h)| {
                self.installed(state, h).is_none() && !self.is_host_fallback_allowed_for(state, k, h)
            })
            .map(|(k, _)| k.as_str())
            .collect()
    }

    fn acquire_state_lock(&self) -> Result<WorkspaceLock, String> {
        let rt = runtime_dir(&self.dir);
        fs::create_dir_all(&rt).map_err(|e| format!("Create {}: {e}", rt.display()))?;
        WorkspaceLock::acquire(&rt)
    }

    fn publish_single_ecosystem(
        &self,
        graph: &SemanticGraph,
        key: &str,
        computed: &ComputedEnvironmentFingerprint,
        cfg: &DependencyConfig,
        lens_id: &str,
        lens_path: &str,
    ) -> Result<(EnvironmentRecord, bool), String> {
        let hash = &computed.env_fingerprint;
        let ket_dir = self.dir.clone();
        let dir_name_result = coalesce_install(&ket_dir, key, hash, || {
            {
                let _state_lock = self.acquire_state_lock()?;
                let existing_state = self.state()?;
                let _ = recover_from_crash_locked(&self.dir, &existing_state);
                if let Some((_, _, dir_name)) = self.installed(&existing_state, hash) {
                    return Ok(dir_name);
                }
            }

            let cache_dir = self.dir.join("deps");
            let stage_parent = staging_dir(&self.dir);
            fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&stage_parent).map_err(|e| e.to_string())?;

            let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let prefix = format!("{}-p{pid}-{nonce}-", &hash[..16.min(hash.len())]);
            let staging = tempfile::Builder::new()
                .prefix(&prefix)
                .tempdir_in(&stage_parent)
                .map_err(|e| e.to_string())?;

            if !computed.is_empty {
                let (program, args) = cfg
                    .commands
                    .get(key)
                    .and_then(|v| v.split_first())
                    .filter(|(p, _)| !p.is_empty())
                    .ok_or_else(|| format!("{CHANGED} (configure deps.commands.{key})"))?;
                if let Err(err) = project_inputs(graph, key, staging.path()) {
                    record_provisioning_failure(
                        &self.dir,
                        lens_id,
                        key,
                        hash,
                        "staging",
                        &err,
                        true,
                        &self.extra_secrets,
                    );
                    return Err(err);
                }
                let cwd = staging.path().canonicalize().map_err(|e| e.to_string())?;
                let mut policy = SandboxPolicy::for_timeout(Duration::from_secs(cfg.timeout_seconds))
                    .with_allow_network(true)
                    .with_unsafe_allow_unsandboxed(false)
                    .with_extra_env("HOME", cwd.to_string_lossy())
                    .with_extra_env("UV_CACHE_DIR", cwd.join(".uv-cache").to_string_lossy());
                if key == "cargo" {
                    policy = policy
                        .with_extra_env("CARGO_HOME", cwd.join(".cargo-home").to_string_lossy());
                }
                let output = match ket_lang::run_sandboxed_witness_with_policy(
                    program,
                    &args.iter().map(String::as_str).collect::<Vec<_>>(),
                    &cwd,
                    &policy,
                ) {
                    Ok(out) => out,
                    Err(e) => {
                        let msg = format!("deps_changed: {key} sync: {e}");
                        record_provisioning_failure(
                            &self.dir,
                            lens_id,
                            key,
                            hash,
                            "install",
                            &msg,
                            true,
                            &self.extra_secrets,
                        );
                        return Err(sanitize_for_persistence(&msg, &self.extra_secrets));
                    }
                };
                if output.timed_out {
                    let msg = format!("deps_changed: {key} sync timed out");
                    record_provisioning_failure(
                        &self.dir,
                        lens_id,
                        key,
                        hash,
                        "install",
                        &msg,
                        true,
                        &self.extra_secrets,
                    );
                    return Err(msg);
                }
                if !output.success {
                    let detail = sanitize_for_persistence(&output.stderr, &self.extra_secrets);
                    let msg = if detail.trim().is_empty() {
                        format!("deps_changed: {key} sync failed ({})", output.status_desc)
                    } else {
                        let short: String = detail.trim().chars().take(240).collect();
                        format!(
                            "deps_changed: {key} sync failed ({}): {short}",
                            output.status_desc
                        )
                    };
                    record_provisioning_failure(
                        &self.dir,
                        lens_id,
                        key,
                        hash,
                        "install",
                        &msg,
                        true,
                        &self.extra_secrets,
                    );
                    return Err(msg);
                }
            }

            let artifact_digest =
                match validate_install_dir(key, staging.path(), computed.is_empty) {
                    Ok(digest) => digest,
                    Err(err) => {
                        let msg = format!("deps_changed: {key} validation failed: {err}");
                        record_provisioning_failure(
                            &self.dir,
                            lens_id,
                            key,
                            hash,
                            "validation",
                            &msg,
                            true,
                            &self.extra_secrets,
                        );
                        return Err(msg);
                    }
                };

            let _state_lock = self.acquire_state_lock()?;
            let mut state = self.state()?;
            let _ = recover_from_crash_locked(&self.dir, &state);
            if let Some((_, _, existing_dir)) = self.installed(&state, hash) {
                return Ok(existing_dir);
            }

            let gen_id = state.allocate_generation_id();
            let dir_name = format!("{hash}-{gen_id}");
            let origin = if computed.is_empty {
                EnvironmentOrigin::EmptyVerified
            } else {
                EnvironmentOrigin::VerifiedImmutable
            };
            let record = EnvironmentRecord {
                generation_id: gen_id.clone(),
                env_fingerprint: hash.clone(),
                manifest_fingerprint: computed.manifest_fingerprint.clone(),
                ecosystem: key.to_owned(),
                dir_name: dir_name.clone(),
                origin,
                certified: true,
                validated: true,
                created_at_unix: now_unix_secs(),
                artifact_digest_sha384: artifact_digest,
                inputs: computed.inputs.clone(),
            };

            let meta_bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
            crate::write_atomic(&staging.path().join(ENV_META_FILENAME), &meta_bytes)?;

            let j_dir = journal_dir(&self.dir);
            fs::create_dir_all(&j_dir).map_err(|e| e.to_string())?;
            let j_path = j_dir.join(format!("{lens_id}-{key}.json"));
            let prev_binding = state
                .lenses
                .get(lens_id)
                .and_then(|l| l.ecosystems.get(key));
            let journal = SwitchJournalEntry {
                lens_id: lens_id.to_owned(),
                lens_path: lens_path.to_owned(),
                ecosystem: key.to_owned(),
                previous_fingerprint: prev_binding.and_then(|b| b.active_fingerprint.clone()),
                previous_generation: prev_binding.and_then(|b| b.active_generation.clone()),
                target_fingerprint: hash.clone(),
                target_generation: gen_id.clone(),
                target_dir_name: dir_name.clone(),
                pid,
                started_at_unix: now_unix_secs(),
            };
            crate::write_atomic(
                &j_path,
                &serde_json::to_vec(&journal).map_err(|e| e.to_string())?,
            )?;

            let final_dir = cache_dir.join(&dir_name);
            let staging_path = staging.keep();
            if let Err(err) = fs::rename(&staging_path, &final_dir) {
                let _ = fs::remove_dir_all(&staging_path);
                let _ = fs::remove_file(&j_path);
                let msg = format!("deps_changed: {key} atomic publish failed: {err}");
                record_provisioning_failure(
                    &self.dir,
                    lens_id,
                    key,
                    hash,
                    "publish",
                    &msg,
                    true,
                    &self.extra_secrets,
                );
                return Err(msg);
            }

            let published_meta_ok = fs::read(final_dir.join(ENV_META_FILENAME))
                .ok()
                .and_then(|b| serde_json::from_slice::<EnvironmentRecord>(&b).ok())
                .is_some_and(|r| {
                    r.validated
                        && r.certified
                        && r.env_fingerprint == *hash
                        && r.dir_name == dir_name
                        && !r.artifact_digest_sha384.is_empty()
                        && validate_install_dir(key, &final_dir, computed.is_empty)
                            .is_ok_and(|d| d == r.artifact_digest_sha384)
                });
            if !published_meta_ok {
                let _ = fs::remove_dir_all(&final_dir);
                let _ = fs::remove_file(&j_path);
                let msg = format!(
                    "deps_changed: {key} post-publish validation failed; rolled back switch"
                );
                record_provisioning_failure(
                    &self.dir,
                    lens_id,
                    key,
                    hash,
                    "switch",
                    &msg,
                    true,
                    &self.extra_secrets,
                );
                return Err(msg);
            }

            state.legacy_installations.remove(hash);
            state.installations.insert(hash.clone(), dir_name.clone());
            state
                .fingerprint_to_generation
                .insert(hash.clone(), gen_id.clone());
            state.environments.insert(gen_id, record);
            if let Err(err) = write_state_atomic(&self.dir, &mut state) {
                let _ = fs::remove_dir_all(&final_dir);
                let _ = fs::remove_file(&j_path);
                let msg = format!("deps_changed: {key} state commit failed: {err}");
                record_provisioning_failure(
                    &self.dir,
                    lens_id,
                    key,
                    hash,
                    "switch",
                    &msg,
                    true,
                    &self.extra_secrets,
                );
                return Err(msg);
            }
            let _ = fs::remove_file(&j_path);
            Ok(dir_name)
        });

        let dir_name = dir_name_result?;
        let state = self.state()?;
        let (_, verified_gen, verified_dir) =
            self.installed(&state, hash).ok_or_else(|| {
                format!(
                    "deps_changed: {key} published environment '{dir_name}' failed integrity verification"
                )
            })?;
        let record = state
            .environments
            .get(&verified_gen)
            .cloned()
            .unwrap_or_else(|| EnvironmentRecord {
                generation_id: verified_gen,
                env_fingerprint: hash.clone(),
                manifest_fingerprint: computed.manifest_fingerprint.clone(),
                ecosystem: key.to_owned(),
                dir_name: verified_dir,
                origin: if computed.is_empty {
                    EnvironmentOrigin::EmptyVerified
                } else {
                    EnvironmentOrigin::VerifiedImmutable
                },
                certified: true,
                validated: true,
                created_at_unix: now_unix_secs(),
                artifact_digest_sha384: String::new(),
                inputs: computed.inputs.clone(),
            });
        Ok((record, true))
    }

    fn update_lens_bindings_in_state(
        &self,
        state: &mut State,
        lens_id: &str,
        lens_path: &str,
        wanted: &BTreeMap<String, ComputedEnvironmentFingerprint>,
        only_if_changed: bool,
    ) -> bool {
        let now = now_unix_secs();
        let mut changed = false;
        let existing_ecos = state
            .lenses
            .get(lens_id)
            .map_or_default(|l| l.ecosystems.clone());

        let mut next_ecos = BTreeMap::new();
        for (eco, computed) in wanted {
            let hash = &computed.env_fingerprint;
            let prev = existing_ecos.get(eco);
            let (active_fp, active_gen, origin, certified, drifted) =
                if let Some((_, gen_id, _)) = self.installed(state, hash) {
                    let origin = state
                        .environments
                        .get(&gen_id)
                        .map_or(EnvironmentOrigin::VerifiedImmutable, |r| r.origin);
                    (Some(hash.clone()), Some(gen_id), origin, true, false)
                } else if self.is_host_fallback_allowed_for(state, eco, hash) {
                    (
                        Some(hash.clone()),
                        None,
                        EnvironmentOrigin::HostUnverified,
                        false,
                        false,
                    )
                } else {
                    let prev_active_fp = prev.and_then(|b| b.active_fingerprint.clone());
                    let prev_active_gen = prev.and_then(|b| b.active_generation.clone());
                    let prev_origin = prev.map_or(EnvironmentOrigin::Unprovisioned, |b| b.origin);
                    let prev_cert = prev.is_some_and(|b| b.certified);
                    (prev_active_fp, prev_active_gen, prev_origin, prev_cert, true)
                };

            let (prev_fp, prev_gen) = match prev {
                Some(old) if old.active_fingerprint != active_fp => (
                    old.active_fingerprint.clone(),
                    old.active_generation.clone(),
                ),
                Some(old) => (
                    old.previous_fingerprint.clone(),
                    old.previous_generation.clone(),
                ),
                None => (None, None),
            };

            let binding_differs = prev.is_none_or(|old| {
                old.desired_fingerprint != *hash
                    || old.active_fingerprint != active_fp
                    || old.active_generation != active_gen
                    || old.origin != origin
                    || old.certified != certified
                    || old.drifted != drifted
            });
            if binding_differs {
                changed = true;
            }
            let updated_at_unix = if binding_differs {
                now
            } else {
                prev.map_or(now, |old| old.updated_at_unix)
            };
            next_ecos.insert(
                eco.clone(),
                LensEcosystemBinding {
                    desired_fingerprint: hash.clone(),
                    active_fingerprint: active_fp,
                    active_generation: active_gen,
                    previous_fingerprint: prev_fp,
                    previous_generation: prev_gen,
                    origin,
                    certified,
                    drifted,
                    updated_at_unix,
                },
            );
        }

        if existing_ecos.len() != next_ecos.len()
            || !state.lenses.contains_key(lens_id)
            || state
                .lenses
                .get(lens_id)
                .is_some_and(|l| l.lens_path != lens_path)
        {
            changed = true;
        }

        if changed || !only_if_changed {
            state.lenses.insert(
                lens_id.to_owned(),
                LensDepsState {
                    lens_id: lens_id.to_owned(),
                    lens_path: lens_path.to_owned(),
                    ecosystems: next_ecos,
                    updated_at_unix: now,
                },
            );
        }
        changed
    }

    fn sync(
        &self,
        graph: &SemanticGraph,
        wanted_detailed: &BTreeMap<String, ComputedEnvironmentFingerprint>,
        explicit: bool,
        authorized: bool,
        update_lens: Option<(&str, &str)>,
        update_last_synced: bool,
    ) -> Result<State, String> {
        let wanted: Fingerprints = wanted_detailed
            .iter()
            .map(|(k, v)| (k.clone(), v.env_fingerprint.clone()))
            .collect();
        let (lens_id, lens_path) = update_lens.map_or_else(
            || self.lens_identity(None),
            |(id, p)| (id.to_owned(), p.to_owned()),
        );
        let initial_state = self.state()?;
        let missing_keys: Vec<String> = self
            .missing(&initial_state, &wanted)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();

        let uninstalled_keys: Vec<String> = wanted
            .keys()
            .filter(|k| self.installed(&initial_state, &wanted[*k]).is_none())
            .cloned()
            .collect();

        let keys_to_install: Vec<String> = if !missing_keys.is_empty() {
            missing_keys
        } else if explicit && !uninstalled_keys.is_empty() && !self.effective_offline() {
            let Some(cfg) = self.config.as_ref() else {
                return Err(CHANGED.into());
            };
            let configured: Vec<String> = uninstalled_keys
                .into_iter()
                .filter(|key| cfg.commands.contains_key(key))
                .collect();
            if !wanted.keys().any(|key| cfg.commands.contains_key(key)) {
                return Err(format!(
                    "{CHANGED} (configure deps.commands for this workspace)"
                ));
            }
            configured
        } else {
            Vec::new()
        };

        if keys_to_install.is_empty() {
            if explicit && !wanted.is_empty() && self.dir.join("deps-state.json").is_file() {
                let _state_lock = self.acquire_state_lock()?;
                let mut state = self.state()?;
                let mut changed = false;
                if update_last_synced {
                    for (k, h) in &wanted {
                        if state.last_synced.get(k) != Some(h) {
                            state.last_synced.insert(k.clone(), h.clone());
                            changed = true;
                        }
                    }
                }
                let lens_changed = self.update_lens_bindings_in_state(
                    &mut state,
                    &lens_id,
                    &lens_path,
                    wanted_detailed,
                    true,
                );
                if changed || lens_changed {
                    write_state_atomic(&self.dir, &mut state)?;
                }
                for key in wanted.keys() {
                    clear_provisioning_failure(&self.dir, &lens_id, key);
                }
                return Ok(state);
            }
            return Ok(initial_state);
        }

        if self.effective_offline() {
            let missing_uninstalled: Vec<&String> = keys_to_install
                .iter()
                .filter(|k| self.installed(&initial_state, &wanted[*k]).is_none())
                .collect();
            if !missing_uninstalled.is_empty() {
                let first = missing_uninstalled[0];
                let msg = format!(
                    "deps_changed: {first} sync blocked in offline mode (environment not cached)"
                );
                record_provisioning_failure(
                    &self.dir,
                    &lens_id,
                    first,
                    &wanted[first],
                    "offline",
                    &msg,
                    true,
                    &self.extra_secrets,
                );
                return Err(msg);
            }
        }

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

        for key in &keys_to_install {
            let computed = &wanted_detailed[key];
            if !explicit && self.installed(&initial_state, &computed.env_fingerprint).is_some() {
                continue;
            }
            self.publish_single_ecosystem(graph, key, computed, cfg, &lens_id, &lens_path)?;
        }

        let _state_lock = self.acquire_state_lock()?;
        let mut state = self.state()?;
        if update_last_synced {
            for (k, h) in &wanted {
                state.last_synced.insert(k.clone(), h.clone());
            }
        }
        if let Some((lid, lpath)) = update_lens {
            self.update_lens_bindings_in_state(&mut state, lid, lpath, wanted_detailed, false);
        } else {
            self.update_lens_bindings_in_state(
                &mut state,
                &lens_id,
                &lens_path,
                wanted_detailed,
                false,
            );
        }
        write_state_atomic(&self.dir, &mut state)?;
        for key in &keys_to_install {
            clear_provisioning_failure(&self.dir, &lens_id, key);
        }
        Ok(state)
    }

    pub(super) fn prepare(
        &self,
        base: &SemanticGraph,
        graph: &SemanticGraph,
        allowed: impl FnOnce() -> bool,
        policy: &mut SandboxPolicy,
    ) -> Result<PreparedDependencyEnv, String> {
        let wanted_detailed = self.wanted_detailed(graph);
        let wanted: Fingerprints = wanted_detailed
            .iter()
            .map(|(k, v)| (k.clone(), v.env_fingerprint.clone()))
            .collect();
        let changed = !std::ptr::eq(base, graph) && wanted != self.wanted(base);
        let mut candidate = graph.clone();
        if wanted.is_empty() && !changed {
            return Ok(PreparedDependencyEnv {
                graph: candidate,
                _leases: Vec::new(),
            });
        }
        let mut state = self.state()?;
        let missing = !self.missing(&state, &wanted).is_empty();
        if (changed || missing) && !allowed() {
            return Err(format!("{CHANGED} (allowNewNetworkEffect required)"));
        }
        let (lens_id, lens_path) = self.lens_identity(None);
        if missing {
            state = self.sync(
                graph,
                &wanted_detailed,
                false,
                true,
                Some((&lens_id, &lens_path)),
                true,
            )?;
        } else if self.dir.join("deps-state.json").is_file() {
            let needs_lens_update = wanted_detailed.iter().any(|(eco, computed)| {
                let installed = self.installed(&state, &computed.env_fingerprint).is_some();
                if !installed {
                    return false;
                }
                state
                    .lenses
                    .get(&lens_id)
                    .and_then(|l| l.ecosystems.get(eco))
                    .is_none_or(|b| {
                        b.desired_fingerprint != computed.env_fingerprint
                            || b.active_fingerprint.as_deref()
                                != Some(computed.env_fingerprint.as_str())
                    })
            });
            if needs_lens_update {
                if let Ok(_lock) = self.acquire_state_lock() {
                    if let Ok(mut locked_state) = self.state() {
                        if self.update_lens_bindings_in_state(
                            &mut locked_state,
                            &lens_id,
                            &lens_path,
                            &wanted_detailed,
                            true,
                        ) {
                            let _ = write_state_atomic(&self.dir, &mut locked_state);
                            state = locked_state;
                        }
                    }
                }
                for key in wanted.keys() {
                    clear_provisioning_failure(&self.dir, &lens_id, key);
                }
            }
        }

        let mut leases = Vec::new();
        for (key, hash) in &wanted {
            if let Some((root, gen_id, dir_name)) = self.installed(&state, hash) {
                let lease = acquire_generation_lease(
                    &self.dir,
                    &gen_id,
                    hash,
                    key,
                    &dir_name,
                    &lens_id,
                    "verification",
                    None,
                )?;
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
                leases.push(lease);
            }
        }
        if changed {
            policy.allow_network = false;
        }
        Ok(PreparedDependencyEnv {
            graph: candidate,
            _leases: leases,
        })
    }

    pub(super) fn recover(&self) -> Result<CrashRecoveryReport, String> {
        let _lock = self.acquire_state_lock()?;
        let state = self.state()?;
        Ok(recover_from_crash_locked(&self.dir, &state))
    }

    pub(super) fn prune_unused(&self) -> Result<PruneGenerationsReport, String> {
        let _lock = self.acquire_state_lock()?;
        let mut state = self.state()?;
        let recovery = recover_from_crash_locked(&self.dir, &state);
        let now = now_unix_secs();
        let live_leases = active_leases_readonly(&self.dir, now);

        let mut leased_gens: BTreeSet<String> = live_leases
            .iter()
            .map(|l| l.generation_id.clone())
            .collect();
        for gen_id in state.environments.keys() {
            if is_generation_leased(&self.dir, gen_id, now) {
                leased_gens.insert(gen_id.clone());
            }
        }

        let mut active_lens_gens: BTreeSet<String> = BTreeSet::new();
        for lens in state.lenses.values() {
            for binding in lens.ecosystems.values() {
                if let Some(ref gen_id) = binding.active_generation {
                    active_lens_gens.insert(gen_id.clone());
                }
            }
        }
        let mut last_synced_gens: BTreeSet<String> = BTreeSet::new();
        for fp in state.last_synced.values() {
            if let Some(gen_id) = state.generation_id_for_fingerprint(fp) {
                last_synced_gens.insert(gen_id);
            }
        }

        let mut removed_generations = Vec::new();
        let mut retained_generations = Vec::new();
        let mut retained_by_lease = Vec::new();
        let all_gen_ids: Vec<String> = state.environments.keys().cloned().collect();

        for gen_id in all_gen_ids {
            let is_leased = leased_gens.contains(&gen_id);
            let is_active = active_lens_gens.contains(&gen_id) || last_synced_gens.contains(&gen_id);
            if is_leased {
                retained_by_lease.push(gen_id.clone());
                retained_generations.push(gen_id);
                continue;
            }
            if is_active {
                retained_generations.push(gen_id);
                continue;
            }
            if let Some(rec) = state.environments.remove(&gen_id) {
                let dir = self.dir.join("deps").join(&rec.dir_name);
                if dir.is_dir() && !dir.is_symlink() {
                    let _ = fs::remove_dir_all(&dir);
                }
                if state.installations.get(&rec.env_fingerprint) == Some(&rec.dir_name) {
                    state.installations.remove(&rec.env_fingerprint);
                }
                if state.fingerprint_to_generation.get(&rec.env_fingerprint) == Some(&gen_id) {
                    state.fingerprint_to_generation.remove(&rec.env_fingerprint);
                }
                removed_generations.push(gen_id);
            }
        }

        if !removed_generations.is_empty() && self.dir.join("deps-state.json").is_file() {
            write_state_atomic(&self.dir, &mut state)?;
        }

        Ok(PruneGenerationsReport {
            removed_generations,
            retained_generations,
            retained_by_lease,
            recovery,
        })
    }

    pub(super) fn acquire_lease_for_lens(
        &self,
        ecosystem_key: &str,
        lens_dir: Option<&Path>,
        owner_tag: &str,
        ttl_secs: Option<u64>,
    ) -> Result<GenerationLeaseGuard, String> {
        let state = self.state()?;
        let (lens_id, _) = self.lens_identity(lens_dir);
        let gen_id = state
            .lenses
            .get(&lens_id)
            .and_then(|l| l.ecosystems.get(ecosystem_key))
            .and_then(|b| b.active_generation.clone())
            .or_else(|| {
                state
                    .last_synced
                    .get(ecosystem_key)
                    .and_then(|fp| state.generation_id_for_fingerprint(fp))
            })
            .ok_or_else(|| {
                format!(
                    "No active verified dependency generation for ecosystem '{ecosystem_key}' in lens '{lens_id}'"
                )
            })?;
        let rec = state.environments.get(&gen_id).ok_or_else(|| {
            format!("Dependency generation '{gen_id}' metadata not found for '{ecosystem_key}'")
        })?;
        let Some((_, verified_gen, verified_dir)) = self.installed(&state, &rec.env_fingerprint)
        else {
            return Err(format!(
                "Dependency generation '{gen_id}' at '{}' failed integrity verification",
                rec.dir_name
            ));
        };
        if verified_gen != rec.generation_id || verified_dir != rec.dir_name {
            return Err(format!(
                "Dependency generation '{gen_id}' does not match active verified generation '{verified_gen}'"
            ));
        }
        acquire_generation_lease(
            &self.dir,
            &rec.generation_id,
            &rec.env_fingerprint,
            ecosystem_key,
            &rec.dir_name,
            &lens_id,
            owner_tag,
            ttl_secs,
        )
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
    fn dep_extra_secrets(&self) -> Vec<String> {
        self.redaction_snapshot()
            .secret_values()
            .iter()
            .filter_map(|bytes| String::from_utf8(bytes.clone()).ok())
            .collect()
    }

    pub(super) fn deps_for_patches(
        &self,
        certs: &BTreeMap<String, (ket_crypto::ShortLivedCert, String)>,
    ) -> Dependencies {
        let mut deps = self
            .deps
            .clone()
            .with_source_root(self.source_dir.clone())
            .with_extra_secrets(self.dep_extra_secrets());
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
        let allowed = self.local_deps_allowed(None);
        self.prepare_dependencies_snapshot_with_authority(allowed, None, false)
    }

    /// Capture an immutable, revision-consistent snapshot for dependency inspection/sync with
    /// explicit caller authorization and optional trust-scope / offline overrides (used by the
    /// per-user service handler for full standalone parity).
    pub fn prepare_dependencies_snapshot_with_authority(
        &mut self,
        allow_network_effect: bool,
        trust_scope_override: Option<String>,
        offline: bool,
    ) -> Result<DependenciesSnapshot, String> {
        let _lock = if self.read_only {
            None
        } else {
            Some(self.lock_current()?)
        };
        let deps = self
            .deps
            .clone()
            .with_source_root(self.source_dir.clone())
            .with_trust_scope(trust_scope_override)
            .with_offline(offline)
            .with_extra_secrets(self.dep_extra_secrets());
        Ok(DependenciesSnapshot {
            registry: std::sync::Arc::clone(&self.registry),
            graph: self.repo.graph.clone(),
            store_root: self.store_root.clone(),
            deps,
            local_deps_allowed: allow_network_effect,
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
            deps: self
                .deps
                .clone()
                .with_source_root(self.source_dir.clone())
                .with_extra_secrets(self.dep_extra_secrets()),
            local_deps_allowed: self.local_deps_allowed(None),
        }
        .execute(dir, sync, frontier)
    }

    /// Run crash recovery on `.ket/deps` and `.ket/deps-runtime` (reaping dead staging dirs,
    /// unfinished switch journals, stale leases, and unreferenced orphan directories).
    pub fn recover_dependency_environments(&self) -> Result<CrashRecoveryReport, String> {
        self.deps
            .clone()
            .with_source_root(self.source_dir.clone())
            .recover()
    }

    /// Prune superseded, unreferenced dependency generations while keeping every generation
    /// referenced by an active lens, frontier sync, or live generation lease intact.
    pub fn prune_unused_dependency_environments(&self) -> Result<PruneGenerationsReport, String> {
        self.deps
            .clone()
            .with_source_root(self.source_dir.clone())
            .prune_unused()
    }

    /// Acquire a live RAII lease on the active verified dependency generation for `ecosystem` in
    /// `lens_dir`, protecting it from pruning and protecting the hosted workspace slot under
    /// `#407`/`#412`.
    pub fn acquire_dependency_generation_lease(
        &self,
        ecosystem_key: &str,
        lens_dir: Option<&Path>,
        owner_tag: &str,
        ttl_secs: Option<u64>,
    ) -> Result<GenerationLeaseGuard, String> {
        self.deps
            .clone()
            .with_source_root(self.source_dir.clone())
            .acquire_lease_for_lens(ecosystem_key, lens_dir, owner_tag, ttl_secs)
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
        let offline = self.deps.offline;
        self.execute_with_offline(dir, sync, frontier, offline)
    }

    /// Run dependency inspection and optional installation with an explicit offline override.
    pub fn execute_with_offline(
        self,
        dir: &Path,
        sync: bool,
        frontier: bool,
        offline: bool,
    ) -> Result<Value, String> {
        let deps = self
            .deps
            .with_lens_dir(Some(dir.to_path_buf()))
            .with_offline(offline);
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
        let current_detailed = deps.wanted_detailed(&self.graph);
        let local_detailed = deps.wanted_detailed(&working);
        let current: Fingerprints = current_detailed
            .iter()
            .map(|(k, v)| (k.clone(), v.env_fingerprint.clone()))
            .collect();
        let local: Fingerprints = local_detailed
            .iter()
            .map(|(k, v)| (k.clone(), v.env_fingerprint.clone()))
            .collect();
        let (lens_id, lens_path) = deps.lens_identity(Some(dir));
        let (graph, wanted_detailed, wanted) = if frontier {
            (&self.graph, &current_detailed, &current)
        } else {
            (&working, &local_detailed, &local)
        };
        let previous = deps.state()?;
        let state = if sync {
            let update_lens = if frontier && local != current {
                None
            } else {
                Some((lens_id.as_str(), lens_path.as_str()))
            };
            let synced_state = deps.sync(
                graph,
                wanted_detailed,
                true,
                self.local_deps_allowed,
                update_lens,
                true,
            )?;
            if !frontier && deps.missing(&synced_state, &local).is_empty() {
                if let Ok(_lock) = deps.acquire_state_lock() {
                    if let Ok(mut locked) = deps.state() {
                        if deps.update_lens_bindings_in_state(
                            &mut locked,
                            &lens_id,
                            &lens_path,
                            &local_detailed,
                            true,
                        ) {
                            let _ = write_state_atomic(&deps.dir, &mut locked);
                        }
                    }
                }
            }
            deps.state()?
        } else {
            previous
        };

        let missing = deps.missing(&state, wanted);
        let failures = read_failures_readonly(&deps.dir);
        let lens_failures = failures.lenses.get(&lens_id);
        let now = now_unix_secs();
        let live_leases = active_leases_readonly(&deps.dir, now);

        let mut all_certified = true;
        let mut host_fallback = false;
        let mut ecosystems_json = serde_json::Map::new();
        let mut lens_ecosystems_json = serde_json::Map::new();
        let mut drift = Vec::new();
        let mut provisioning_failures = Vec::new();

        for (eco, computed) in wanted_detailed {
            let desired = &computed.env_fingerprint;
            let installed = deps.installed(&state, desired);
            let stored_binding = state
                .lenses
                .get(&lens_id)
                .and_then(|l| l.ecosystems.get(eco));
            let last_error = lens_failures.and_then(|m| m.get(eco)).cloned();

            let (active_fp, active_gen, origin, certified, host_unverified, drifted, drift_reason) =
                if let Some((_, gen_id, _)) = &installed {
                    let origin = state
                        .environments
                        .get(gen_id)
                        .map_or(EnvironmentOrigin::VerifiedImmutable, |r| r.origin);
                    let binding_differs = stored_binding.is_some_and(|b| {
                        b.active_fingerprint.as_deref() != Some(desired.as_str())
                    });
                    (
                        Some(desired.clone()),
                        Some(gen_id.clone()),
                        origin,
                        true,
                        false,
                        false,
                        binding_differs.then_some("shared_environment_ready"),
                    )
                } else if deps.is_host_fallback_allowed_for(&state, eco, desired) {
                    all_certified = false;
                    host_fallback = true;
                    (
                        Some(desired.clone()),
                        None,
                        EnvironmentOrigin::HostUnverified,
                        false,
                        true,
                        false,
                        None,
                    )
                } else {
                    all_certified = false;
                    let raw_prev_active = stored_binding.and_then(|b| b.active_fingerprint.clone());
                    let raw_prev_gen = stored_binding.and_then(|b| b.active_generation.clone());
                    let prev_still_valid = raw_prev_active
                        .as_deref()
                        .is_some_and(|fp| deps.installed(&state, fp).is_some());
                    let (prev_active, prev_gen, prev_origin) = if prev_still_valid {
                        (
                            raw_prev_active.clone(),
                            raw_prev_gen,
                            stored_binding.map_or(EnvironmentOrigin::Unprovisioned, |b| b.origin),
                        )
                    } else {
                        (None, None, EnvironmentOrigin::Unprovisioned)
                    };
                    let had_invalid_entry = state.installations.contains_key(desired)
                        || (raw_prev_active.is_some() && !prev_still_valid);
                    let reason = if last_error.is_some() {
                        "provisioning_failed"
                    } else if had_invalid_entry {
                        "active_generation_invalid"
                    } else if prev_active.is_some() {
                        "active_differs_from_desired"
                    } else if current.get(eco) != local.get(eco) {
                        "manifest_changed"
                    } else {
                        "not_provisioned"
                    };
                    (
                        prev_active,
                        prev_gen,
                        prev_origin,
                        false,
                        false,
                        true,
                        Some(reason),
                    )
                };

            let active_lease_count = active_gen
                .as_ref()
                .map_or(0, |gid| live_leases.iter().filter(|l| l.generation_id == *gid).count());
            if drifted {
                drift.push(json!({
                    "ecosystem": eco,
                    "desired": desired,
                    "active": active_fp,
                    "activeGeneration": active_gen,
                    "reason": drift_reason.unwrap_or("drifted"),
                }));
            }
            if let Some(ref err) = last_error {
                provisioning_failures.push(json!(err));
            }
            let eco_entry = json!({
                "desired": desired,
                "active": active_fp,
                "activeGeneration": active_gen,
                "previousFingerprint": stored_binding.and_then(|b| b.previous_fingerprint.clone()),
                "previousGeneration": stored_binding.and_then(|b| b.previous_generation.clone()),
                "frontier": current.get(eco),
                "working": local.get(eco),
                "origin": origin,
                "certified": certified,
                "hostUnverified": host_unverified,
                "drifted": drifted,
                "activeLeaseCount": active_lease_count,
                "lastError": last_error,
                "inputs": computed.inputs,
            });
            ecosystems_json.insert(eco.clone(), eco_entry.clone());
            lens_ecosystems_json.insert(eco.clone(), eco_entry);
        }

        if wanted_detailed.is_empty() {
            all_certified = true;
        }

        Ok(json!({
            "status": if missing.is_empty() { "synced" } else { "deps_changed" },
            "missing": missing,
            "frontier": current,
            "working": local,
            "frontierSynced": deps.missing(&state, &current).is_empty(),
            "lastSynced": state.last_synced,
            "certified": all_certified,
            "hostCompatibilityFallback": host_fallback,
            "lens": {
                "lensId": lens_id,
                "lensPath": lens_path,
                "ecosystems": lens_ecosystems_json,
            },
            "ecosystems": ecosystems_json,
            "drift": drift,
            "provisioningFailures": provisioning_failures,
            "activeLeases": live_leases,
            "lenses": state.lenses,
            "environments": state.environments,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::SemanticNode;

    fn graph_with_assets(assets: &[(&str, &str)]) -> SemanticGraph {
        let nodes = assets.iter().enumerate().map(|(idx, (path, body))| SemanticNode {
            id: format!("asset-{idx}"),
            module: "__assets__".into(),
            kind: NodeKind::Asset,
            name: (*path).to_owned(),
            language: "asset".into(),
            file_path: Some((*path).into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: ket_core::Contract::default(),
            body: (*body).to_owned(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: false,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
        SemanticGraph::new(nodes)
    }

    #[test]
    fn fingerprint_keys_by_normalized_paths_layout_toolchain_platform_flags_policy_and_trust_scope() {
        let g1 = graph_with_assets(&[
            ("./package.json", r#"{"name":"demo","dependencies":{"a":"1.0.0"}}"#),
            ("package-lock.json", r#"{"lockfileVersion":3}"#),
        ]);
        let g_norm = graph_with_assets(&[
            ("package.json", r#"{"name":"demo","dependencies":{"a":"1.0.0"}}"#),
            ("./package-lock.json", r#"{"lockfileVersion":3}"#),
        ]);
        let platform_linux = FingerprintPlatformContext {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            abi: "gnu".to_owned(),
            provider_version_overrides: BTreeMap::from([("npm".to_owned(), "10.9.0".to_owned())]),
            toolchain_version_overrides: BTreeMap::from([("npm".to_owned(), "v24.0.0".to_owned())]),
        };

        let base =
            compute_graph_environment_fingerprints(&g1, None, &platform_linux, None, &[], false);
        let norm =
            compute_graph_environment_fingerprints(&g_norm, None, &platform_linux, None, &[], false);
        assert_eq!(base["npm"].env_fingerprint, norm["npm"].env_fingerprint);
        assert_eq!(base["npm"].env_fingerprint.len(), 96);

        let g_layout = graph_with_assets(&[
            ("package.json", r#"{"name":"demo","dependencies":{"a":"1.0.0"}}"#),
            ("package-lock.json", r#"{"lockfileVersion":3}"#),
            ("pnpm-workspace.yaml", "packages:\n  - packages/*\n"),
        ]);
        let layout_fp = compute_graph_environment_fingerprints(
            &g_layout,
            None,
            &platform_linux,
            None,
            &[],
            false,
        );
        assert_ne!(base["npm"].env_fingerprint, layout_fp["npm"].env_fingerprint);

        let mut platform_arm = platform_linux.clone();
        platform_arm.arch = "aarch64".to_owned();
        let arm_fp =
            compute_graph_environment_fingerprints(&g1, None, &platform_arm, None, &[], false);
        assert_ne!(base["npm"].env_fingerprint, arm_fp["npm"].env_fingerprint);

        let mut platform_musl = platform_linux.clone();
        platform_musl.abi = "musl".to_owned();
        let musl_fp =
            compute_graph_environment_fingerprints(&g1, None, &platform_musl, None, &[], false);
        assert_ne!(base["npm"].env_fingerprint, musl_fp["npm"].env_fingerprint);

        let mut platform_node22 = platform_linux.clone();
        platform_node22
            .toolchain_version_overrides
            .insert("npm".to_owned(), "v22.0.0".to_owned());
        let node22_fp = compute_graph_environment_fingerprints(
            &g1,
            None,
            &platform_node22,
            None,
            &[],
            false,
        );
        assert_ne!(base["npm"].env_fingerprint, node22_fp["npm"].env_fingerprint);

        let mut platform_npm11 = platform_linux.clone();
        platform_npm11
            .provider_version_overrides
            .insert("npm".to_owned(), "11.0.0".to_owned());
        let npm11_fp = compute_graph_environment_fingerprints(
            &g1,
            None,
            &platform_npm11,
            None,
            &[],
            false,
        );
        assert_ne!(base["npm"].env_fingerprint, npm11_fp["npm"].env_fingerprint);

        let mut cfg_flags: DependencyConfig = serde_json::from_value(json!({
            "flags": { "npm": ["--ignore-scripts", "--token=ghp_supersecret1234567890"] },
            "policy": { "frozenLockfile": true, "ignoreScripts": true },
            "trustScope": "tenant-alpha"
        }))
        .unwrap();
        let cfg_fp = compute_graph_environment_fingerprints(
            &g1,
            Some(&cfg_flags),
            &platform_linux,
            None,
            &[],
            false,
        );
        assert_ne!(base["npm"].env_fingerprint, cfg_fp["npm"].env_fingerprint);
        let serialized_inputs = serde_json::to_string(&cfg_fp["npm"].inputs).unwrap();
        assert!(!serialized_inputs.contains("ghp_supersecret1234567890"));

        cfg_flags.trust_scope = Some("tenant-beta".to_owned());
        let beta_fp = compute_graph_environment_fingerprints(
            &g1,
            Some(&cfg_flags),
            &platform_linux,
            None,
            &[],
            false,
        );
        assert_ne!(cfg_fp["npm"].env_fingerprint, beta_fp["npm"].env_fingerprint);
    }

    #[test]
    fn secret_bearing_npmrc_changes_fingerprint_without_persisting_raw_secret() {
        let secret = "npm_VerySecretRegistryToken9988776655";
        let g1 = graph_with_assets(&[
            ("package.json", r#"{"name":"demo"}"#),
            (".npmrc", &format!("//registry.example.com/:_authToken={secret}\n")),
        ]);
        let g2 = graph_with_assets(&[
            ("package.json", r#"{"name":"demo"}"#),
            (".npmrc", "//registry.example.com/:_authToken=npm_DifferentToken1122334455\n"),
        ]);
        let platform = FingerprintPlatformContext::host();
        let f1 = compute_graph_environment_fingerprints(&g1, None, &platform, None, &[], false);
        let f2 = compute_graph_environment_fingerprints(&g2, None, &platform, None, &[], false);
        assert_ne!(f1["npm"].env_fingerprint, f2["npm"].env_fingerprint);
        let dumped = serde_json::to_string(&f1["npm"].inputs).unwrap();
        assert!(!dumped.contains(secret));
        assert!(f1["npm"].has_secret_config);
    }

    #[test]
    fn sanitize_redacts_urls_tokens_and_extra_secrets() {
        let raw = "fetch https://alice:s3cr3tpass@pkg.internal/npm failed with Bearer eyJhbGciOiJIUzI1NiJ9 _authToken=abc1234567890 custom=TOPSECRET_VALUE";
        let clean = sanitize_for_persistence(raw, &["TOPSECRET_VALUE".to_owned()]);
        assert!(!clean.contains("s3cr3tpass"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("abc1234567890"));
        assert!(!clean.contains("TOPSECRET_VALUE"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn version_and_override_fields_are_sanitized_independently_of_identity_digest() {
        let g = graph_with_assets(&[("package.json", r#"{"name":"demo"}"#)]);
        let secret_a = "npm_OverrideSecretAlpha111111";
        let secret_b = "npm_OverrideSecretBeta222222";
        let extra = vec!["CUSTOM_SECRET_VAL".to_owned()];

        let cfg_a: DependencyConfig = serde_json::from_value(json!({
            "providers": { "npm": format!("custom-https://u:{secret_a}@reg.test") },
            "toolchainOverrides": { "npm": format!("v24.0.0 token={secret_a} CUSTOM_SECRET_VAL") }
        }))
        .unwrap();
        let cfg_b: DependencyConfig = serde_json::from_value(json!({
            "providers": { "npm": format!("custom-https://u:{secret_b}@reg.test") },
            "toolchainOverrides": { "npm": format!("v24.0.0 token={secret_b} CUSTOM_SECRET_VAL") }
        }))
        .unwrap();

        let mut plat_a = FingerprintPlatformContext::host();
        plat_a
            .provider_version_overrides
            .insert("npm".to_owned(), format!("10.9.0 Bearer {secret_a}"));
        let mut plat_b = FingerprintPlatformContext::host();
        plat_b
            .provider_version_overrides
            .insert("npm".to_owned(), format!("10.9.0 Bearer {secret_b}"));

        let res_a =
            compute_graph_environment_fingerprints(&g, Some(&cfg_a), &plat_a, None, &extra, false);
        let res_b =
            compute_graph_environment_fingerprints(&g, Some(&cfg_b), &plat_b, None, &extra, false);

        assert_ne!(res_a["npm"].env_fingerprint, res_b["npm"].env_fingerprint);
        let dumped_a = serde_json::to_string(&res_a["npm"].inputs).unwrap();
        let dumped_b = serde_json::to_string(&res_b["npm"].inputs).unwrap();
        assert!(!dumped_a.contains(secret_a));
        assert!(!dumped_a.contains("CUSTOM_SECRET_VAL"));
        assert!(!dumped_b.contains(secret_b));
        assert!(!dumped_b.contains("CUSTOM_SECRET_VAL"));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::literal_string_with_formatting_args)]
    fn tool_version_probe_detects_same_process_upgrade_and_isolates_env_cwd_time_and_output() {
        use std::ffi::OsStr;
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();
        let node_path = bin_dir.join("node");

        assert!(
            fingerprint::resolve_tool_executable("node", Some(OsStr::new("."))).is_none(),
            "relative PATH entries must never be resolved"
        );
        assert!(
            fingerprint::resolve_tool_executable("node", Some(OsStr::new("./bin"))).is_none(),
            "relative subdirs in PATH must never be resolved"
        );

        let write_script = |script: &str| {
            fs::write(&node_path, script).unwrap();
            fs::set_permissions(&node_path, fs::Permissions::from_mode(0o755)).unwrap();
        };

        write_script("#!/bin/sh\necho v20.1.0\n");
        let path_val = bin_dir.as_os_str();
        let v1 = fingerprint::probe_tool_version_cached_in_path("node", Some(path_val), false);
        assert_eq!(v1, "v20.1.0");

        write_script("#!/bin/sh\necho v22.9.0\n");
        let v2 = fingerprint::probe_tool_version_cached_in_path("node", Some(path_val), false);
        assert_eq!(
            v2, "v22.9.0",
            "same-process tool upgrade with identical byte length must invalidate cache"
        );

        let v2_offline =
            fingerprint::probe_tool_version_cached_in_path("node", Some(path_val), true);
        assert_eq!(v2_offline, "v22.9.0");

        std::env::set_var("NPM_TOKEN", "npm_ShouldNeverLeakToVersionProbe999");
        std::env::set_var("KET_SIGNING_KEY", "super_secret_signing_key_leak_check");
        write_script(
            "#!/bin/sh\necho \"npm=${NPM_TOKEN:-none}|key=${KET_SIGNING_KEY:-none}|off=${CARGO_NET_OFFLINE:-none}|cwd=$(pwd)\"\n",
        );
        let iso_out = fingerprint::run_bounded_tool_probe(
            &node_path,
            "node",
            Some(path_val),
            true,
            Duration::from_secs(2),
            4096,
        );
        let current_cwd = std::env::current_dir().unwrap();
        assert!(iso_out.contains("npm=none"), "ambient secret leaked: {iso_out}");
        assert!(iso_out.contains("key=none"), "signing key leaked: {iso_out}");
        assert!(iso_out.contains("off=true"), "offline env missing: {iso_out}");
        assert!(
            !iso_out.contains(&current_cwd.to_string_lossy().to_string()),
            "probe must not execute in ambient project cwd: {iso_out}"
        );

        let probe_dir = iso_out.split_once("|cwd=").unwrap().1;
        assert!(!Path::new(probe_dir).exists(), "probe directory left behind");

        write_script("#!/bin/sh\nwhile :; do :; done\n");
        let start = std::time::Instant::now();
        let timed_out = fingerprint::run_bounded_tool_probe(
            &node_path,
            "node",
            Some(path_val),
            false,
            Duration::from_millis(150),
            4096,
        );
        assert_eq!(timed_out, "unavailable");
        assert!(
            (Duration::from_millis(150)..Duration::from_secs(2)).contains(&start.elapsed()),
            "hanging tool probe must terminate promptly on timeout"
        );

        write_script("#!/bin/sh\nprintf %04096d 1\n");
        let big_out = fingerprint::run_bounded_tool_probe(
            &node_path,
            "node",
            Some(path_val),
            false,
            Duration::from_secs(2),
            4096,
        );
        assert!(big_out.len() <= 128, "probe output must be capped: {}", big_out.len());
        assert_eq!(big_out, "0".repeat(128));
    }

    #[cfg(unix)]
    #[test]
    fn offline_rustup_probe_skips_missing_toolchain_download() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let rustup_home = tmp.path().join("rustup");
        fs::create_dir_all(rustup_home.join("toolchains/installed-1.0")).unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();
        let marker = tmp.path().join("should-not-execute");
        let rustc = bin_dir.join("rustc");
        fs::write(
            &rustc,
            format!("#!/bin/sh\ntouch '{}'\necho rustc 1.99.0\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let prev_home = std::env::var_os("RUSTUP_HOME");
        let prev_tc = std::env::var_os("RUSTUP_TOOLCHAIN");
        std::env::set_var("RUSTUP_HOME", &rustup_home);
        std::env::set_var("RUSTUP_TOOLCHAIN", "uninstalled-9.9.9");

        let res = fingerprint::run_bounded_tool_probe(
            &rustc,
            "rustc",
            Some(bin_dir.as_os_str()),
            true,
            Duration::from_secs(2),
            4096,
        );

        match prev_home {
            Some(v) => std::env::set_var("RUSTUP_HOME", v),
            None => std::env::remove_var("RUSTUP_HOME"),
        }
        match prev_tc {
            Some(v) => std::env::set_var("RUSTUP_TOOLCHAIN", v),
            None => std::env::remove_var("RUSTUP_TOOLCHAIN"),
        }

        assert_eq!(res, "unavailable");
        assert!(
            !marker.exists(),
            "offline probe must not launch rustup for an uninstalled toolchain"
        );
    }
}
