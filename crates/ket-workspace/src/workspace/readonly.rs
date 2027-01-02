//! Strictly read-only, lock-free `.ket/` workspace snapshot reader.
//!
//! Designed for passive observers:
//! - Never acquires or creates `.ket/lock`.
//! - Never runs transaction recovery or writes/deletes `.ket/transaction.json`.
//! - Never writes checkpoints, object blobs, schema files, caches, or repairs `log.jsonl`.
//! - Never registers or executes Tier-2 external language plugins from `.ket/config.json`.
//! - Never spawns Loop-2 background probe threads or worker processes.

use super::{
    identity, read_optional_bytes, KetWorkspaceServer, PersistedKetConfig, WorkspaceState,
};
use crate::object_store::ContentObjectStore;
use ket_core::{
    CausalConflict, CausalPatch, FrontierId, KetRepo, PatchId, PersistedTrackState, SemanticGraph,
    SuperpositionNode, TrackManager,
};
use ket_crypto::change_set::AuditLogEntry;
use ket_crypto::{schema, CapabilityPolicy, LogEntry};
use ket_lang::{
    create_default_language_registry, replay_frontier_batch_on_graph,
    replay_frontier_batch_on_repo, LanguageRegistry,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

const MAX_READ_ATTEMPTS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_millis(15);

/// Cheap metadata stamp for a single workspace file, used to detect changes without reading contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadataStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

impl FileMetadataStamp {
    fn capture(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            })
        }
    }
}

/// Cheap stat-only fingerprint over the `.ket/` metadata and checkpoint files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDirFingerprint {
    pub advisory: Option<FileMetadataStamp>,
    pub config: Option<FileMetadataStamp>,
    pub state: Option<FileMetadataStamp>,
    pub log: Option<FileMetadataStamp>,
    pub log_pack: Option<FileMetadataStamp>,
    pub genesis_checkpoint: Option<FileMetadataStamp>,
    pub latest_checkpoint: Option<FileMetadataStamp>,
    pub latest_pack: Option<FileMetadataStamp>,
    pub objects_schema: Option<FileMetadataStamp>,
}

impl WorkspaceDirFingerprint {
    /// Capture file metadata for key `.ket/` files without opening or mutating any file.
    pub fn capture(root: &Path) -> Self {
        let ket_dir = root.join(".ket");
        let checkpoints = ket_dir.join("checkpoints");
        Self {
            advisory: FileMetadataStamp::capture(&ket_dir.join("advisory.json")),
            config: FileMetadataStamp::capture(&ket_dir.join("config.json")),
            state: FileMetadataStamp::capture(&ket_dir.join("state.json")),
            log: FileMetadataStamp::capture(&ket_dir.join("log.jsonl")),
            log_pack: FileMetadataStamp::capture(&crate::log_pack::log_pack_path(&ket_dir)),
            genesis_checkpoint: FileMetadataStamp::capture(&checkpoints.join("genesis.json")),
            latest_checkpoint: FileMetadataStamp::capture(&checkpoints.join("latest.json")),
            latest_pack: FileMetadataStamp::capture(&checkpoints.join("latest.pack")),
            objects_schema: FileMetadataStamp::capture(
                &ket_dir.join("objects").join("schema.json"),
            ),
        }
    }
}

/// Read-only, lock-free snapshot of a local `.ket/` workspace.
#[derive(Debug, Clone)]
pub struct ReadOnlyWorkspaceSnapshot {
    pub source_dir: PathBuf,
    pub frontier: String,
    pub frontier_index: usize,
    pub merkle_root: String,
    pub graph: SemanticGraph,
    pub genesis_graph: SemanticGraph,
    pub frontier_tips: BTreeMap<FrontierId, Vec<PatchId>>,
    pub frontier_snapshots: BTreeMap<FrontierId, SemanticGraph>,
    pub pending_patch_count: usize,
    pub active_superpositions: Vec<SuperpositionNode>,
    pub active_causal_conflicts: Vec<CausalConflict>,
    pub excised_patch_ids: BTreeSet<String>,
    pub track_state: Option<PersistedTrackState>,
    pub log_entries: Vec<LogEntry>,
    pub audit_entries: Vec<AuditLogEntry>,
    pub config: Option<PersistedKetConfig>,
    pub trust_anchors_valid: bool,
    pub fingerprint: WorkspaceDirFingerprint,
    pub(crate) state_format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    pub(crate) state_log_tip: Option<String>,
    pub(crate) state_log_entry_count: usize,
    pub(crate) has_state: bool,
}

/// Replay a historical frontier graph strictly read-only from `genesis_graph` and mixed
/// v1/v2 `audit_entries`.
#[allow(clippy::too_many_arguments)]
pub fn replay_frontier_graph_from_audit_readonly(
    registry: &LanguageRegistry,
    genesis_graph: &SemanticGraph,
    store_root: &Path,
    audit_entries: &[AuditLogEntry],
    excised_patch_ids: &BTreeSet<String>,
    frontier_tips: &BTreeMap<FrontierId, Vec<PatchId>>,
    max_frontier_index: usize,
    frontier: &str,
) -> Result<Option<SemanticGraph>, String> {
    let Some(target_idx) = frontier
        .strip_prefix('F')
        .and_then(|s| s.parse::<usize>().ok())
    else {
        return Ok(None);
    };
    if target_idx > max_frontier_index {
        return Ok(None);
    }
    if target_idx == 0 {
        return Ok(Some(genesis_graph.clone().with_store_root(store_root)));
    }
    let all_patches: Vec<CausalPatch> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .filter(|patch| !excised_patch_ids.contains(&patch.id))
        .collect();
    let mut patches = all_patches.iter().peekable();
    let mut graph = genesis_graph.clone().with_store_root(store_root);
    for step in 1..=target_idx {
        let Some(first) = patches.peek() else {
            return Ok(None);
        };
        let next = format!("F{step}");
        let mut tips = frontier_tips.get(&next).cloned().unwrap_or_default();
        if tips.is_empty() {
            tips.push(first.id.clone());
        }
        let mut batch = Vec::with_capacity(tips.len());
        for id in &tips {
            let Some(patch) = patches.next().filter(|patch| &patch.id == id) else {
                return Ok(None);
            };
            batch.push(patch.clone());
        }
        let (next_graph, _) = replay_frontier_batch_on_graph(registry, &graph, &batch)?;
        graph = next_graph.with_store_root(store_root);
    }
    Ok(Some(graph))
}

/// Replay a historical frontier graph strictly read-only from `genesis_graph` and `log_entries`.
#[allow(clippy::too_many_arguments)]
pub fn replay_frontier_graph_readonly(
    registry: &LanguageRegistry,
    genesis_graph: &SemanticGraph,
    store_root: &Path,
    log_entries: &[LogEntry],
    excised_patch_ids: &BTreeSet<String>,
    frontier_tips: &BTreeMap<FrontierId, Vec<PatchId>>,
    max_frontier_index: usize,
    frontier: &str,
) -> Result<Option<SemanticGraph>, String> {
    let Some(target_idx) = frontier
        .strip_prefix('F')
        .and_then(|s| s.parse::<usize>().ok())
    else {
        return Ok(None);
    };
    if target_idx > max_frontier_index {
        return Ok(None);
    }
    if target_idx == 0 {
        return Ok(Some(genesis_graph.clone().with_store_root(store_root)));
    }
    let mut patches = log_entries
        .iter()
        .map(|entry| &entry.patch)
        .filter(|patch| !excised_patch_ids.contains(&patch.id))
        .peekable();
    let mut graph = genesis_graph.clone().with_store_root(store_root);
    for step in 1..=target_idx {
        let Some(first) = patches.peek() else {
            return Ok(None);
        };
        let next = format!("F{step}");
        let mut tips = frontier_tips.get(&next).cloned().unwrap_or_default();
        if tips.is_empty() {
            tips.push(first.id.clone());
        }
        let mut batch = Vec::with_capacity(tips.len());
        for id in &tips {
            let Some(patch) = patches.next().filter(|patch| &patch.id == id) else {
                return Ok(None);
            };
            batch.push(patch.clone());
        }
        let (next_graph, _) = replay_frontier_batch_on_graph(registry, &graph, &batch)?;
        graph = next_graph.with_store_root(store_root);
    }
    Ok(Some(graph))
}

impl ReadOnlyWorkspaceSnapshot {
    /// Deterministic workspace identifier derived from the genesis Merkle root.
    pub fn workspace_id(&self) -> String {
        format!("ket-ws-v1:{}", self.genesis_graph.merkle_root_hex())
    }

    /// Return all committed audit log entries after verifying hash-chain, signature,
    /// repository-binding, certificate, downgrade-guard, and `state.json` tip integrity.
    pub fn authenticated_audit_entries(&self) -> Result<&[AuditLogEntry], String> {
        let config_act = self
            .config
            .as_ref()
            .and_then(|c| c.format_activation.as_ref());
        let state_act = self.state_format_activation.as_ref();
        if let (Some(c_act), Some(s_act)) = (config_act, state_act) {
            if c_act != s_act {
                return Err("config.json and state.json formatActivation disagree".into());
            }
        }
        let format_activation = config_act.or(state_act);
        if self.has_state {
            let tip_hash = ket_crypto::change_set::mixed_log_tip_hash(&self.audit_entries);
            if self
                .state_log_tip
                .as_ref()
                .is_some_and(|tip| {
                    tip != &tip_hash || self.state_log_entry_count != self.audit_entries.len()
                })
                || (self.state_log_tip.is_none() && self.state_log_entry_count != 0)
            {
                return Err("state.json log tip or entry count mismatch".into());
            }
        }
        let mut keys = ket_crypto::KeyRegistry::default();
        if let Some(ref cfg) = self.config {
            for (aid, pk) in &cfg.public_keys {
                keys.register_public_key(aid, pk);
            }
        }
        let issued_certs = self.config.as_ref().map(|c| &c.access.issued_certs);
        let expected_repo = ket_crypto::change_set::RepositoryBinding::from_genesis_root(
            self.genesis_graph.merkle_root_hex(),
        )
        .map_err(|e| e.to_string())?;
        let integrity = ket_crypto::change_set::verify_mixed_audit_log_integrity(
            &self.audit_entries,
            Some(&expected_repo),
            Some(&keys),
            issued_certs,
            format_activation,
        );
        if !integrity.ok {
            return Err(format!(
                "Audit verification failed: {}",
                integrity.errors.join(", ")
            ));
        }
        Ok(&self.audit_entries)
    }

    /// Reconstruct a read-only [`TrackManager`] hydrated from persisted track state and
    /// committed audit log entries without touching disk or starting workers.
    pub fn track_manager(&self) -> TrackManager {
        let mut tracks = TrackManager::new(self.genesis_graph.clone());
        if let Some(ref persisted) = self.track_state {
            tracks.restore_persisted_state(persisted.clone());
        }
        for entry in &self.audit_entries {
            for patch in entry.causal_patches() {
                tracks
                    .patch_catalog
                    .entry(patch.id.clone())
                    .or_insert(patch);
            }
        }
        tracks
    }

    /// Review an untrusted Proposal bundle strictly read-only against this snapshot under
    /// `policy` without acquiring `.ket/lock`, mutating `.ket/`, holding private signing
    /// keys, or starting background workers.
    pub fn review_proposal_bundle(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        policy: &CapabilityPolicy,
    ) -> Result<super::ReviewedOffer, String> {
        crate::engine::ProposalReviewContext::from_readonly_snapshot(self)
            .review_offer(data, target, selection, policy)
    }

    /// Resolve `frontier`'s [`SemanticGraph`] read-only from cached snapshots or by replaying
    /// `genesis_graph` + `log_entries` without acquiring `.ket/lock` or mutating `.ket/`.
    pub fn load_frontier_graph(
        &self,
        registry: &LanguageRegistry,
        frontier: &str,
    ) -> Result<Option<SemanticGraph>, String> {
        if let Some(graph) = self.frontier_snapshots.get(frontier) {
            return Ok(Some(graph.clone()));
        }
        if frontier == self.frontier {
            return Ok(Some(self.graph.clone()));
        }
        replay_frontier_graph_from_audit_readonly(
            registry,
            &self.genesis_graph,
            &self.source_dir,
            &self.audit_entries,
            &self.excised_patch_ids,
            &self.frontier_tips,
            self.frontier_index,
            frontier,
        )
    }
    /// Load a consistent read-only snapshot of `root`, retrying briefly if concurrent
    /// writers rotate `.ket/` files mid-read.
    pub fn load(root: &Path) -> Result<Self, String> {
        let mut last_err = None;
        for attempt in 0..MAX_READ_ATTEMPTS {
            let before = WorkspaceDirFingerprint::capture(root);
            match Self::load_once(root, before.clone()) {
                Ok(snapshot) => {
                    let after = WorkspaceDirFingerprint::capture(root);
                    if before == after || attempt + 1 == MAX_READ_ATTEMPTS {
                        return Ok(snapshot);
                    }
                    thread::sleep(RETRY_DELAY);
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 == MAX_READ_ATTEMPTS {
                        break;
                    }
                    thread::sleep(RETRY_DELAY);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "Failed to load read-only workspace snapshot".to_string()))
    }

    fn load_once(root: &Path, fingerprint: WorkspaceDirFingerprint) -> Result<Self, String> {
        let source_dir = root.to_path_buf();
        let ket_dir = root.join(".ket");

        let config_path = ket_dir.join("config.json");
        let parsed_config = if let Some(raw) = read_optional_bytes(&config_path)? {
            let cfg: PersistedKetConfig =
                schema::decode(&raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
            cfg.validate_version()?;
            if let Some(ref id) = cfg.key_id {
                if !identity::is_valid_key_id(id) {
                    return Err("Invalid keyId in .ket/config.json".into());
                }
            }
            Some(cfg)
        } else {
            None
        };

        let state_path = ket_dir.join("state.json");
        let parsed_state = if let Some(raw) = read_optional_bytes(&state_path)? {
            let st: WorkspaceState = serde_json::from_slice(&raw)
                .map_err(|e| format!("{}: {e}", state_path.display()))?;
            Some(st)
        } else {
            None
        };

        let trust_anchors_valid = parsed_config.as_ref().is_none_or(|cfg| {
            identity::verify_trust_anchors(root, None, cfg, parsed_state.as_ref()).is_ok()
        });

        let audit_entries = crate::log_pack::read_combined_audit_log_entries_readonly(&ket_dir)?;
        let log_entries: Vec<LogEntry> = audit_entries
            .iter()
            .filter_map(|e| match e {
                AuditLogEntry::V1(v1) => Some(v1.clone()),
                AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => None,
            })
            .collect();

        let object_store = ContentObjectStore::open_readonly(root)?;
        let registry = create_default_language_registry();

        let genesis_graph = if let Some(genesis_cp) = object_store.load_checkpoint_meta("genesis")? {
            object_store
                .hydrate_graph_named("genesis", &genesis_cp)?
                .with_project_root(&source_dir)
                .with_store_root(&source_dir)
        } else {
            registry
                .ingest_polyglot_repo(&source_dir)?
                .graph
                .with_store_root(&source_dir)
        };

        let mut repo = KetRepo::new(genesis_graph.clone(), vec![]);
        let mut excised_patch_ids = BTreeSet::new();
        let mut track_state = None;
        let mut state_format_activation = None;
        let mut state_log_tip = None;
        let mut state_log_entry_count = 0usize;
        let has_state = parsed_state.is_some();
        if let Some(st) = parsed_state {
            excised_patch_ids.clone_from(&st.track.excised_patch_ids);
            track_state = Some(st.track);
            state_format_activation = st.format_activation;
            state_log_tip = st.log_tip;
            state_log_entry_count = st.log_entry_count;
            repo.frontier_tips.extend(st.frontier_tips);
            repo.pending_patches = st.pending;
            repo.active_superpositions = st.superpositions;
            repo.active_causal_conflicts = st.conflicts;
        }

        let mut replayed_from = 0usize;
        if let Some(cp) = object_store.load_checkpoint_meta("latest")? {
            if cp.log_entry_count <= audit_entries.len() {
                let tip = if cp.log_entry_count == 0 {
                    None
                } else {
                    audit_entries
                        .get(cp.log_entry_count - 1)
                        .map(AuditLogEntry::entry_hash)
                };
                let expected_history_hash =
                    KetWorkspaceServer::prefix_hash_from_tip(tip, &excised_patch_ids);
                if cp.history_hash.as_deref() == Some(expected_history_hash.as_str()) {
                    if let Ok(hydrated) =
                        object_store.hydrate_graph_with_base("latest", &cp, "genesis", &genesis_graph)
                    {
                        repo.graph = hydrated
                            .with_project_root(&source_dir)
                            .with_store_root(&source_dir);
                        repo.frontier_index = cp.frontier_index;
                        repo.record_current_snapshot();
                        replayed_from = cp.log_entry_count;
                    }
                }
            }
        }

        let remaining_patches: Vec<CausalPatch> = audit_entries[replayed_from..]
            .iter()
            .flat_map(AuditLogEntry::causal_patches)
            .filter(|patch| !excised_patch_ids.contains(&patch.id))
            .collect();
        let mut patches = remaining_patches.iter().peekable();
        while let Some(first) = patches.peek() {
            let base = repo.frontier_index;
            let next = format!("F{}", base + 1);
            let mut tips = repo.tip_patch_ids_at(&next);
            if tips.is_empty() {
                tips.push(first.id.clone());
            }
            let mut batch = Vec::with_capacity(tips.len());
            for id in &tips {
                let patch = patches
                    .next()
                    .filter(|patch| &patch.id == id)
                    .ok_or_else(|| format!("Mismatched log batch at {next}"))?;
                batch.push(patch.clone());
            }
            replay_frontier_batch_on_repo(&registry, &mut repo, &batch)?;
        }

        let frontier = repo.frontier_id();
        let frontier_index = repo.frontier_index;
        let merkle_root = repo.graph.merkle_root_hex();
        let pending_patch_count = repo.pending_patches.len();

        Ok(Self {
            source_dir,
            frontier,
            frontier_index,
            merkle_root,
            graph: repo.graph,
            genesis_graph,
            frontier_tips: repo.frontier_tips,
            frontier_snapshots: repo.frontier_snapshots,
            pending_patch_count,
            active_superpositions: repo.active_superpositions,
            active_causal_conflicts: repo.active_causal_conflicts,
            excised_patch_ids,
            track_state,
            log_entries,
            audit_entries,
            config: parsed_config,
            trust_anchors_valid,
            fingerprint,
            state_format_activation,
            state_log_tip,
            state_log_entry_count,
            has_state,
        })
    }
}
