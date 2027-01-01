use super::land::{
    effective_op_base_frontier, filter_assumes_for_ops, node_matches_op, plan_file_with_store,
    SuperpositionDetail,
};
use super::{file_sha512_streaming, Hashes, LocalLensManifest, PreservedBase};
use crate::workspace::{KetWorkspaceServer, ReadOnlyWorkspaceSnapshot};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    extract_contract_refs, extract_span_refs, hash_contract, ActorId, Assumption, FrontierId,
    GraphOp, NodeId, PatchId, SemanticGraph, SemanticNode, SuperpositionNode,
};
use ket_crypto::LogEntry;
use ket_lang::{LanguageRegistry, StorageCodecRegistry, BINARY_INLINE_THRESHOLD};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Schema version for `.ket-lens/conflicts.json`.
pub const LENS_CONFLICTS_SCHEMA_VERSION: u32 = 1;

const LENS_CONFLICTS_FILE: &str = ".ket-lens/conflicts.json";

/// Compact provenance of the latest non-excised patch that mutated a symbol on the live Frontier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeChangeProvenance {
    pub patch_id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "ket_core::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub op_kinds: Vec<String>,
}

const fn graph_op_kind_label(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::SetProjection { .. } => "SetProjection",
        GraphOp::AddNode { .. } => "AddNode",
        GraphOp::RemoveNode { .. } => "RemoveNode",
        GraphOp::MutateBody { .. } => "MutateBody",
        GraphOp::ChangeContract { .. } => "ChangeContract",
        GraphOp::RenameSymbol { .. } => "RenameSymbol",
        GraphOp::MoveNode { .. } => "MoveNode",
        GraphOp::ResolveSuperposition { .. } => "ResolveSuperposition",
    }
}

/// Build a map from each mutated `NodeId` to its most recent non-excised patch provenance.
pub fn compute_node_provenance(
    entries: &[LogEntry],
    excised_patch_ids: &BTreeSet<String>,
    frontier_tips: &BTreeMap<FrontierId, Vec<PatchId>>,
) -> BTreeMap<NodeId, NodeChangeProvenance> {
    let mut patch_to_frontier: BTreeMap<&str, &str> = BTreeMap::new();
    for (fid, patch_ids) in frontier_tips {
        for pid in patch_ids {
            patch_to_frontier.insert(pid.as_str(), fid.as_str());
        }
    }
    let mut provenance: BTreeMap<NodeId, NodeChangeProvenance> = BTreeMap::new();
    for entry in entries {
        let patch = &entry.patch;
        if excised_patch_ids.contains(&patch.id) {
            continue;
        }
        let frontier = patch_to_frontier
            .get(patch.id.as_str())
            .map(|s| (*s).to_owned());
        let mut by_node: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for op in &patch.mutates {
            let kinds = by_node.entry(op.target_node_id()).or_default();
            let label = graph_op_kind_label(op);
            if !kinds.iter().any(|k| k == label) {
                kinds.push(label.to_owned());
            }
        }
        for (node_id, op_kinds) in by_node {
            provenance.insert(
                node_id.to_owned(),
                NodeChangeProvenance {
                    patch_id: patch.id.clone(),
                    author: patch.author.clone(),
                    intent: patch.intent.clone(),
                    goal_id: patch.goal_id.clone(),
                    session_id: patch.session_id().map(str::to_owned),
                    metadata: patch.metadata.clone(),
                    frontier: frontier.clone(),
                    op_kinds,
                },
            );
        }
    }
    provenance
}

/// Classification of how a symbol was concurrently changed on the live Frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrentChangeKind {
    BodyModified,
    ContractChanged,
    Renamed,
    Moved,
    Deleted,
    AddedConcurrently,
}

impl ConcurrentChangeKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::BodyModified => "body_modified",
            Self::ContractChanged => "contract_changed",
            Self::Renamed => "renamed",
            Self::Moved => "moved",
            Self::Deleted => "deleted",
            Self::AddedConcurrently => "added_concurrently",
        }
    }
}

/// Warning for a symbol edited locally that also changed on the live Frontier since its effective base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConcurrentModificationWarning {
    pub node_id: NodeId,
    pub symbol: String,
    pub name: String,
    pub file_path: String,
    pub base_frontier: FrontierId,
    pub live_frontier: FrontierId,
    pub change_kind: ConcurrentChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub competing_patch: Option<NodeChangeProvenance>,
    pub detail: String,
}

/// Warning for a referenced/called symbol whose contract or name drifted on the live Frontier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractDriftWarning {
    pub callee_node_id: NodeId,
    pub callee_symbol: String,
    pub callee_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee_file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_by: Vec<String>,
    pub base_frontier: FrontierId,
    pub live_frontier: FrontierId,
    pub base_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_signature: Option<String>,
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub competing_patch: Option<NodeChangeProvenance>,
    pub detail: String,
}

/// Lightweight single-file payload sent to the daemon or offline evaluator for `ket lens check-edit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensCheckEditRequest {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_content_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha512: Option<String>,
    pub base_frontier: FrontierId,
    #[serde(default)]
    pub base_file_nodes: BTreeMap<NodeId, String>,
    #[serde(default)]
    pub base_node_names: BTreeMap<NodeId, String>,
    #[serde(default)]
    pub base_declarations: Hashes,
    #[serde(default)]
    pub preserved_node_bases: BTreeMap<NodeId, PreservedBase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_file_base: Option<PreservedBase>,
    #[serde(default)]
    pub is_lazy_asset: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_file_hash: Option<String>,
}

impl LensCheckEditRequest {
    /// Construct a single-file check-edit request by reading only `rel_path` from `lens_root`.
    pub fn from_lens_file(
        lens_root: &Path,
        manifest: &LocalLensManifest,
        rel_path: &str,
    ) -> Result<Self, String> {
        ket_core::validate_relative_path(rel_path)
            .map_err(|e| format!("Unsafe lens path {rel_path}: {e}"))?;
        let file_sha512 = file_sha512_streaming(lens_root, rel_path)?;
        let file_content_b64 = if file_sha512.is_some() {
            let full_path = ket_lang::resolve_output_file(lens_root, rel_path)?;
            let meta =
                fs::metadata(&full_path).map_err(|e| format!("{}: {e}", full_path.display()))?;
            if meta.len() < BINARY_INLINE_THRESHOLD as u64 {
                let bytes =
                    fs::read(&full_path).map_err(|e| format!("{}: {e}", full_path.display()))?;
                Some(B64.encode(bytes))
            } else {
                None
            }
        } else {
            None
        };
        let preserved_node_bases = manifest
            .preserved_node_bases
            .iter()
            .filter(|(_, pb)| pb.file_path.as_deref() == Some(rel_path))
            .map(|(nid, pb)| (nid.clone(), pb.clone()))
            .collect();
        Ok(Self {
            rel_path: rel_path.to_owned(),
            file_content_b64,
            file_sha512,
            base_frontier: manifest.base_frontier.clone(),
            base_file_nodes: manifest
                .base_file_nodes
                .get(rel_path)
                .cloned()
                .unwrap_or_default(),
            base_node_names: manifest
                .base_node_names
                .get(rel_path)
                .cloned()
                .unwrap_or_default(),
            base_declarations: manifest
                .base_declarations
                .get(rel_path)
                .cloned()
                .unwrap_or_default(),
            preserved_node_bases,
            preserved_file_base: manifest.preserved_file_bases.get(rel_path).cloned(),
            is_lazy_asset: manifest.lazy_assets.contains_key(rel_path),
            expected_file_hash: manifest.file_hashes.get(rel_path).cloned(),
        })
    }

    /// Return all distinct base Frontiers referenced by this single-file request.
    pub fn referenced_base_frontiers(&self) -> BTreeSet<FrontierId> {
        let mut frontiers = BTreeSet::new();
        frontiers.insert(self.base_frontier.clone());
        for pb in self.preserved_node_bases.values() {
            frontiers.insert(pb.base_frontier.clone());
        }
        if let Some(ref pfb) = self.preserved_file_base {
            frontiers.insert(pfb.base_frontier.clone());
        }
        frontiers
    }

    fn to_single_file_manifest(&self) -> LocalLensManifest {
        let mut file_hashes = BTreeMap::new();
        if let Some(ref h) = self.expected_file_hash {
            file_hashes.insert(self.rel_path.clone(), h.clone());
        }
        let mut base_file_nodes = BTreeMap::new();
        if !self.base_file_nodes.is_empty() {
            base_file_nodes.insert(self.rel_path.clone(), self.base_file_nodes.clone());
        }
        let mut base_node_names = BTreeMap::new();
        if !self.base_node_names.is_empty() {
            base_node_names.insert(self.rel_path.clone(), self.base_node_names.clone());
        }
        let mut base_declarations = BTreeMap::new();
        if !self.base_declarations.is_empty() {
            base_declarations.insert(self.rel_path.clone(), self.base_declarations.clone());
        }
        let mut preserved_file_bases = BTreeMap::new();
        if let Some(ref pfb) = self.preserved_file_base {
            preserved_file_bases.insert(self.rel_path.clone(), pfb.clone());
        }
        LocalLensManifest {
            base_frontier: self.base_frontier.clone(),
            projection_mode: super::LensProjectionMode::Preserved,
            file_hashes,
            file_stats: BTreeMap::new(),
            stats_recorded_at: None,
            projection_hashes: BTreeMap::new(),
            base_file_nodes,
            base_node_names,
            base_declarations,
            lazy_assets: BTreeMap::new(),
            preserved_node_bases: self.preserved_node_bases.clone(),
            preserved_file_bases,
            store_root: None,
            source_dir: None,
            actor_id: None,
            goal_id: None,
            session_id: None,
            metadata: std::collections::BTreeMap::new(),
            key_file: None,
            cert_file: None,
        }
    }
}

/// Structured result of a fast, read-only single-file `ket lens check-edit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensCheckEditReport {
    pub ok: bool,
    pub clean: bool,
    pub file: String,
    pub base_frontier: FrontierId,
    pub live_frontier: FrontierId,
    pub via_daemon: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrent_modifications: Vec<ConcurrentModificationWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_drifts: Vec<ContractDriftWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_superpositions: Vec<SuperpositionDetail>,
}

impl LensCheckEditReport {
    /// Returns `true` when any overlap, contract drift, or active superposition was detected.
    pub const fn has_warnings(&self) -> bool {
        !self.concurrent_modifications.is_empty()
            || !self.contract_drifts.is_empty()
            || !self.active_superpositions.is_empty()
    }

    /// Render a concise, actionable plain-text warning block, or an empty string when clean.
    pub fn format_human(&self) -> String {
        if !self.has_warnings() {
            return String::new();
        }
        let mut out = String::new();
        let _ = writeln!(
            out,
            "[ket check-edit] Conflict/drift warning in {} (lens base {}, live Frontier {}):",
            self.file, self.base_frontier, self.live_frontier
        );
        for warn in &self.concurrent_modifications {
            let _ = writeln!(
                out,
                "  Concurrent edit on {} ({}) [{} since {}]: {}",
                warn.symbol,
                warn.node_id,
                warn.change_kind.as_str(),
                warn.base_frontier,
                warn.detail
            );
            if let (Some(base_sig), Some(live_sig)) = (&warn.base_signature, &warn.live_signature) {
                if base_sig != live_sig {
                    let _ = writeln!(out, "    base ({}): {base_sig}", warn.base_frontier);
                    let _ = writeln!(out, "    live ({}): {live_sig}", warn.live_frontier);
                }
            }
            if let Some(ref prov) = warn.competing_patch {
                let _ = writeln!(
                    out,
                    "    live change: {} by {}: {}",
                    prov.patch_id, prov.author, prov.intent
                );
            }
            let target = if warn.name.is_empty() {
                warn.node_id.as_str()
            } else {
                warn.name.as_str()
            };
            let _ = writeln!(out, "    next: ket diff {target}  |  ket sync");
        }
        for drift in &self.contract_drifts {
            let callers = if drift.referenced_by.is_empty() {
                self.file.clone()
            } else {
                drift.referenced_by.join(", ")
            };
            let _ = writeln!(
                out,
                "  Contract drift on {} ({}) referenced by [{callers}]: {}",
                drift.callee_symbol, drift.callee_node_id, drift.detail
            );
            if !drift.base_signature.is_empty() {
                let _ = writeln!(
                    out,
                    "    base ({}): {}",
                    drift.base_frontier, drift.base_signature
                );
            }
            if let Some(ref live_sig) = drift.live_signature {
                let _ = writeln!(out, "    live ({}): {live_sig}", drift.live_frontier);
            }
            if let Some(ref prov) = drift.competing_patch {
                let _ = writeln!(
                    out,
                    "    live change: {} by {}: {}",
                    prov.patch_id, prov.author, prov.intent
                );
            }
            let target = if drift.callee_name.is_empty() {
                drift.callee_node_id.as_str()
            } else {
                drift.callee_name.as_str()
            };
            let _ = writeln!(out, "    next: ket diff {target}  |  ket sync");
        }
        for sup in &self.active_superpositions {
            let _ = writeln!(
                out,
                "  Active superposition on {} ({}) [{} variant(s)]:",
                sup.symbol,
                sup.node_id,
                sup.variants.len()
            );
            for (idx, v) in sup.variants.iter().enumerate() {
                let base = v
                    .base_frontier
                    .as_deref()
                    .map_or_else(String::new, |f| format!(" @ {f}"));
                let _ = writeln!(
                    out,
                    "    [{}] {} by {}{base}: {}",
                    idx + 1,
                    v.patch_id,
                    v.author,
                    v.intent
                );
            }
            let target = if sup.name.is_empty() {
                sup.node_id.as_str()
            } else {
                sup.name.as_str()
            };
            let _ = writeln!(
                out,
                "    next: ket diff {target}  |  ket resolve {target} --from-lens"
            );
        }
        out.trim_end().to_owned()
    }
}

/// Per-file conflict, contract-drift, and superposition snapshot persisted in `.ket-lens/conflicts.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensFileConflicts {
    pub file: String,
    pub base_frontier: FrontierId,
    pub live_frontier: FrontierId,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrent_modifications: Vec<ConcurrentModificationWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_drifts: Vec<ContractDriftWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_superpositions: Vec<SuperpositionDetail>,
}

impl LensFileConflicts {
    fn from_report(report: &LensCheckEditReport, updated_at: u64) -> Self {
        Self {
            file: report.file.clone(),
            base_frontier: report.base_frontier.clone(),
            live_frontier: report.live_frontier.clone(),
            updated_at,
            concurrent_modifications: report.concurrent_modifications.clone(),
            contract_drifts: report.contract_drifts.clone(),
            active_superpositions: report.active_superpositions.clone(),
        }
    }
}

/// Machine-readable lens conflict sidecar persisted at `<lens_root>/.ket-lens/conflicts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensConflictsSidecar {
    pub schema_version: u32,
    pub live_frontier: FrontierId,
    pub updated_at: u64,
    #[serde(default)]
    pub files: BTreeMap<String, LensFileConflicts>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Load `<lens_root>/.ket-lens/conflicts.json` if present.
pub fn load_lens_conflicts_sidecar(
    lens_root: &Path,
) -> Result<Option<LensConflictsSidecar>, String> {
    if lens_root.join(".ket-lens").is_symlink() {
        return Err("Refusing to read through a .ket-lens symlink".into());
    }
    let path = lens_root.join(LENS_CONFLICTS_FILE);
    if path.is_symlink() {
        return Err("Refusing to read through a .ket-lens/conflicts.json symlink".into());
    }
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let sidecar =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid {}: {e}", path.display()))?;
    Ok(Some(sidecar))
}

fn save_lens_conflicts_sidecar(
    lens_root: &Path,
    sidecar: &LensConflictsSidecar,
) -> Result<(), String> {
    if lens_root.join(".ket-lens").is_symlink() {
        return Err("Refusing to write through a .ket-lens symlink".into());
    }
    let path = lens_root.join(LENS_CONFLICTS_FILE);
    if path.is_symlink() {
        return Err("Refusing to write through a .ket-lens/conflicts.json symlink".into());
    }
    let encoded = serde_json::to_vec_pretty(sidecar).map_err(|e| e.to_string())?;
    crate::write_atomic(&path, &encoded)
}

/// Update `<lens_root>/.ket-lens/conflicts.json` with the result of a single-file check-edit,
/// recording active warnings or clearing the file entry once clean.
pub fn update_lens_conflicts_sidecar(
    lens_root: &Path,
    report: &LensCheckEditReport,
) -> Result<(), String> {
    let existing = load_lens_conflicts_sidecar(lens_root)?;
    let had_file = existing.is_some();
    let now = unix_now();
    let mut sidecar = existing.unwrap_or_else(|| LensConflictsSidecar {
        schema_version: LENS_CONFLICTS_SCHEMA_VERSION,
        live_frontier: report.live_frontier.clone(),
        updated_at: now,
        files: BTreeMap::new(),
    });
    sidecar.schema_version = LENS_CONFLICTS_SCHEMA_VERSION;
    sidecar.live_frontier.clone_from(&report.live_frontier);
    sidecar.updated_at = now;
    if report.has_warnings() {
        sidecar.files.insert(
            report.file.clone(),
            LensFileConflicts::from_report(report, now),
        );
        save_lens_conflicts_sidecar(lens_root, &sidecar)?;
    } else if had_file {
        let removed = sidecar.files.remove(&report.file).is_some();
        if removed || sidecar.files.is_empty() {
            save_lens_conflicts_sidecar(lens_root, &sidecar)?;
        }
    }
    Ok(())
}

/// Revision-consistent immutable snapshot captured under `.ket/lock` so
/// `.ket-lens/conflicts.json` can be recomputed outside workspace and file locks.
#[derive(Clone)]
pub struct ConflictsSidecarSnapshot {
    pub registry: std::sync::Arc<LanguageRegistry>,
    pub live_frontier: FrontierId,
    pub graph: SemanticGraph,
    pub active_superpositions: Vec<SuperpositionNode>,
    pub provenance: BTreeMap<NodeId, NodeChangeProvenance>,
    pub frontier_snapshots: BTreeMap<FrontierId, SemanticGraph>,
    pub genesis_graph: SemanticGraph,
    pub store_root: std::path::PathBuf,
    pub log_entries: Vec<LogEntry>,
    pub excised_patch_ids: BTreeSet<String>,
    pub frontier_tips: BTreeMap<FrontierId, Vec<PatchId>>,
    pub frontier_index: usize,
}

impl std::fmt::Debug for ConflictsSidecarSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConflictsSidecarSnapshot")
            .field("live_frontier", &self.live_frontier)
            .field("store_root", &self.store_root)
            .finish_non_exhaustive()
    }
}

/// Capture an immutable snapshot of workspace state needed to refresh `.ket-lens/conflicts.json`
/// without holding `.ket/lock` or a workspace mutex during file scanning and check-edit evaluation.
pub fn capture_conflicts_sidecar_snapshot_locked(
    server: &KetWorkspaceServer,
) -> Result<ConflictsSidecarSnapshot, String> {
    let entries = server.log.entries.try_as_slice()?;
    let provenance = compute_node_provenance(
        entries,
        &server.excised_patch_ids,
        &server.repo.frontier_tips,
    );
    Ok(ConflictsSidecarSnapshot {
        registry: std::sync::Arc::clone(&server.registry),
        live_frontier: server.repo.frontier_id(),
        graph: server.repo.graph.clone(),
        active_superpositions: server.repo.active_superpositions.clone(),
        provenance,
        frontier_snapshots: server.repo.frontier_snapshots.clone(),
        genesis_graph: server.genesis_graph.clone(),
        store_root: server.store_root.clone(),
        log_entries: entries.to_vec(),
        excised_patch_ids: server.excised_patch_ids.clone(),
        frontier_tips: server.repo.frontier_tips.clone(),
        frontier_index: server.repo.frontier_index,
    })
}

/// Recompute and update `<lens_root>/.ket-lens/conflicts.json` strictly from a previously
/// captured [`ConflictsSidecarSnapshot`] without holding `.ket/lock` or a workspace mutex.
pub fn refresh_lens_conflicts_sidecar_from_snapshot(
    snapshot: &ConflictsSidecarSnapshot,
    work_dir: &Path,
) -> Result<LensConflictsSidecar, String> {
    let manifest = LocalLensManifest::load(work_dir)?;
    let changed = manifest.changed_paths(work_dir)?;
    let mut candidates: BTreeSet<String> = changed.into_keys().collect();
    candidates.extend(manifest.preserved_file_bases.keys().cloned());
    for pb in manifest.preserved_node_bases.values() {
        if let Some(ref fp) = pb.file_path {
            candidates.insert(fp.clone());
        }
    }
    for sup in &snapshot.active_superpositions {
        if let Some(ref fp) = sup.base.file_path {
            candidates.insert(fp.to_string());
        } else {
            for (rel, nodes) in &manifest.base_file_nodes {
                if nodes.contains_key(&sup.node_id) {
                    candidates.insert(rel.clone());
                }
            }
        }
    }

    let now = unix_now();
    let mut files = BTreeMap::new();

    for rel in candidates {
        let req = LensCheckEditRequest::from_lens_file(work_dir, &manifest, &rel)?;
        let report = evaluate_lens_check_edit(
            &snapshot.registry,
            &snapshot.live_frontier,
            &snapshot.graph,
            &snapshot.active_superpositions,
            &snapshot.provenance,
            false,
            &req,
            |fid| {
                if fid == snapshot.live_frontier {
                    return Ok(Some(snapshot.graph.clone()));
                }
                if let Some(graph) = snapshot.frontier_snapshots.get(fid) {
                    return Ok(Some(graph.clone()));
                }
                crate::workspace::replay_frontier_graph_readonly(
                    &snapshot.registry,
                    &snapshot.genesis_graph,
                    &snapshot.store_root,
                    &snapshot.log_entries,
                    &snapshot.excised_patch_ids,
                    &snapshot.frontier_tips,
                    snapshot.frontier_index,
                    fid,
                )
            },
        )?;
        if report.has_warnings() {
            files.insert(rel, LensFileConflicts::from_report(&report, now));
        }
    }

    let sidecar = LensConflictsSidecar {
        schema_version: LENS_CONFLICTS_SCHEMA_VERSION,
        live_frontier: snapshot.live_frontier.clone(),
        updated_at: now,
        files,
    };
    let existed = work_dir
        .join(LENS_CONFLICTS_FILE)
        .try_exists()
        .map_err(|e| e.to_string())?;
    if !sidecar.files.is_empty() || existed {
        save_lens_conflicts_sidecar(work_dir, &sidecar)?;
    }
    Ok(sidecar)
}

/// Recompute and update `<lens_root>/.ket-lens/conflicts.json` across all dirty files,
/// preserved-base files, and active-superposition files in `work_dir` (used by `ket watch --sync`).
pub fn refresh_lens_conflicts_sidecar(
    server: &KetWorkspaceServer,
    work_dir: &Path,
) -> Result<LensConflictsSidecar, String> {
    let manifest = LocalLensManifest::load(work_dir)?;
    let changed = manifest.changed_paths(work_dir)?;
    let mut candidates: BTreeSet<String> = changed.into_keys().collect();
    candidates.extend(manifest.preserved_file_bases.keys().cloned());
    for pb in manifest.preserved_node_bases.values() {
        if let Some(ref fp) = pb.file_path {
            candidates.insert(fp.clone());
        }
    }
    for sup in &server.repo.active_superpositions {
        if let Some(ref fp) = sup.base.file_path {
            candidates.insert(fp.to_string());
        } else {
            for (rel, nodes) in &manifest.base_file_nodes {
                if nodes.contains_key(&sup.node_id) {
                    candidates.insert(rel.clone());
                }
            }
        }
    }

    let live_frontier = server.repo.frontier_id();
    let entries = server.log.entries.try_as_slice()?;
    let provenance = compute_node_provenance(
        entries,
        &server.excised_patch_ids,
        &server.repo.frontier_tips,
    );
    let now = unix_now();
    let mut files = BTreeMap::new();

    for rel in candidates {
        let req = LensCheckEditRequest::from_lens_file(work_dir, &manifest, &rel)?;
        let report = evaluate_lens_check_edit(
            &server.registry,
            &live_frontier,
            &server.repo.graph,
            &server.repo.active_superpositions,
            &provenance,
            false,
            &req,
            |fid| server.load_frontier_snapshot_readonly(fid),
        )?;
        if report.has_warnings() {
            files.insert(rel, LensFileConflicts::from_report(&report, now));
        }
    }

    let sidecar = LensConflictsSidecar {
        schema_version: LENS_CONFLICTS_SCHEMA_VERSION,
        live_frontier,
        updated_at: now,
        files,
    };
    let existed = work_dir
        .join(LENS_CONFLICTS_FILE)
        .try_exists()
        .map_err(|e| e.to_string())?;
    if !sidecar.files.is_empty() || existed {
        save_lens_conflicts_sidecar(work_dir, &sidecar)?;
    }
    Ok(sidecar)
}

fn format_symbol(node: &SemanticNode) -> String {
    if node.module.is_empty() {
        node.name.clone()
    } else {
        format!("{}::{}", node.module, node.name)
    }
}

fn op_matches_live_node(op: &GraphOp, live: &SemanticNode, live_graph: &SemanticGraph) -> bool {
    match op {
        GraphOp::MutateBody {
            new_body,
            new_symbol_spans,
            new_blob_ref,
            ..
        } => node_matches_op(
            live,
            live_graph,
            new_body,
            new_symbol_spans.as_deref(),
            None,
            new_blob_ref.as_ref(),
        ),
        GraphOp::ChangeContract {
            new_contract,
            new_body,
            new_symbol_spans,
            new_blob_ref,
            ..
        } => node_matches_op(
            live,
            live_graph,
            new_body,
            new_symbol_spans.as_deref(),
            Some(new_contract),
            new_blob_ref.as_ref(),
        ),
        GraphOp::RenameSymbol { new_name, .. } => live.name == *new_name,
        GraphOp::MoveNode {
            target_module,
            target_file_path,
            ..
        } => {
            live.module == *target_module
                && live.file_path.as_deref() == target_file_path.as_deref()
        }
        GraphOp::AddNode { node } => {
            live.name == node.name
                && live.contract == node.contract
                && live.body == node.body
                && live.blob_ref == node.blob_ref
        }
        GraphOp::RemoveNode { .. }
        | GraphOp::SetProjection { .. }
        | GraphOp::ResolveSuperposition { .. } => false,
    }
}

fn classify_node_change(base: &SemanticNode, live: &SemanticNode) -> Option<ConcurrentChangeKind> {
    if base.module != live.module || base.file_path != live.file_path {
        Some(ConcurrentChangeKind::Moved)
    } else if base.name != live.name {
        Some(ConcurrentChangeKind::Renamed)
    } else if hash_contract(&base.contract) != hash_contract(&live.contract) {
        Some(ConcurrentChangeKind::ContractChanged)
    } else if base.body != live.body || base.blob_ref != live.blob_ref || base.edges != live.edges {
        Some(ConcurrentChangeKind::BodyModified)
    } else {
        None
    }
}

fn build_concurrent_warning(
    base: &SemanticNode,
    live: Option<&SemanticNode>,
    rel_path: &str,
    base_frontier: &str,
    live_frontier: &str,
    provenance: &BTreeMap<NodeId, NodeChangeProvenance>,
) -> Option<ConcurrentModificationWarning> {
    let symbol = format_symbol(base);
    let competing_patch = provenance.get(&base.id).cloned();
    let Some(live) = live else {
        return Some(ConcurrentModificationWarning {
            node_id: base.id.clone(),
            symbol,
            name: base.name.clone(),
            file_path: rel_path.to_owned(),
            base_frontier: base_frontier.to_owned(),
            live_frontier: live_frontier.to_owned(),
            change_kind: ConcurrentChangeKind::Deleted,
            base_signature: (!base.contract.signature.is_empty())
                .then(|| base.contract.signature.clone()),
            live_signature: None,
            base_name: Some(base.name.clone()),
            live_name: None,
            base_module: Some(base.module.to_string()),
            live_module: None,
            competing_patch,
            detail: format!("symbol was deleted on live Frontier {live_frontier}"),
        });
    };
    let change_kind = classify_node_change(base, live)?;
    let sig_changed = base.contract.signature != live.contract.signature;
    let detail = match change_kind {
        ConcurrentChangeKind::Moved => format!(
            "symbol moved from {} to {} on live Frontier {live_frontier}",
            base.file_path.as_deref().unwrap_or(&base.module),
            live.file_path.as_deref().unwrap_or(&live.module)
        ),
        ConcurrentChangeKind::Renamed => format!(
            "symbol renamed from '{}' to '{}' on live Frontier {live_frontier}",
            base.name, live.name
        ),
        ConcurrentChangeKind::ContractChanged => {
            format!("symbol signature/contract changed on live Frontier {live_frontier}")
        }
        ConcurrentChangeKind::BodyModified => {
            format!("symbol body was modified concurrently on live Frontier {live_frontier}")
        }
        ConcurrentChangeKind::Deleted | ConcurrentChangeKind::AddedConcurrently => String::new(),
    };
    Some(ConcurrentModificationWarning {
        node_id: base.id.clone(),
        symbol,
        name: base.name.clone(),
        file_path: rel_path.to_owned(),
        base_frontier: base_frontier.to_owned(),
        live_frontier: live_frontier.to_owned(),
        change_kind,
        base_signature: sig_changed.then(|| base.contract.signature.clone()),
        live_signature: sig_changed.then(|| live.contract.signature.clone()),
        base_name: (base.name != live.name).then(|| base.name.clone()),
        live_name: (base.name != live.name).then(|| live.name.clone()),
        base_module: (base.module != live.module).then(|| base.module.to_string()),
        live_module: (base.module != live.module).then(|| live.module.to_string()),
        competing_patch,
        detail,
    })
}

fn collect_referenced_node_ids(op: &GraphOp, assumes: &[Assumption]) -> BTreeSet<NodeId> {
    let mut refs: BTreeSet<NodeId> = BTreeSet::new();
    match op {
        GraphOp::AddNode { node } => {
            for edge in &node.edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            for id in extract_span_refs(&node.symbol_spans) {
                refs.insert(id);
            }
            for id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
                refs.insert(id);
            }
        }
        GraphOp::MutateBody {
            new_edges,
            new_symbol_spans,
            ..
        } => {
            for edge in new_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = new_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
        }
        GraphOp::ChangeContract {
            new_contract,
            new_edges,
            new_symbol_spans,
            ..
        } => {
            for edge in new_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = new_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
            for id in extract_contract_refs(new_contract, new_symbol_spans.is_some()) {
                refs.insert(id);
            }
        }
        GraphOp::ResolveSuperposition {
            unified_contract,
            unified_edges,
            unified_symbol_spans,
            ..
        } => {
            for edge in unified_edges {
                if !edge.to.starts_with("effect:") {
                    refs.insert(edge.to.to_string());
                }
            }
            if let Some(spans) = unified_symbol_spans {
                for id in extract_span_refs(spans) {
                    refs.insert(id);
                }
            }
            for id in extract_contract_refs(unified_contract, unified_symbol_spans.is_some()) {
                refs.insert(id);
            }
        }
        GraphOp::RemoveNode { .. }
        | GraphOp::RenameSymbol { .. }
        | GraphOp::MoveNode { .. }
        | GraphOp::SetProjection { .. } => {}
    }
    for assumption in filter_assumes_for_ops(assumes, std::slice::from_ref(op)) {
        if let Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } =
            assumption
        {
            refs.insert(node_id);
        }
    }
    refs.remove(op.target_node_id());
    refs
}

fn caller_label(op: &GraphOp, graph: &SemanticGraph) -> String {
    match op {
        GraphOp::AddNode { node } => format_symbol(node),
        _ => graph
            .get_node(op.target_node_id())
            .map_or_else(|| op.target_node_id().to_owned(), format_symbol),
    }
}

/// Evaluate a single-file lens edit against effective base Frontiers and the live Frontier
/// without acquiring any write locks or mutating `.ket/`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lens_check_edit<F>(
    registry: &LanguageRegistry,
    live_frontier: &str,
    live_graph: &SemanticGraph,
    active_superpositions: &[SuperpositionNode],
    node_provenance: &BTreeMap<NodeId, NodeChangeProvenance>,
    via_daemon: bool,
    req: &LensCheckEditRequest,
    load_base_frontier: F,
) -> Result<LensCheckEditReport, String>
where
    F: Fn(&str) -> Result<Option<SemanticGraph>, String>,
{
    ket_core::validate_relative_path(&req.rel_path)
        .map_err(|e| format!("Unsafe lens path {}: {e}", req.rel_path))?;

    let mut known_file_node_ids: BTreeSet<NodeId> = req.base_file_nodes.keys().cloned().collect();
    known_file_node_ids.extend(req.preserved_node_bases.keys().cloned());

    let mut active_sups_by_node: BTreeMap<NodeId, SuperpositionDetail> = BTreeMap::new();
    for sup in active_superpositions {
        if known_file_node_ids.contains(&sup.node_id)
            || sup.base.file_path.as_deref() == Some(req.rel_path.as_str())
        {
            active_sups_by_node.insert(sup.node_id.clone(), SuperpositionDetail::from_node(sup));
        }
    }

    let untouched_lazy = req.file_sha512.is_none() && req.is_lazy_asset;
    let untouched_clean = req.file_sha512 == req.expected_file_hash
        && req.preserved_node_bases.is_empty()
        && req.preserved_file_base.is_none();
    if untouched_lazy || untouched_clean {
        let sups: Vec<SuperpositionDetail> = active_sups_by_node.into_values().collect();
        let clean = sups.is_empty();
        return Ok(LensCheckEditReport {
            ok: clean,
            clean,
            file: req.rel_path.clone(),
            base_frontier: req.base_frontier.clone(),
            live_frontier: live_frontier.to_owned(),
            via_daemon,
            concurrent_modifications: Vec::new(),
            contract_drifts: Vec::new(),
            active_superpositions: sups,
        });
    }

    let mut base_graphs: BTreeMap<FrontierId, SemanticGraph> = BTreeMap::new();
    for fid in req.referenced_base_frontiers() {
        if fid == live_frontier {
            base_graphs.insert(fid, live_graph.clone());
        } else if let Some(graph) = load_base_frontier(&fid)? {
            base_graphs.insert(fid, graph);
        }
    }

    let mut planning_graph = base_graphs
        .get(&req.base_frontier)
        .cloned()
        .unwrap_or_else(|| live_graph.clone());
    if let Some(ref pfb) = req.preserved_file_base {
        if let Some(pfb_graph) = base_graphs.get(&pfb.base_frontier) {
            for nid in req.base_file_nodes.keys() {
                if let Some(node) = pfb_graph.get_node(nid) {
                    planning_graph.upsert_node(node.clone());
                }
            }
            if let Some(asset) = pfb_graph.find_asset_by_path(&req.rel_path) {
                planning_graph.upsert_node(asset.clone());
            }
        }
    }
    for (nid, pb) in &req.preserved_node_bases {
        if let Some(node) = base_graphs
            .get(&pb.base_frontier)
            .and_then(|g| g.get_node(nid))
        {
            planning_graph.upsert_node(node.clone());
        }
    }

    let file_manifest = req.to_single_file_manifest();
    let mut concurrent_by_node: BTreeMap<NodeId, ConcurrentModificationWarning> = BTreeMap::new();
    let mut drifts_by_callee: BTreeMap<NodeId, ContractDriftWarning> = BTreeMap::new();

    let large_binary = req.file_sha512.is_some() && req.file_content_b64.is_none();
    if large_binary {
        for nid in &known_file_node_ids {
            if active_sups_by_node.contains_key(nid) {
                continue;
            }
            let eff_base = file_manifest.effective_node_base_frontier(nid, &req.rel_path);
            let eff_graph = base_graphs.get(eff_base).unwrap_or(&planning_graph);
            if let Some(base_node) = eff_graph.get_node(nid) {
                let live_node = live_graph.get_node(nid);
                let matches_live = live_node.is_some_and(|live| {
                    live.blob_ref
                        .as_ref()
                        .is_some_and(|b| req.file_sha512.as_deref() == Some(b.sha512.as_str()))
                });
                if !matches_live {
                    if let Some(warn) = build_concurrent_warning(
                        base_node,
                        live_node,
                        &req.rel_path,
                        eff_base,
                        live_frontier,
                        node_provenance,
                    ) {
                        concurrent_by_node.insert(nid.clone(), warn);
                    }
                }
            }
        }
    } else {
        let decoded_bytes = req
            .file_content_b64
            .as_deref()
            .map(|b64| {
                B64.decode(b64)
                    .map_err(|e| format!("Invalid fileContentB64 for {}: {e}", req.rel_path))
            })
            .transpose()?;
        let codecs = StorageCodecRegistry::default();
        match plan_file_with_store(
            registry,
            &planning_graph,
            Some(live_graph),
            &file_manifest,
            &req.rel_path,
            decoded_bytes.as_deref(),
            None,
            &codecs,
        ) {
            Ok(edit) => {
                let self_modified_ids: BTreeSet<&str> =
                    edit.ops.iter().map(GraphOp::target_node_id).collect();
                for op in &edit.ops {
                    let target_id = op.target_node_id();
                    if let Some(sup) = active_superpositions
                        .iter()
                        .find(|s| s.node_id == target_id)
                    {
                        active_sups_by_node
                            .insert(sup.node_id.clone(), SuperpositionDetail::from_node(sup));
                    }

                    let eff_base =
                        effective_op_base_frontier(&file_manifest, Some(&req.rel_path), op);
                    let eff_base_graph = base_graphs.get(&eff_base).unwrap_or(&planning_graph);

                    if !active_sups_by_node.contains_key(target_id) {
                        if let GraphOp::AddNode { node } = op {
                            let colliding_live = live_graph.get_node(&node.id).or_else(|| {
                                live_graph
                                    .get_nodes_by_module(&node.module)
                                    .into_iter()
                                    .find(|live| {
                                        live.name == node.name
                                            && live.kind == node.kind
                                            && eff_base_graph.get_node(&live.id).is_none()
                                    })
                            });
                            if let Some(live) = colliding_live {
                                if !op_matches_live_node(op, live, live_graph) {
                                    let sig_diff =
                                        live.contract.signature != node.contract.signature;
                                    concurrent_by_node.insert(
                                        live.id.clone(),
                                        ConcurrentModificationWarning {
                                            node_id: live.id.clone(),
                                            symbol: format_symbol(live),
                                            name: live.name.clone(),
                                            file_path: req.rel_path.clone(),
                                            base_frontier: eff_base.clone(),
                                            live_frontier: live_frontier.to_owned(),
                                            change_kind:
                                                ConcurrentChangeKind::AddedConcurrently,
                                            base_signature: sig_diff
                                                .then(|| node.contract.signature.clone()),
                                            live_signature: sig_diff
                                                .then(|| live.contract.signature.clone()),
                                            base_name: None,
                                            live_name: Some(live.name.clone()),
                                            base_module: None,
                                            live_module: Some(live.module.to_string()),
                                            competing_patch: node_provenance
                                                .get(&live.id)
                                                .cloned(),
                                            detail: format!(
                                                "symbol '{}' was also added on live Frontier {live_frontier}",
                                                live.name
                                            ),
                                        },
                                    );
                                }
                            }
                        } else {
                            let base_node = eff_base_graph
                                .get_node(target_id)
                                .or_else(|| planning_graph.get_node(target_id));
                            let live_node = live_graph.get_node(target_id);
                            if let Some(base) = base_node {
                                let skip_delete_vs_delete =
                                    matches!(op, GraphOp::RemoveNode { .. }) && live_node.is_none();
                                let already_matches_live = live_node
                                    .is_some_and(|live| op_matches_live_node(op, live, live_graph));
                                if !skip_delete_vs_delete && !already_matches_live {
                                    if let Some(warn) = build_concurrent_warning(
                                        base,
                                        live_node,
                                        &req.rel_path,
                                        &eff_base,
                                        live_frontier,
                                        node_provenance,
                                    ) {
                                        concurrent_by_node.insert(target_id.to_owned(), warn);
                                    }
                                }
                            }
                        }
                    }

                    let caller = caller_label(op, &planning_graph);
                    for callee_id in collect_referenced_node_ids(op, &edit.assumes) {
                        if self_modified_ids.contains(callee_id.as_str()) {
                            continue;
                        }
                        let Some(base_callee) = eff_base_graph
                            .get_node(&callee_id)
                            .or_else(|| planning_graph.get_node(&callee_id))
                        else {
                            continue;
                        };
                        let live_callee = live_graph.get_node(&callee_id);
                        match live_callee {
                            None => {
                                let entry = drifts_by_callee
                                    .entry(callee_id.clone())
                                    .or_insert_with(|| ContractDriftWarning {
                                        callee_node_id: callee_id.clone(),
                                        callee_symbol: format_symbol(base_callee),
                                        callee_name: base_callee.name.clone(),
                                        callee_file_path: base_callee
                                            .file_path
                                            .as_deref()
                                            .map(str::to_owned),
                                        referenced_by: Vec::new(),
                                        base_frontier: eff_base.clone(),
                                        live_frontier: live_frontier.to_owned(),
                                        base_signature: base_callee.contract.signature.clone(),
                                        live_signature: None,
                                        removed: true,
                                        competing_patch: node_provenance.get(&callee_id).cloned(),
                                        detail: format!(
                                            "referenced symbol was removed on live Frontier {live_frontier}"
                                        ),
                                    });
                                if !entry.referenced_by.contains(&caller) {
                                    entry.referenced_by.push(caller.clone());
                                }
                            }
                            Some(live_c) => {
                                let contract_drifted = hash_contract(&base_callee.contract)
                                    != hash_contract(&live_c.contract);
                                let renamed = base_callee.name != live_c.name;
                                if contract_drifted || renamed {
                                    let detail = if renamed && contract_drifted {
                                        format!(
                                            "renamed '{}' -> '{}' and contract changed on live Frontier {live_frontier}",
                                            base_callee.name, live_c.name
                                        )
                                    } else if renamed {
                                        format!(
                                            "renamed '{}' -> '{}' on live Frontier {live_frontier}",
                                            base_callee.name, live_c.name
                                        )
                                    } else {
                                        format!(
                                            "signature/contract changed on live Frontier {live_frontier}"
                                        )
                                    };
                                    let entry = drifts_by_callee
                                        .entry(callee_id.clone())
                                        .or_insert_with(|| ContractDriftWarning {
                                            callee_node_id: callee_id.clone(),
                                            callee_symbol: format_symbol(base_callee),
                                            callee_name: live_c.name.clone(),
                                            callee_file_path: live_c
                                                .file_path
                                                .as_deref()
                                                .or(base_callee.file_path.as_deref())
                                                .map(str::to_owned),
                                            referenced_by: Vec::new(),
                                            base_frontier: eff_base.clone(),
                                            live_frontier: live_frontier.to_owned(),
                                            base_signature: base_callee.contract.signature.clone(),
                                            live_signature: Some(live_c.contract.signature.clone()),
                                            removed: false,
                                            competing_patch: node_provenance
                                                .get(&callee_id)
                                                .cloned(),
                                            detail,
                                        });
                                    if !entry.referenced_by.contains(&caller) {
                                        entry.referenced_by.push(caller.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {
                for nid in &known_file_node_ids {
                    if active_sups_by_node.contains_key(nid) {
                        continue;
                    }
                    let eff_base = file_manifest.effective_node_base_frontier(nid, &req.rel_path);
                    let eff_graph = base_graphs.get(eff_base).unwrap_or(&planning_graph);
                    if let Some(base_node) = eff_graph.get_node(nid) {
                        if let Some(warn) = build_concurrent_warning(
                            base_node,
                            live_graph.get_node(nid),
                            &req.rel_path,
                            eff_base,
                            live_frontier,
                            node_provenance,
                        ) {
                            concurrent_by_node.insert(nid.clone(), warn);
                        }
                    }
                }
            }
        }
    }

    let concurrent_modifications: Vec<ConcurrentModificationWarning> =
        concurrent_by_node.into_values().collect();
    let contract_drifts: Vec<ContractDriftWarning> = drifts_by_callee.into_values().collect();
    let active_superpositions_out: Vec<SuperpositionDetail> =
        active_sups_by_node.into_values().collect();
    let clean = concurrent_modifications.is_empty()
        && contract_drifts.is_empty()
        && active_superpositions_out.is_empty();

    Ok(LensCheckEditReport {
        ok: clean,
        clean,
        file: req.rel_path.clone(),
        base_frontier: req.base_frontier.clone(),
        live_frontier: live_frontier.to_owned(),
        via_daemon,
        concurrent_modifications,
        contract_drifts,
        active_superpositions: active_superpositions_out,
    })
}

/// Evaluate a single-file lens edit strictly read-only against `.ket/` on disk without acquiring
/// `.ket/lock` or mutating `.ket/` state (offline fallback when no `ket daemon` runs).
pub fn check_lens_edit_offline(
    store_root: &Path,
    req: &LensCheckEditRequest,
) -> Result<LensCheckEditReport, String> {
    let snapshot = ReadOnlyWorkspaceSnapshot::load(store_root)?;
    let registry = match crate::plugins::registry_for(
        &snapshot.graph,
        crate::plugins::Operation::Edit,
        std::slice::from_ref(&req.rel_path),
        true,
    )? {
        Some(registry) => registry,
        None => super::offline_registry(store_root)?,
    };
    let provenance = compute_node_provenance(
        &snapshot.log_entries,
        &snapshot.excised_patch_ids,
        &snapshot.frontier_tips,
    );
    evaluate_lens_check_edit(
        &registry,
        &snapshot.frontier,
        &snapshot.graph,
        &snapshot.active_superpositions,
        &provenance,
        false,
        req,
        |fid| snapshot.load_frontier_graph(&registry, fid),
    )
}
