//! Safe concurrent two-phase mark-and-sweep garbage collection, upload-in-progress
//! leases, and crypto-shredding coordination for local `.ket/` stores.

use crate::checkpoint_codec::{
    decode_compact_checkpoint, encode_compact_checkpoint, is_compact_checkpoint_bytes,
};
use crate::object_pack::{
    build_and_write_object_pack, is_valid_sha384_hex, ObjectPackIndex, PackHeaderMode,
};
use crate::object_store::{validate_checkpoint_label, CheckpointPrefixCache, FrontierCheckpoint};
use crate::workspace::{LocalLensManifest, PersistedKetConfig, WorkspaceState};
use crate::{write_atomic, ContentObjectStore, KetWorkspaceServer};
use ket_core::{BlobRef, CausalDag, CausalPatch, GraphOp, SemanticNode, WitnessIndex};
use ket_crypto::change_set::{
    member_patch_digest, merkle_leaf_hash, verify_mixed_audit_log_integrity, AuditLogEntry,
    ExcisedLeafTombstone, MemberPatchPayload, RepositoryBinding, ShreddedLogEntryV2,
    AUDIT_LOG_SCHEMA_VERSION_V2,
};
use ket_crypto::persistence::{ensure_directory, WorkspaceLock};
use ket_crypto::{
    schema, ActorKeyPair, KeyRegistry, KeyringManifest, LmsReleaseAttestation,
    ShreddedScopeRecord, SlsaProvenanceBundle,
};
use ket_lang::{
    legacy_binary_asset_digest, prune_cache_dir_to_recent, validate_sha512_hex, ChunkPackIndex,
    ChunkStore,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default two-phase GC grace window in seconds (1 hour).
pub const DEFAULT_GC_GRACE_SECS: u64 = 3600;
/// Default retention window for retired proposals in seconds (24 hours).
pub const DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS: u64 = 86_400;
/// Default lease TTL in seconds for active upload/ingest streams (1 hour).
pub const DEFAULT_UPLOAD_LEASE_TTL_SECS: u64 = 3600;

/// Classification category for unreachable objects reported by GC dry-run and sweep passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcCategory {
    AbandonedUploads,
    OrphanedChunks,
    ExpiredProposals,
    ExcisedPatches,
}

/// Object count and byte total for a single [`GcCategory`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcCategorySummary {
    pub objects: usize,
    pub bytes: u64,
}

impl GcCategorySummary {
    const fn add(&mut self, bytes: u64) {
        self.objects = self.objects.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
    }
}

/// Categorized reclaimable or swept totals required by `--dry-run` and GC audit reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcCategoryBreakdown {
    pub abandoned_uploads: GcCategorySummary,
    pub orphaned_chunks: GcCategorySummary,
    pub expired_proposals: GcCategorySummary,
    pub excised_patches: GcCategorySummary,
}

impl GcCategoryBreakdown {
    /// Add a single object of `bytes` to the slot matching `category`.
    pub const fn record(&mut self, category: GcCategory, bytes: u64) {
        match category {
            GcCategory::AbandonedUploads => self.abandoned_uploads.add(bytes),
            GcCategory::OrphanedChunks => self.orphaned_chunks.add(bytes),
            GcCategory::ExpiredProposals => self.expired_proposals.add(bytes),
            GcCategory::ExcisedPatches => self.excised_patches.add(bytes),
        }
    }

    /// Total object count across all four categories.
    pub const fn total_objects(&self) -> usize {
        self.abandoned_uploads.objects
            + self.orphaned_chunks.objects
            + self.expired_proposals.objects
            + self.excised_patches.objects
    }

    /// Total bytes across all four categories.
    pub const fn total_bytes(&self) -> u64 {
        self.abandoned_uploads.bytes
            + self.orphaned_chunks.bytes
            + self.expired_proposals.bytes
            + self.excised_patches.bytes
    }
}

/// Options controlling a local `ket gc` pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcOptions {
    pub dry_run: bool,
    pub grace_secs: u64,
    #[serde(default)]
    pub compact: bool,
    #[serde(default)]
    pub shred_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shred_reason: Option<String>,
    #[serde(default = "default_retired_proposal_retention_secs")]
    pub retired_proposal_retention_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix: Option<u64>,
}

const fn default_retired_proposal_retention_secs() -> u64 {
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            grace_secs: DEFAULT_GC_GRACE_SECS,
            compact: false,
            shred_scopes: Vec::new(),
            shred_reason: None,
            retired_proposal_retention_secs: DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS,
            now_unix: None,
        }
    }
}

/// Structured report returned by local `ket gc` runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcReport {
    pub dry_run: bool,
    pub grace_secs: u64,
    pub evaluated_at_unix: u64,
    pub live_objects: usize,
    pub live_bytes: u64,
    pub marked_objects: usize,
    pub marked_bytes: u64,
    pub pending_grace_objects: usize,
    pub pending_grace_bytes: u64,
    pub swept_objects: usize,
    pub swept_bytes: u64,
    pub reclaimable: GcCategoryBreakdown,
    pub swept: GcCategoryBreakdown,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shredded_scopes: Vec<ShreddedScopeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_checkpoints: Vec<String>,
    pub active_leases: usize,
    pub expired_leases_cleaned: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub sealed_log_entries: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub packed_loose_objects: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pruned_cache_entries: usize,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub pruned_cache_bytes: u64,
}

/// Active upload-in-progress lease preventing concurrent GC from deleting newly written
/// chunks, manifests, or objects before a push/land transaction commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadLease {
    pub lease_id: String,
    pub owner: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub object_hashes: BTreeSet<String>,
    #[serde(default)]
    pub chunk_hashes: BTreeSet<String>,
    #[serde(default)]
    pub manifest_hashes: BTreeSet<String>,
}

/// RAII guard that removes a local upload lease when dropped.
#[derive(Debug)]
pub struct UploadLeaseGuard {
    store_root: PathBuf,
    lease_id: String,
    released: bool,
}

impl UploadLeaseGuard {
    /// Unique identifier of this active upload lease.
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Explicitly release the upload lease before drop.
    pub fn release(mut self) -> Result<(), String> {
        self.released = true;
        release_upload_lease(&self.store_root, &self.lease_id)
    }
}

impl Drop for UploadLeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = release_upload_lease(&self.store_root, &self.lease_id);
        }
    }
}

/// Record of a retired proposal whose exclusively-referenced objects are retained until
/// `retired_proposal_retention_secs` expires and then reclaimed under `expired_proposals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetiredProposalRecord {
    pub slug: String,
    pub retired_at_unix: u64,
    #[serde(default)]
    pub patch_ids: Vec<String>,
    #[serde(default)]
    pub chunk_hashes: BTreeSet<String>,
    #[serde(default)]
    pub manifest_hashes: BTreeSet<String>,
    #[serde(default)]
    pub object_hashes: BTreeSet<String>,
}

/// Association between a confidentiality scope and ciphertext object/chunk addresses so
/// crypto-shredding can drive physical ciphertext purging during GC sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCiphertextIndex {
    #[serde(default)]
    pub by_scope: BTreeMap<String, ScopeCiphertextRefs>,
}

/// Content-addressed ciphertext references linked to a confidentiality scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeCiphertextRefs {
    #[serde(default)]
    pub object_hashes: BTreeSet<String>,
    #[serde(default)]
    pub chunk_hashes: BTreeSet<String>,
    #[serde(default)]
    pub manifest_hashes: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcMarkEntry {
    marked_at_unix: u64,
    category: GcCategory,
    byte_len: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcMarkState {
    #[serde(default)]
    marks: BTreeMap<String, GcMarkEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LocalObjectKind {
    NodeBlob {
        hash: String,
        path: PathBuf,
    },
    ObjectPack {
        hash: String,
        path: PathBuf,
        blob_hashes: Vec<String>,
    },
    LegacyBin {
        hash: String,
        path: PathBuf,
    },
    ChunkManifest {
        hash: String,
        path: PathBuf,
    },
    Chunk {
        hash: String,
        path: PathBuf,
    },
    ChunkPack {
        hash: String,
        path: PathBuf,
        chunk_hashes: Vec<String>,
        manifest_hashes: Vec<String>,
    },
}

impl LocalObjectKind {
    fn mark_key(&self) -> String {
        match self {
            Self::NodeBlob { hash, .. } => format!("blob:{hash}.json"),
            Self::ObjectPack { hash, .. } => format!("pack:{hash}.kpack"),
            Self::LegacyBin { hash, .. } => format!("bin:{hash}.bin"),
            Self::ChunkManifest { hash, .. } => format!("manifest:{hash}.json"),
            Self::Chunk { hash, .. } => format!("chunk:{hash}.chunk"),
            Self::ChunkPack { hash, .. } => format!("chunk_pack:{hash}.kcpack"),
        }
    }

    fn path(&self) -> &Path {
        match self {
            Self::NodeBlob { path, .. }
            | Self::ObjectPack { path, .. }
            | Self::LegacyBin { path, .. }
            | Self::ChunkManifest { path, .. }
            | Self::Chunk { path, .. }
            | Self::ChunkPack { path, .. } => path,
        }
    }

    const fn delete_order(&self) -> u8 {
        match self {
            Self::ChunkManifest { .. } => 0,
            Self::NodeBlob { .. } | Self::ObjectPack { .. } => 1,
            Self::LegacyBin { .. } => 2,
            Self::Chunk { .. } | Self::ChunkPack { .. } => 3,
        }
    }
}

#[derive(Debug, Default)]
struct LiveRootSet {
    node_blobs: BTreeSet<String>,
    legacy_bins: BTreeSet<String>,
    manifests: BTreeSet<String>,
    chunks: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct CandidateSets {
    abandoned_uploads: LiveRootSet,
    expired_proposals: LiveRootSet,
    excised_patches: LiveRootSet,
}

impl LiveRootSet {
    fn contains(&self, obj: &LocalObjectKind) -> bool {
        match obj {
            LocalObjectKind::NodeBlob { hash, .. } => self.node_blobs.contains(hash),
            LocalObjectKind::ObjectPack { blob_hashes, .. } => {
                blob_hashes.iter().any(|h| self.node_blobs.contains(h))
            }
            LocalObjectKind::LegacyBin { hash, .. } => self.legacy_bins.contains(hash),
            LocalObjectKind::ChunkManifest { hash, .. } => self.manifests.contains(hash),
            LocalObjectKind::Chunk { hash, .. } => self.chunks.contains(hash),
            LocalObjectKind::ChunkPack {
                chunk_hashes,
                manifest_hashes,
                ..
            } => {
                chunk_hashes.iter().any(|h| self.chunks.contains(h))
                    || manifest_hashes.iter().any(|h| self.manifests.contains(h))
            }
        }
    }

    fn record_blob_ref(&mut self, chunk_store: &ChunkStore, blob_ref: &BlobRef) {
        if let Some(manifest_hash) = blob_ref.chunk_manifest.as_deref() {
            self.record_manifest_closure(chunk_store, manifest_hash);
        }
    }

    fn record_manifest_closure(&mut self, chunk_store: &ChunkStore, manifest_hash: &str) {
        if validate_sha512_hex(manifest_hash).is_err() {
            return;
        }
        self.manifests.insert(manifest_hash.to_string());
        if let Ok((manifests, chunks)) = chunk_store.collect_closure_for_manifest(manifest_hash) {
            self.manifests.extend(manifests);
            self.chunks.extend(chunks);
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn gc_dir(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join("gc")
}

fn leases_dir(store_root: &Path) -> PathBuf {
    gc_dir(store_root).join("leases")
}

fn marks_path(store_root: &Path) -> PathBuf {
    gc_dir(store_root).join("marks.json")
}

fn retired_proposals_path(store_root: &Path) -> PathBuf {
    gc_dir(store_root).join("retired_proposals.json")
}

fn scope_objects_path(store_root: &Path) -> PathBuf {
    gc_dir(store_root).join("scope_objects.json")
}

fn validate_lease_id(lease_id: &str) -> Result<(), String> {
    if lease_id.is_empty()
        || lease_id.len() > 128
        || !lease_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid upload lease id '{lease_id}'"));
    }
    Ok(())
}

/// Acquire or refresh a local upload-in-progress lease pinning `object_hashes`,
/// `chunk_hashes`, and `manifest_hashes` against concurrent GC sweeps.
pub fn acquire_upload_lease(
    store_root: &Path,
    owner: &str,
    ttl_secs: u64,
    object_hashes: BTreeSet<String>,
    chunk_hashes: BTreeSet<String>,
    manifest_hashes: BTreeSet<String>,
    now_unix: Option<u64>,
) -> Result<(UploadLease, UploadLeaseGuard), String> {
    let mut rand_bytes = [0u8; 12];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut rand_bytes)
        .map_err(|e| format!("Failed to generate upload lease id: {e}"))?;
    let lease_id = format!("lease_{}", hex::encode(rand_bytes));
    let now = now_unix.unwrap_or_else(unix_now);
    let lease = UploadLease {
        lease_id: lease_id.clone(),
        owner: owner.to_string(),
        created_at_unix: now,
        expires_at_unix: now.saturating_add(ttl_secs),
        object_hashes,
        chunk_hashes,
        manifest_hashes,
    };
    write_upload_lease(store_root, &lease)?;
    let guard = UploadLeaseGuard {
        store_root: store_root.to_path_buf(),
        lease_id,
        released: false,
    };
    Ok((lease, guard))
}

/// Persist an explicit [`UploadLease`] under `.ket/gc/leases/<lease_id>.json`.
pub fn write_upload_lease(store_root: &Path, lease: &UploadLease) -> Result<(), String> {
    validate_lease_id(&lease.lease_id)?;
    let dir = leases_dir(store_root);
    ensure_directory(&dir)?;
    let path = dir.join(format!("{}.json", lease.lease_id));
    let encoded = serde_json::to_vec_pretty(lease).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)
}

/// Release and remove a local upload lease by `lease_id`.
pub fn release_upload_lease(store_root: &Path, lease_id: &str) -> Result<(), String> {
    validate_lease_id(lease_id)?;
    let path = leases_dir(store_root).join(format!("{lease_id}.json"));
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to release upload lease {lease_id}: {e}")),
    }
}

/// List all persisted local upload leases (both active and expired).
pub fn list_upload_leases(store_root: &Path) -> Result<Vec<UploadLease>, String> {
    let dir = leases_dir(store_root);
    if !dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(Vec::new());
    }
    let mut leases = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let lease: UploadLease =
            serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        leases.push(lease);
    }
    leases.sort_by(|a, b| a.lease_id.cmp(&b.lease_id));
    Ok(leases)
}

/// Record a retired proposal so its exclusive chunks are retained for
/// `retired_proposal_retention_secs` and later categorized under `expired_proposals`.
pub fn record_retired_proposal(
    store_root: &Path,
    record: RetiredProposalRecord,
) -> Result<(), String> {
    let path = retired_proposals_path(store_root);
    let mut records = load_retired_proposals(store_root)?;
    records.retain(|r| r.slug != record.slug);
    records.push(record);
    let encoded = serde_json::to_vec_pretty(&records).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)
}

/// Record ciphertext object/chunk/manifest hashes associated with a confidentiality scope
/// so crypto-shredding can classify and purge them on subsequent GC sweeps.
pub fn record_scope_ciphertext_refs(
    store_root: &Path,
    scope_id: &str,
    refs: ScopeCiphertextRefs,
) -> Result<(), String> {
    ket_core::validate_scope_id(scope_id)?;
    let path = scope_objects_path(store_root);
    let mut index = load_scope_ciphertext_index(store_root)?;
    let entry = index.by_scope.entry(scope_id.to_string()).or_default();
    entry.object_hashes.extend(refs.object_hashes);
    entry.chunk_hashes.extend(refs.chunk_hashes);
    entry.manifest_hashes.extend(refs.manifest_hashes);
    let encoded = serde_json::to_vec_pretty(&index).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)
}

/// Pin an RFC 8554 LMS/HSS release attestation under `.ket/releases/` so local GC preserves
/// its referenced frontier checkpoint and chunks.
pub fn pin_release_attestation_for_gc(
    store_root: &Path,
    attestation: &LmsReleaseAttestation,
) -> Result<PathBuf, String> {
    let dir = store_root.join(".ket").join("releases");
    ensure_directory(&dir)?;
    let safe_tag: String = attestation
        .manifest
        .release_tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let filename = if safe_tag.is_empty() {
        "release.json".to_string()
    } else {
        format!("{safe_tag}.json")
    };
    let path = dir.join(filename);
    let encoded = serde_json::to_vec_pretty(attestation).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)?;
    Ok(path)
}

/// Pin an exported SLSA v1.0 provenance bundle under `.ket/provenance/` so local GC preserves
/// its referenced frontier and release snapshots.
pub fn pin_provenance_bundle_for_gc(
    store_root: &Path,
    name: &str,
    bundle: &SlsaProvenanceBundle,
) -> Result<PathBuf, String> {
    validate_checkpoint_label(name)?;
    let dir = store_root.join(".ket").join("provenance");
    ensure_directory(&dir)?;
    let path = dir.join(format!("{name}.json"));
    let encoded = serde_json::to_vec_pretty(bundle).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)?;
    Ok(path)
}

fn load_retired_proposals(store_root: &Path) -> Result<Vec<RetiredProposalRecord>, String> {
    let path = retired_proposals_path(store_root);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(Vec::new());
    }
    let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_scope_ciphertext_index(store_root: &Path) -> Result<ScopeCiphertextIndex, String> {
    let path = scope_objects_path(store_root);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(ScopeCiphertextIndex::default());
    }
    let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn load_mark_state(store_root: &Path) -> Result<GcMarkState, String> {
    let path = marks_path(store_root);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(GcMarkState::default());
    }
    let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn save_mark_state(store_root: &Path, state: &GcMarkState) -> Result<(), String> {
    let path = marks_path(store_root);
    let encoded = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    write_atomic(&path, &encoded)
}

pub(crate) fn load_pinned_release_frontiers(store_root: &Path) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let mut frontier_ids = BTreeSet::new();
    let mut graph_roots = BTreeSet::new();
    let ket_dir = store_root.join(".ket");

    let releases_dir = ket_dir.join("releases");
    if releases_dir.try_exists().map_err(|e| e.to_string())? && releases_dir.is_dir() {
        for entry in fs::read_dir(&releases_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path) {
                if let Ok(att) = serde_json::from_slice::<LmsReleaseAttestation>(&raw) {
                    frontier_ids.insert(att.manifest.frontier_id.clone());
                    if let Some((_, fid)) = att.manifest.frontier_id.rsplit_once('@') {
                        frontier_ids.insert(fid.to_string());
                    }
                    graph_roots.insert(att.manifest.graph_sha512);
                }
            }
        }
    }

    let prov_dir = ket_dir.join("provenance");
    if prov_dir.try_exists().map_err(|e| e.to_string())? && prov_dir.is_dir() {
        for entry in fs::read_dir(&prov_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path) {
                if let Ok(bundle) = serde_json::from_slice::<SlsaProvenanceBundle>(&raw) {
                    if let Some(fid) = bundle
                        .predicate
                        .build_definition
                        .external_parameters
                        .get("frontierId")
                    {
                        frontier_ids.insert(fid.clone());
                    }
                    for subj in &bundle.subject {
                        if let Some(root) = subj.digest.get("sha512") {
                            graph_roots.insert(root.clone());
                        }
                    }
                    for att in &bundle.release_attestations {
                        frontier_ids.insert(att.manifest.frontier_id.clone());
                        if let Some((_, fid)) = att.manifest.frontier_id.rsplit_once('@') {
                            frontier_ids.insert(fid.to_string());
                        }
                        graph_roots.insert(att.manifest.graph_sha512.clone());
                    }
                }
            }
        }
    }

    Ok((frontier_ids, graph_roots))
}

fn enumerate_local_objects(
    store_root: &Path,
    store: &ContentObjectStore,
) -> Result<Vec<(LocalObjectKind, u64)>, String> {
    let mut out = Vec::new();
    let objects_dir = store_root.join(".ket").join("objects");
    if !objects_dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(out);
    }
    let chunks_dir = store.chunk_store().chunks_dir().to_path_buf();
    let manifests_dir = store.chunk_store().manifests_dir().to_path_buf();
    let chunk_packs_dir = store.chunk_store().packs_dir().to_path_buf();
    let packs_dir = store.packs_dir().to_path_buf();
    let schema_file = objects_dir.join("schema.json");

    for shard_entry in fs::read_dir(&objects_dir).map_err(|e| e.to_string())? {
        let shard_entry = shard_entry.map_err(|e| e.to_string())?;
        let shard_path = shard_entry.path();
        if shard_path == schema_file || shard_path == chunks_dir || shard_path == packs_dir {
            continue;
        }
        if !shard_path.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&shard_path).map_err(|e| e.to_string())? {
            let file_entry = file_entry.map_err(|e| e.to_string())?;
            let path = file_entry.path();
            if !path.is_file() {
                continue;
            }
            let len = file_entry.metadata().map_or(0, |m| m.len());
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            match path.extension().and_then(|s| s.to_str()) {
                Some("json") => out.push((
                    LocalObjectKind::NodeBlob {
                        hash: stem.to_string(),
                        path,
                    },
                    len,
                )),
                Some("bin") => out.push((
                    LocalObjectKind::LegacyBin {
                        hash: stem.to_string(),
                        path,
                    },
                    len,
                )),
                _ => {}
            }
        }
    }

    if packs_dir.try_exists().map_err(|e| e.to_string())? && packs_dir.is_dir() {
        for file_entry in fs::read_dir(&packs_dir).map_err(|e| e.to_string())? {
            let file_entry = file_entry.map_err(|e| e.to_string())?;
            let path = file_entry.path();
            if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("kpack") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_valid_sha384_hex(stem) {
                continue;
            }
            let len = file_entry.metadata().map_or(0, |m| m.len());
            let blob_hashes = ObjectPackIndex::open(&path, stem)
                .map_or_default(|idx| idx.blob_hashes_hex());
            out.push((
                LocalObjectKind::ObjectPack {
                    hash: stem.to_string(),
                    path,
                    blob_hashes,
                },
                len,
            ));
        }
    }

    if chunks_dir.try_exists().map_err(|e| e.to_string())? && chunks_dir.is_dir() {
        for shard_entry in fs::read_dir(&chunks_dir).map_err(|e| e.to_string())? {
            let shard_entry = shard_entry.map_err(|e| e.to_string())?;
            let shard_path = shard_entry.path();
            if shard_path == manifests_dir || shard_path == chunk_packs_dir || !shard_path.is_dir()
            {
                continue;
            }
            for file_entry in fs::read_dir(&shard_path).map_err(|e| e.to_string())? {
                let file_entry = file_entry.map_err(|e| e.to_string())?;
                let path = file_entry.path();
                if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("chunk") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let len = file_entry.metadata().map_or(0, |m| m.len());
                out.push((
                    LocalObjectKind::Chunk {
                        hash: stem.to_string(),
                        path,
                    },
                    len,
                ));
            }
        }
    }

    if manifests_dir.try_exists().map_err(|e| e.to_string())? && manifests_dir.is_dir() {
        for shard_entry in fs::read_dir(&manifests_dir).map_err(|e| e.to_string())? {
            let shard_entry = shard_entry.map_err(|e| e.to_string())?;
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() {
                continue;
            }
            for file_entry in fs::read_dir(&shard_path).map_err(|e| e.to_string())? {
                let file_entry = file_entry.map_err(|e| e.to_string())?;
                let path = file_entry.path();
                if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let len = file_entry.metadata().map_or(0, |m| m.len());
                out.push((
                    LocalObjectKind::ChunkManifest {
                        hash: stem.to_string(),
                        path,
                    },
                    len,
                ));
            }
        }
    }

    if chunk_packs_dir.try_exists().map_err(|e| e.to_string())? && chunk_packs_dir.is_dir() {
        for file_entry in fs::read_dir(&chunk_packs_dir).map_err(|e| e.to_string())? {
            let file_entry = file_entry.map_err(|e| e.to_string())?;
            let path = file_entry.path();
            if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("kcpack") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_sha512_hex(stem).is_err() {
                continue;
            }
            let len = file_entry.metadata().map_or(0, |m| m.len());
            let (chunk_hashes, manifest_hashes) = ChunkPackIndex::open(&path, stem)
                .map_or_else(
                    |_| (Vec::new(), Vec::new()),
                    |idx| (idx.chunk_hashes_hex(), idx.manifest_hashes_hex()),
                );
            out.push((
                LocalObjectKind::ChunkPack {
                    hash: stem.to_string(),
                    path,
                    chunk_hashes,
                    manifest_hashes,
                },
                len,
            ));
        }
    }

    out.sort_by_key(|a| a.0.mark_key());
    Ok(out)
}

fn collect_checkpoint_node_refs(
    store: &ContentObjectStore,
    cp: &FrontierCheckpoint,
    target: &mut LiveRootSet,
) {
    for header in cp.node_headers.values() {
        target.node_blobs.insert(header.blob_hash.clone());
    }
    if let Ok(loaded) = store.load_nodes_for_headers(&cp.node_headers) {
        for (_, node) in loaded {
            if let Some(ref blob_ref) = node.blob_ref {
                target.record_blob_ref(store.chunk_store(), blob_ref);
            } else if let Some(bin_hash) = legacy_binary_asset_digest(&node) {
                target.legacy_bins.insert(bin_hash.to_string());
            }
        }
    } else {
        for header in cp.node_headers.values() {
            if let Ok(node) = store.get_node_blob(&header.blob_hash) {
                if let Some(ref blob_ref) = node.blob_ref {
                    target.record_blob_ref(store.chunk_store(), blob_ref);
                } else if let Some(bin_hash) = legacy_binary_asset_digest(&node) {
                    target.legacy_bins.insert(bin_hash.to_string());
                }
            }
        }
    }
}

fn collect_patch_refs(
    chunk_store: &ChunkStore,
    patch: &ket_core::CausalPatch,
    target: &mut LiveRootSet,
) {
    for op in &patch.mutates {
        if let Some(blob_ref) = op.blob_ref() {
            target.record_blob_ref(chunk_store, blob_ref);
        }
        if let ket_core::GraphOp::AddNode { node } = op {
            if let Some(bin_hash) = legacy_binary_asset_digest(node) {
                target.legacy_bins.insert(bin_hash.to_string());
            }
        }
    }
}

fn classify_unreachable(obj: &LocalObjectKind, candidates: &CandidateSets) -> GcCategory {
    if candidates.excised_patches.contains(obj) {
        GcCategory::ExcisedPatches
    } else if candidates.expired_proposals.contains(obj) {
        GcCategory::ExpiredProposals
    } else if candidates.abandoned_uploads.contains(obj) {
        GcCategory::AbandonedUploads
    } else {
        GcCategory::OrphanedChunks
    }
}

/// Execute reachability-based two-phase mark-and-sweep GC against a local `.ket/` store.
///
/// Acquires `.ket/lock` for the duration of reachability computation and sweeping so concurrent
/// readers/writers never observe torn checkpoints or lost chunks.
pub fn run_local_gc(store_root: &Path, options: &GcOptions) -> Result<GcReport, String> {
    let ket_dir = store_root.join(".ket");
    if !ket_dir.try_exists().map_err(|e| e.to_string())? || !ket_dir.is_dir() {
        return Err("Missing .ket store. Run ket init or specify the workspace root.".into());
    }
    let lock = WorkspaceLock::acquire(&ket_dir)?;
    run_local_gc_locked(store_root, options, Vec::new(), &lock)
}

pub(crate) fn run_local_gc_locked(
    store_root: &Path,
    options: &GcOptions,
    shredded_scopes: Vec<ShreddedScopeRecord>,
    lock: &WorkspaceLock,
) -> Result<GcReport, String> {
    let ket_dir = store_root.join(".ket");
    if crate::transaction::has_pending_journal(&ket_dir) {
        if options.dry_run {
            return Err(
                "Pending transaction. Run ket status to finish recovery before running gc.".into(),
            );
        }
        crate::transaction::Transaction::recover_with_key_home(store_root, None)?;
    }
    let now_unix = options.now_unix.unwrap_or_else(unix_now);
    let store = ContentObjectStore::open_readonly(store_root)?;
    let chunk_store = store.chunk_store();

    let (sealed_audit, _audit_tail, audit_entries) =
        crate::log_pack::open_combined_audit_log_locked(&ket_dir, lock)?;
    let audit_has_v2 = audit_entries.iter().any(AuditLogEntry::is_v2);
    let sealed_audit_len = sealed_audit
        .as_ref()
        .map_or(0, crate::log_pack::SealedAuditLog::entry_count);
    let owned_log_patches: Vec<CausalPatch> = audit_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .collect();
    let log_patches: HashMap<&str, &CausalPatch> = owned_log_patches
        .iter()
        .map(|patch| (patch.id.as_str(), patch))
        .collect();

    let state_path = ket_dir.join("state.json");
    let state: Option<WorkspaceState> = if state_path.try_exists().map_err(|e| e.to_string())? {
        Some(schema::read(&state_path)?)
    } else {
        None
    };

    let empty_excised = BTreeSet::new();
    let excised_ids = state
        .as_ref()
        .map_or(&empty_excised, |s| &s.track.excised_patch_ids);

    let (mut pinned_frontiers, pinned_roots) = load_pinned_release_frontiers(store_root)?;
    if let Some(st) = &state {
        pinned_frontiers.extend(
            st.releases
                .values()
                .map(|r| r.proof.attestation.manifest.frontier_id.clone()),
        );
    }

    let checkpoints_dir = ket_dir.join("checkpoints");
    let mut raw_checkpoints: BTreeMap<String, (PathBuf, FrontierCheckpoint)> = BTreeMap::new();
    if checkpoints_dir.try_exists().map_err(|e| e.to_string())? && checkpoints_dir.is_dir() {
        for entry in fs::read_dir(&checkpoints_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(label) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_checkpoint_label(label).is_err() {
                continue;
            }
            let Some(cp) = store.load_raw_checkpoint(label)? else {
                continue;
            };
            raw_checkpoints.insert(label.to_string(), (path, cp));
        }
    }

    let mut required_checkpoints = BTreeSet::new();
    required_checkpoints.insert("genesis".to_string());
    required_checkpoints.insert("latest".to_string());
    if let Some((_, latest_cp)) = raw_checkpoints.get("latest") {
        if let Some(ref base) = latest_cp.base_checkpoint {
            required_checkpoints.insert(base.clone());
        }
        for delta in &latest_cp.delta_packs {
            required_checkpoints.insert(delta.clone());
        }
        required_checkpoints.insert(latest_cp.frontier_id.clone());
    }
    for (label, (_, cp)) in &raw_checkpoints {
        if pinned_frontiers.contains(label)
            || pinned_frontiers.contains(&cp.frontier_id)
            || pinned_roots.contains(&cp.merkle_root_hex)
        {
            required_checkpoints.insert(label.clone());
            if let Some(ref base) = cp.base_checkpoint {
                required_checkpoints.insert(base.clone());
            }
            for delta in &cp.delta_packs {
                required_checkpoints.insert(delta.clone());
            }
        }
    }

    let mut live = LiveRootSet::default();
    let mut candidates = CandidateSets::default();
    let mut superseded_checkpoints: Vec<(String, PathBuf)> = Vec::new();

    for (label, (path, cp)) in &raw_checkpoints {
        let is_superseded_by_excision = !required_checkpoints.contains(label)
            && !excised_ids.is_empty()
            && cp.history_hash.as_deref().is_some_and(|declared| {
                let tip = if cp.log_entry_count == 0 {
                    None
                } else {
                    audit_entries
                        .get(cp.log_entry_count - 1)
                        .map(AuditLogEntry::entry_hash)
                };
                let current_hash = KetWorkspaceServer::prefix_hash_from_tip(tip, excised_ids);
                declared != current_hash
            });
        let is_prunable_intermediate = options.compact && !required_checkpoints.contains(label);
        if is_superseded_by_excision {
            collect_checkpoint_node_refs(&store, cp, &mut candidates.excised_patches);
            superseded_checkpoints.push((label.clone(), path.clone()));
        } else if is_prunable_intermediate {
            superseded_checkpoints.push((label.clone(), path.clone()));
        } else {
            collect_checkpoint_node_refs(&store, cp, &mut live);
        }
    }

    for patch in &owned_log_patches {
        if excised_ids.contains(&patch.id) {
            collect_patch_refs(chunk_store, patch, &mut candidates.excised_patches);
        } else {
            collect_patch_refs(chunk_store, patch, &mut live);
        }
    }

    if let Some(ref st) = state {
        for proposal in st.track.proposals.values() {
            for pid in &proposal.patch_ids {
                if let Some(patch) = st
                    .track
                    .patch_catalog
                    .get(pid)
                    .or_else(|| log_patches.get(pid.as_str()).copied())
                {
                    collect_patch_refs(chunk_store, patch, &mut live);
                }
            }
        }
        for track_state in st.track.tracks.values() {
            for pid in &track_state.patch_ids {
                if !excised_ids.contains(pid) {
                    if let Some(patch) = st
                        .track
                        .patch_catalog
                        .get(pid)
                        .or_else(|| log_patches.get(pid.as_str()).copied())
                    {
                        collect_patch_refs(chunk_store, patch, &mut live);
                    }
                }
            }
        }
        for pending in &st.pending {
            if !excised_ids.contains(&pending.id) {
                collect_patch_refs(chunk_store, pending, &mut live);
            }
        }
    }

    if let Ok(lens_manifest) = LocalLensManifest::load(store_root) {
        for blob_ref in lens_manifest.lazy_assets.values() {
            live.record_blob_ref(chunk_store, blob_ref);
        }
    }
    if let Ok(lens_registry) = crate::workspace::load_lens_registry(store_root) {
        for entry in lens_registry.lenses {
            if let Ok(lens_manifest) = LocalLensManifest::load(&entry.path) {
                for blob_ref in lens_manifest.lazy_assets.values() {
                    live.record_blob_ref(chunk_store, blob_ref);
                }
            }
        }
    }

    let retired_proposals = load_retired_proposals(store_root)?;
    let mut surviving_retired_proposals = Vec::new();
    for rp in retired_proposals {
        let expired = now_unix.saturating_sub(rp.retired_at_unix)
            >= options.retired_proposal_retention_secs;
        let target = if expired {
            &mut candidates.expired_proposals
        } else {
            &mut live
        };
        for pid in &rp.patch_ids {
            if let Some(patch) = state
                .as_ref()
                .and_then(|s| s.track.patch_catalog.get(pid))
                .or_else(|| log_patches.get(pid.as_str()).copied())
            {
                collect_patch_refs(chunk_store, patch, target);
            }
        }
        for mf in &rp.manifest_hashes {
            target.record_manifest_closure(chunk_store, mf);
        }
        target.chunks.extend(rp.chunk_hashes.iter().cloned());
        target.node_blobs.extend(rp.object_hashes.iter().cloned());
        target.legacy_bins.extend(rp.object_hashes.iter().cloned());
        if !expired {
            surviving_retired_proposals.push(rp);
        }
    }

    let mut shredded_scope_ids: BTreeSet<String> = shredded_scopes
        .iter()
        .map(|rec| rec.scope_id.clone())
        .collect();
    let keyring_path = ket_dir.join("keyring.json");
    if keyring_path.try_exists().map_err(|e| e.to_string())? {
        if let Ok(manifest) = schema::read::<KeyringManifest>(&keyring_path) {
            shredded_scope_ids.extend(manifest.shredded_scopes.keys().cloned());
        }
    }
    let scope_index = load_scope_ciphertext_index(store_root)?;
    for scope_id in &shredded_scope_ids {
        if let Some(refs) = scope_index.by_scope.get(scope_id) {
            for mf in &refs.manifest_hashes {
                candidates
                    .excised_patches
                    .record_manifest_closure(chunk_store, mf);
            }
            candidates
                .excised_patches
                .chunks
                .extend(refs.chunk_hashes.iter().cloned());
            candidates
                .excised_patches
                .node_blobs
                .extend(refs.object_hashes.iter().cloned());
            candidates
                .excised_patches
                .legacy_bins
                .extend(refs.object_hashes.iter().cloned());
        }
    }

    let leases = list_upload_leases(store_root)?;
    let mut active_leases = 0usize;
    let mut expired_lease_ids = Vec::new();
    for lease in &leases {
        if lease.expires_at_unix > now_unix {
            active_leases += 1;
            for mf in &lease.manifest_hashes {
                live.record_manifest_closure(chunk_store, mf);
            }
            live.chunks.extend(lease.chunk_hashes.iter().cloned());
            live.node_blobs.extend(lease.object_hashes.iter().cloned());
            live.legacy_bins.extend(lease.object_hashes.iter().cloned());
        } else {
            expired_lease_ids.push(lease.lease_id.clone());
            for mf in &lease.manifest_hashes {
                candidates
                    .abandoned_uploads
                    .record_manifest_closure(chunk_store, mf);
            }
            candidates
                .abandoned_uploads
                .chunks
                .extend(lease.chunk_hashes.iter().cloned());
            candidates
                .abandoned_uploads
                .node_blobs
                .extend(lease.object_hashes.iter().cloned());
            candidates
                .abandoned_uploads
                .legacy_bins
                .extend(lease.object_hashes.iter().cloned());
        }
    }

    let all_objects = enumerate_local_objects(store_root, &store)?;
    let mut mark_state = load_mark_state(store_root)?;

    let mut report = GcReport {
        dry_run: options.dry_run,
        grace_secs: options.grace_secs,
        evaluated_at_unix: now_unix,
        shredded_scopes,
        active_leases,
        ..GcReport::default()
    };

    let mut unreachable_keys = BTreeSet::new();
    let mut to_sweep: Vec<(LocalObjectKind, GcCategory, u64, String)> = Vec::new();

    for (obj, byte_len) in all_objects {
        let key = obj.mark_key();
        if live.contains(&obj) {
            report.live_objects += 1;
            report.live_bytes = report.live_bytes.saturating_add(byte_len);
            mark_state.marks.remove(&key);
            continue;
        }
        unreachable_keys.insert(key.clone());
        let computed_category = classify_unreachable(&obj, &candidates);

        let entry = mark_state.marks.entry(key.clone()).or_insert(GcMarkEntry {
            marked_at_unix: now_unix,
            category: computed_category,
            byte_len,
        });
        if computed_category != GcCategory::OrphanedChunks {
            entry.category = computed_category;
        }
        let category = entry.category;
        entry.byte_len = byte_len;
        report.reclaimable.record(category, byte_len);

        let elapsed = now_unix.saturating_sub(entry.marked_at_unix);
        if elapsed >= options.grace_secs {
            to_sweep.push((obj, category, byte_len, key));
        } else {
            report.pending_grace_objects += 1;
            report.pending_grace_bytes = report.pending_grace_bytes.saturating_add(byte_len);
        }
    }

    mark_state
        .marks
        .retain(|key, _| unreachable_keys.contains(key));

    if !options.dry_run {
        for (label, cp_path) in &superseded_checkpoints {
            let _ = fs::remove_file(cp_path);
            let _ = fs::remove_file(cp_path.with_extension("pack"));
            report.removed_checkpoints.push(label.clone());
        }

        to_sweep.sort_by_key(|(obj, _, _, _)| obj.delete_order());
        for (obj, category, byte_len, key) in to_sweep {
            match fs::remove_file(obj.path()) {
                Ok(()) => {
                    report.swept_objects += 1;
                    report.swept_bytes = report.swept_bytes.saturating_add(byte_len);
                    report.swept.record(category, byte_len);
                    mark_state.marks.remove(&key);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    mark_state.marks.remove(&key);
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to sweep unreachable object {}: {e}",
                        obj.path().display()
                    ));
                }
            }
        }

        for lease_id in &expired_lease_ids {
            release_upload_lease(store_root, lease_id)?;
            report.expired_leases_cleaned += 1;
        }

        if retired_proposals_path(store_root)
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            let encoded = serde_json::to_vec_pretty(&surviving_retired_proposals)
                .map_err(|e| e.to_string())?;
            write_atomic(&retired_proposals_path(store_root), &encoded)?;
        }

        save_mark_state(store_root, &mark_state)?;

        if options.compact {
            compact_local_store_locked(
                store_root,
                &ket_dir,
                &store,
                &audit_entries,
                sealed_audit_len,
                audit_has_v2,
                &shredded_scope_ids,
                state.as_ref(),
                &mut report,
            )?;
        }

        let mut live_pack_ids = BTreeSet::new();
        if let Ok(rd) = fs::read_dir(store.packs_dir()) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("kpack") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        live_pack_ids.insert(stem.to_owned());
                    }
                }
            }
        }
        crate::graph_store::prune_orphan_graph_indexes(store_root, &live_pack_ids);
    }

    report.marked_objects = mark_state.marks.len();
    report.marked_bytes = mark_state.marks.values().map(|m| m.byte_len).sum();

    Ok(report)
}

const COMPACT_MIN_LOOSE_BLOBS: usize = 4;
const COMPACT_MIN_LOOSE_BYTES: u64 = 4096;
const COMPACT_KEEP_CACHE_ENTRIES: usize = 8;

fn member_shredded_scope_id(
    member: &MemberPatchPayload,
    shredded_scope_ids: &BTreeSet<String>,
    node_scopes: &BTreeMap<String, String>,
) -> Option<String> {
    if shredded_scope_ids.is_empty() {
        return None;
    }
    for op in &member.mutates {
        if let GraphOp::AddNode { node } = op {
            if let Some(scope) = node.confidentiality_scope() {
                if shredded_scope_ids.contains(scope) {
                    return Some(scope.to_string());
                }
            }
        }
        if let Some(scope) = node_scopes.get(op.target_node_id()) {
            if shredded_scope_ids.contains(scope) {
                return Some(scope.clone());
            }
        }
    }
    None
}

fn apply_crypto_shredding_to_v2_entries(
    entries: &[AuditLogEntry],
    shredded_scope_ids: &BTreeSet<String>,
    store: &ContentObjectStore,
) -> Result<(Vec<AuditLogEntry>, bool), String> {
    if shredded_scope_ids.is_empty() {
        return Ok((entries.to_vec(), false));
    }
    let mut node_scopes: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(Some(genesis_cp)) = store.load_checkpoint_meta("genesis") {
        if let Ok(genesis_graph) = store.hydrate_graph_named("genesis", &genesis_cp) {
            for node in genesis_graph.nodes.values() {
                if let Some(scope) = node.confidentiality_scope() {
                    node_scopes.insert(node.id.clone(), scope.to_string());
                }
            }
        }
    }
    if let Ok(Some(latest_cp)) = store.load_checkpoint_meta("latest") {
        if let Ok(latest_graph) = store.hydrate_graph_named("latest", &latest_cp) {
            for node in latest_graph.nodes.values() {
                if let Some(scope) = node.confidentiality_scope() {
                    node_scopes.insert(node.id.clone(), scope.to_string());
                }
            }
        }
    }
    for entry in entries {
        for patch in entry.causal_patches() {
            for op in &patch.mutates {
                if let GraphOp::AddNode { node } = op {
                    if let Some(scope) = node.confidentiality_scope() {
                        node_scopes.insert(node.id.clone(), scope.to_string());
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(entries.len());
    let mut transformed = false;
    for entry in entries {
        match entry {
            AuditLogEntry::V1(_) => out.push(entry.clone()),
            AuditLogEntry::V2(v2) => {
                let mut retained_members = Vec::new();
                let mut tombstones = Vec::new();
                for (idx, member) in v2.members.iter().enumerate() {
                    let slot = u32::try_from(idx).map_err(|_| "Member index overflow")?;
                    if let Some(scope) =
                        member_shredded_scope_id(member, shredded_scope_ids, &node_scopes)
                    {
                        let digest = member_patch_digest(member).map_err(|e| e.to_string())?;
                        let leaf = merkle_leaf_hash(slot, &member.patch_id, &digest);
                        tombstones.push(ExcisedLeafTombstone {
                            index: slot,
                            leaf_hash_sha512: hex::encode(leaf),
                            reason: Some("crypto_shredded".to_string()),
                            shredded_scope_id: Some(scope),
                        });
                    } else {
                        retained_members.push((slot, member.clone()));
                    }
                }
                if tombstones.is_empty() {
                    out.push(AuditLogEntry::V2(v2.clone()));
                } else {
                    transformed = true;
                    out.push(AuditLogEntry::V2Shredded(ShreddedLogEntryV2 {
                        schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
                        index: v2.index,
                        prev_hash: v2.prev_hash.clone(),
                        entry_hash: v2.entry_hash.clone(),
                        envelope: v2.envelope.clone(),
                        retained_members,
                        tombstones,
                    }));
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                let mut retained_members = Vec::new();
                let mut tombstones = shredded.tombstones.clone();
                for (slot, member) in &shredded.retained_members {
                    if let Some(scope) =
                        member_shredded_scope_id(member, shredded_scope_ids, &node_scopes)
                    {
                        let digest = member_patch_digest(member).map_err(|e| e.to_string())?;
                        let leaf = merkle_leaf_hash(*slot, &member.patch_id, &digest);
                        tombstones.push(ExcisedLeafTombstone {
                            index: *slot,
                            leaf_hash_sha512: hex::encode(leaf),
                            reason: Some("crypto_shredded".to_string()),
                            shredded_scope_id: Some(scope),
                        });
                        transformed = true;
                    } else {
                        retained_members.push((*slot, member.clone()));
                    }
                }
                tombstones.sort_by_key(|t| t.index);
                out.push(AuditLogEntry::V2Shredded(ShreddedLogEntryV2 {
                    schema_version: shredded.schema_version,
                    index: shredded.index,
                    prev_hash: shredded.prev_hash.clone(),
                    entry_hash: shredded.entry_hash.clone(),
                    envelope: shredded.envelope.clone(),
                    retained_members,
                    tombstones,
                }));
            }
        }
    }
    Ok((out, transformed))
}

#[allow(clippy::too_many_arguments)]
fn compact_local_store_locked(
    store_root: &Path,
    ket_dir: &Path,
    store: &ContentObjectStore,
    audit_entries: &[AuditLogEntry],
    sealed_len: usize,
    audit_has_v2: bool,
    shredded_scope_ids: &BTreeSet<String>,
    state: Option<&WorkspaceState>,
    report: &mut GcReport,
) -> Result<(), String> {
    if ket_dir.join("transaction.json").try_exists().map_err(|e| e.to_string())? {
        return Err(
            "Pending transaction. Run ket status to finish recovery before compacting.".into(),
        );
    }

    report.packed_loose_objects = pack_live_loose_public_objects(store_root, store)?;

    let (entries_to_seal, shred_changed) = if audit_has_v2 {
        apply_crypto_shredding_to_v2_entries(audit_entries, shredded_scope_ids, store)?
    } else {
        (audit_entries.to_vec(), false)
    };
    let needs_seal = !entries_to_seal.is_empty()
        && (entries_to_seal.len() > sealed_len || shred_changed);

    if needs_seal {
        let config_path = ket_dir.join("config.json");
        let parsed_cfg: Option<PersistedKetConfig> =
            if config_path.try_exists().map_err(|e| e.to_string())? {
                Some(schema::read(&config_path)?)
            } else {
                None
            };
        let keys = parsed_cfg.as_ref().map(|cfg| {
            let mut reg = KeyRegistry::default();
            for (actor, pk) in &cfg.public_keys {
                reg.register_public_key(actor, pk);
            }
            reg
        });
        let issued_certs = parsed_cfg.as_ref().map(|cfg| &cfg.access.issued_certs);
        let format_activation = parsed_cfg
            .as_ref()
            .and_then(|cfg| cfg.format_activation.as_ref())
            .or_else(|| state.and_then(|s| s.format_activation.as_ref()));
        let expected_repo = match store.load_checkpoint_meta("genesis")? {
            Some(cp) => Some(
                RepositoryBinding::from_genesis_root(cp.merkle_root_hex)
                    .map_err(|e| e.to_string())?,
            ),
            None => None,
        };

        let integrity = verify_mixed_audit_log_integrity(
            &entries_to_seal,
            expected_repo.as_ref(),
            keys.as_ref(),
            issued_certs,
            format_activation,
        );
        if !integrity.ok {
            return Err(format!(
                "Refusing to compact corrupt audit log: {}",
                integrity.errors.join(", ")
            ));
        }

        let pack_path = crate::log_pack::log_pack_path(ket_dir);
        if audit_has_v2 {
            let written = crate::log_pack_v2::write_log_pack_v2(&pack_path, &entries_to_seal)?;
            let sealed_v2 = crate::log_pack::open_optional_audit_log_pack(ket_dir)?;
            let idx = crate::change_set_index::ChangeSetIndex::rebuild_from_entries(
                &entries_to_seal,
                sealed_v2.as_ref(),
            );
            idx.save(store_root)?;
            write_atomic(&ket_dir.join("log.jsonl"), b"")?;
            report.sealed_log_entries = written.entry_count;
        } else {
            let v1_entries: Vec<ket_crypto::LogEntry> = entries_to_seal
                .into_iter()
                .filter_map(|e| match e {
                    AuditLogEntry::V1(v1) => Some(v1),
                    AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => None,
                })
                .collect();
            let v1_log = ket_crypto::PatchLogStore::from_entries(
                ket_dir.join("log.jsonl"),
                v1_entries.clone(),
            );
            let written = crate::log_pack::write_log_pack(&pack_path, &v1_entries)?;
            refresh_latest_prefix_after_seal(
                ket_dir,
                store,
                &v1_log,
                state,
                written.entry_count,
                &written.file_sha512_hex,
            )?;
            write_atomic(&ket_dir.join("log.jsonl"), b"")?;
            report.sealed_log_entries = written.entry_count;
        }
    }

    let (pruned_entries, pruned_bytes) =
        prune_cache_dir_to_recent(&ket_dir.join("cache"), COMPACT_KEEP_CACHE_ENTRIES);
    report.pruned_cache_entries = pruned_entries;
    report.pruned_cache_bytes = pruned_bytes;
    Ok(())
}

fn pack_live_loose_public_objects(
    store_root: &Path,
    store: &ContentObjectStore,
) -> Result<usize, String> {
    let objects_dir = store_root.join(".ket").join("objects");
    if !objects_dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(0);
    }
    let chunks_dir = store.chunk_store().chunks_dir().to_path_buf();
    let packs_dir = store.packs_dir().to_path_buf();
    let schema_file = objects_dir.join("schema.json");

    let mut loose_public: Vec<(PathBuf, String, SemanticNode)> = Vec::new();
    let mut total_bytes = 0u64;
    for shard_entry in fs::read_dir(&objects_dir).map_err(|e| e.to_string())? {
        let shard_entry = shard_entry.map_err(|e| e.to_string())?;
        let shard_path = shard_entry.path();
        if shard_path == schema_file || shard_path == chunks_dir || shard_path == packs_dir {
            continue;
        }
        if !shard_path.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&shard_path).map_err(|e| e.to_string())? {
            let file_entry = file_entry.map_err(|e| e.to_string())?;
            let path = file_entry.path();
            if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
                continue;
            };
            if !is_valid_sha384_hex(&stem) {
                continue;
            }
            let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let actual_hex = hex::encode(Sha384::digest(&raw));
            if actual_hex != stem {
                return Err(format!("SHA-384 mismatch for loose object {}", path.display()));
            }
            let node: SemanticNode = schema::decode(&raw)
                .map_err(|e| format!("Corrupt loose object {}: {e}", path.display()))?;
            if node.is_confidential() || node.kind.is_secret() {
                continue;
            }
            total_bytes = total_bytes.saturating_add(raw.len() as u64);
            loose_public.push((path, stem, node));
        }
    }

    if loose_public.len() < COMPACT_MIN_LOOSE_BLOBS && total_bytes < COMPACT_MIN_LOOSE_BYTES {
        return Ok(0);
    }

    let node_refs: Vec<&SemanticNode> = loose_public.iter().map(|(_, _, n)| n).collect();
    let written = build_and_write_object_pack(&packs_dir, &node_refs, PackHeaderMode::None)?;
    let pack_path = packs_dir.join(format!("{}.kpack", written.pack_id));
    let verified = ObjectPackIndex::open(&pack_path, &written.pack_id)?;
    let packed_set: BTreeSet<String> = verified.blob_hashes_hex().into_iter().collect();

    let mut removed = 0usize;
    let mut touched_shards = BTreeSet::new();
    for (path, hash, _) in loose_public {
        if packed_set.contains(&hash) && fs::remove_file(&path).is_ok() {
            removed += 1;
            if let Some(parent) = path.parent() {
                touched_shards.insert(parent.to_path_buf());
            }
        }
    }
    for shard in touched_shards {
        let _ = fs::remove_dir(&shard);
    }
    Ok(removed)
}

fn rewrite_checkpoint_manifest_with_prefix_sha(
    path: &Path,
    new_prefix_sha512: &str,
) -> Result<(), String> {
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if is_compact_checkpoint_bytes(&raw) {
        let mut cp = decode_compact_checkpoint(path, &raw)?;
        cp.prefix_cache_sha512 = Some(new_prefix_sha512.to_string());
        let headers: Vec<_> = cp.node_headers.values().cloned().collect();
        let mut shell = cp;
        shell.node_headers.clear();
        let encoded = encode_compact_checkpoint(&shell, &headers)?
            .ok_or_else(|| format!("Failed to re-encode compact checkpoint {}", path.display()))?;
        write_atomic(path, &encoded)
    } else {
        let mut cp: FrontierCheckpoint =
            schema::decode(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        cp.prefix_cache_sha512 = Some(new_prefix_sha512.to_string());
        write_atomic(path, schema::encode(&cp)?.as_bytes())
    }
}

fn refresh_latest_prefix_after_seal(
    ket_dir: &Path,
    store: &ContentObjectStore,
    log: &ket_crypto::PatchLogStore,
    state: Option<&WorkspaceState>,
    sealed_count: usize,
    sealed_sha512: &str,
) -> Result<(), String> {
    let latest_path = ket_dir.join("checkpoints").join("latest.json");
    let Some(latest_cp) = store.load_raw_checkpoint("latest")? else {
        return Ok(());
    };
    if latest_cp.log_entry_count == 0 || latest_cp.prefix_cache_sha512.is_none() {
        return Ok(());
    }
    let entries = log.entries.try_as_slice()?;
    if latest_cp.log_entry_count > entries.len() {
        return Ok(());
    }
    let empty = BTreeSet::new();
    let excised = state.map_or(&empty, |s| &s.track.excised_patch_ids);
    let effective_sealed = sealed_count.min(latest_cp.log_entry_count);
    let mut dag = CausalDag::default();
    let mut last_writer_by_node = BTreeMap::new();
    let mut registered_witnesses = WitnessIndex::default();
    let mut patch_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, entry) in entries[..latest_cp.log_entry_count].iter().enumerate() {
        patch_index_by_id.insert(entry.patch.id.clone(), idx);
        if !excised.contains(&entry.patch.id) {
            dag.record_committed(&entry.patch);
            registered_witnesses.apply_patch(&entry.patch);
            for op in &entry.patch.mutates {
                last_writer_by_node
                    .insert(op.target_node_id().to_string(), entry.patch.clone());
            }
        }
    }
    let tip_hash = entries[latest_cp.log_entry_count - 1].entry_hash.clone();
    let history_hash = KetWorkspaceServer::prefix_hash(log, latest_cp.log_entry_count, excised);
    let cache = CheckpointPrefixCache::from_state_with_indices(
        latest_cp.frontier_id.clone(),
        latest_cp.frontier_index,
        latest_cp.merkle_root_hex.clone(),
        latest_cp.log_entry_count,
        effective_sealed,
        Some(sealed_sha512.to_string()),
        0,
        hex::encode(Sha512::digest([])),
        tip_hash,
        history_hash,
        &dag,
        &last_writer_by_node,
        &registered_witnesses,
        |pid| patch_index_by_id.get(pid).copied(),
    );
    let encoded = schema::encode(&cache)?;
    let new_sha = hex::encode(Sha512::digest(encoded.as_bytes()));
    let prefix_path = ket_dir.join("checkpoints").join("latest.prefix");
    write_atomic(&prefix_path, encoded.as_bytes())?;
    rewrite_checkpoint_manifest_with_prefix_sha(&latest_path, &new_sha)?;
    let tip_manifest = ket_dir
        .join("checkpoints")
        .join(format!("{}.json", latest_cp.frontier_id));
    if tip_manifest != latest_path {
        rewrite_checkpoint_manifest_with_prefix_sha(&tip_manifest, &new_sha)?;
    }
    Ok(())
}

impl KetWorkspaceServer {
    /// Run reachability-based two-phase mark-and-sweep GC on this workspace, optionally
    /// crypto-shredding any scopes named in `options.shred_scopes` before sweeping.
    pub fn run_gc(
        &mut self,
        options: &GcOptions,
        signer: Option<&ActorKeyPair>,
    ) -> Result<GcReport, String> {
        let mut shredded_records = Vec::new();
        if !options.dry_run {
            for scope_id in &options.shred_scopes {
                let rec = self.shred_secret_scope(
                    scope_id,
                    options.shred_reason.clone(),
                    signer,
                )?;
                shredded_records.push(rec.shredded);
            }
        }
        let lock = self.lock_current()?;
        let report = run_local_gc_locked(&self.store_root, options, shredded_records, &lock)?;
        if !options.dry_run
            && (report.sealed_log_entries > 0
                || report.packed_loose_objects > 0
                || !report.removed_checkpoints.is_empty())
        {
            self.refresh_after_compaction_locked(&lock)?;
        }
        Ok(report)
    }
}
