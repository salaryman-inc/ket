use super::KetWorkspaceServer;
use ket_core::{BlobRef, FrontierId, NodeId, NodeKind, SemanticGraph};
use ket_lang::{
    asset_bytes, project_files, ChunkStore, LanguageRegistry, ProjectIgnores, StorageCodecRegistry,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::thread;

mod check_edit;
mod drift;
mod land;
mod merge;
mod reads;
mod registry;

pub use check_edit::{
    capture_conflicts_sidecar_snapshot_locked, check_lens_edit_offline, compute_node_provenance,
    compute_node_provenance_from_audit, evaluate_lens_check_edit, load_lens_conflicts_sidecar,
    refresh_lens_conflicts_sidecar, refresh_lens_conflicts_sidecar_from_snapshot,
    update_lens_conflicts_sidecar, ConcurrentChangeKind, ConcurrentModificationWarning,
    ConflictsSidecarSnapshot, ContractDriftWarning, LensCheckEditReport, LensCheckEditRequest,
    LensConflictsSidecar, LensFileConflicts, NodeChangeProvenance, LENS_CONFLICTS_SCHEMA_VERSION,
};
pub use drift::{
    compute_lens_drift, compute_remote_freshness, compute_remote_freshness_multi, LensDriftReport,
    LensDriftState,
    ObservedUpstreamFrontier, RemoteEndpointFreshness, RemoteFreshnessReport, RemoteFreshnessState,
};
pub use land::{
    build_next_lens_patch, dry_check_human_lens, dry_check_human_lens_with_options,
    enrich_causal_conflicts_from_symbols, land_human_lens, land_human_lens_detailed,
    land_human_lens_with_transport, prepare_clean_resolution, prepare_dry_check_human_lens,
    prepare_lens_land, reconcile_lens_land, reconcile_lens_land_snapshot,
    reconcile_lens_submission, verify_and_sign_clean_resolution, CausalConflictDetail,
    DaemonCleanResolutionCandidate, DaemonCleanResolutionRequest, DaemonCleanResolutionResponse,
    DaemonLandPatchRequest, DaemonLandPrepareRequest, DaemonLandPrepareResponse,
    DaemonLandReconcileRequest, DaemonLandReconcileResponse, DetachedLensDryCheckJob,
    LensCheckReport, LensLandOptions, LensLandReport, LensLandStatus, LensPatchOutcome,
    PreparedLandBatch, PreparedLensDryCheck, StructuralConflictDetail, SuperpositionDetail,
    verify_and_sign_clean_resolution_with_trust, verify_and_sign_prepared_lens_change_set,
    verify_pre_reconciled_lens_change_set, LocalLensLandTrust,
    SuperpositionVariantSummary, VerificationFailureDetail,
};
pub use reads::{
    clear_lens_reads, load_lens_reads, record_lens_file_read, save_lens_reads, LensReadEntry,
    LensReadsLog, LensRecordReadReport, DEFAULT_MAX_LENS_READ_ENTRIES, LENS_READS_SCHEMA_VERSION,
    MAX_PER_FILE_READ_ENTRIES,
};
pub(crate) use registry::canonicalize_best_effort;
pub use registry::{
    load_lens_registry, register_lens, unregister_lens, validate_external_key_path, LensRegistry,
    LensRegistryEntry,
};

type Hashes = BTreeMap<String, String>;
type Files = BTreeMap<String, Vec<u8>>;
type BlobAssets = BTreeMap<String, (NodeId, BlobRef)>;

/// Controls how binary [`BlobRef`] assets are materialized in a human lens working directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LensMaterializationMode {
    /// Materialize all files, streaming binary assets directly from `ChunkStore` without RAM buffering.
    #[default]
    Eager,
    /// Materialize source/text files eagerly and leave binary [`BlobRef`] assets dehydrated
    /// until requested via [`hydrate_lens_asset`] or [`hydrate_lens_cone`].
    Lazy,
    /// Materialize source/text files plus only binary [`BlobRef`] assets matching the given
    /// verification dirty-cone `NodeId`s or explicit relative paths.
    Selective {
        #[serde(default)]
        hydrate_node_ids: BTreeSet<NodeId>,
        #[serde(default)]
        hydrate_paths: BTreeSet<String>,
    },
}

impl LensMaterializationMode {
    fn should_materialize(&self, node_id: &str, rel_path: &str) -> bool {
        match self {
            Self::Eager => true,
            Self::Lazy => false,
            Self::Selective {
                hydrate_node_ids,
                hydrate_paths,
            } => hydrate_node_ids.contains(node_id) || hydrate_paths.contains(rel_path),
        }
    }
}

/// Preserved base metadata for a locally dirty symbol or file that could not advance
/// to the latest synced Frontier without masking a potential concurrent edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreservedBase {
    /// The original Frontier at which this symbol or file was last clean.
    pub base_frontier: FrontierId,
    /// Relative lens path of the file containing this node/file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Declaration name within the source file (for code symbols), used for three-way merges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_name: Option<String>,
    /// Base `SHA-512` hash of the node's body (or `BlobRef` digest for binary assets) at `base_frontier`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hash: Option<String>,
    /// Base `SHA-512` hash of the rendered declaration text at `base_frontier` (for code symbols).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_hash: Option<String>,
    /// Base `SHA-512` hash of the full file at `base_frontier` (for file-level preserved entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,
}

/// Cached filesystem stat fingerprint for clean-file fast-path checks in [`LocalLensManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileStatFingerprint {
    pub len: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_nanos: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_prefix: Option<u64>,
}

/// Projection mode controlling how a local lens handles formatting-only edits.
///
/// `Preserved` (default) allows explicit source-fidelity formatting updates for Git
/// interoperability; `Personal` filters out proven cosmetic-only diffs so a no-op save
/// from a personal view never overwrites shared source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LensProjectionMode {
    #[default]
    Preserved,
    Personal,
}

impl LensProjectionMode {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_default(&self) -> bool {
        matches!(self, Self::Preserved)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLensManifest {
    pub base_frontier: FrontierId,
    /// Projection mode governing whether formatting-only edits are saved back to shared source.
    #[serde(default, skip_serializing_if = "LensProjectionMode::is_default")]
    pub projection_mode: LensProjectionMode,
    pub file_hashes: Hashes,
    /// Cached filesystem stat fingerprints for clean files matching `file_hashes`,
    /// allowing `changed_paths` to skip full-file `SHA-512` hashing when unforgeable metadata matches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_stats: BTreeMap<String, FileStatFingerprint>,
    /// Filesystem clock timestamp `(secs, nanos)` observed after recording `file_stats`,
    /// used to guard against racy same-tick edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_recorded_at: Option<(i64, u32)>,
    /// Unformatted projection digests for files with a separate disk representation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub projection_hashes: Hashes,
    #[serde(default)]
    pub base_file_nodes: BTreeMap<String, BTreeMap<NodeId, String>>,
    /// Per-file mapping from `NodeId` to its declaration name at `base_frontier`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub base_node_names: BTreeMap<String, BTreeMap<NodeId, String>>,
    /// Hashes of rendered declarations, including their original whitespace and names.
    #[serde(default)]
    pub base_declarations: BTreeMap<String, Hashes>,
    /// Binary [`BlobRef`] assets intentionally left unmaterialized in lazy/selective mode.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lazy_assets: BTreeMap<String, BlobRef>,
    /// Per-node preserved base frontiers/hashes for locally modified symbols that remained
    /// dirty across one or more `ket sync` operations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preserved_node_bases: BTreeMap<NodeId, PreservedBase>,
    /// Per-file preserved base frontiers/hashes for locally modified non-code, unparseable,
    /// or deleted files that remained dirty across one or more `ket sync` operations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preserved_file_bases: BTreeMap<String, PreservedBase>,
    /// Canonical path to the backing `.ket/` store workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_root: Option<PathBuf>,
    /// Canonical path to the backing source workspace directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    /// Default principal for landings and resolutions in this lens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    /// Optional default narrative/story grouping tag attached to patches landed from this lens.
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
    /// External path to the actor's ML-DSA-87 private key file (must stay outside the lens and workspace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// External path to the actor's short-lived certificate file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
}

/// Self-contained lens binding context stored inside `.ket-lens/manifest.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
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
    pub key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
}

pub(crate) fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn hash_prefix_u64(hash: &str) -> Option<u64> {
    hash.get(..16)
        .and_then(|prefix| u64::from_str_radix(prefix, 16).ok())
}

#[cfg(unix)]
fn stat_from_metadata(meta: &fs::Metadata, expected_hash: &str) -> Option<FileStatFingerprint> {
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_file() {
        return None;
    }
    let mtime_nanos = u32::try_from(meta.mtime_nsec()).ok()?;
    let ctime_nanos = u32::try_from(meta.ctime_nsec()).ok()?;
    Some(FileStatFingerprint {
        len: meta.len(),
        mtime_secs: meta.mtime(),
        mtime_nanos,
        ctime_secs: Some(meta.ctime()),
        ctime_nanos: Some(ctime_nanos),
        ino: Some(meta.ino()),
        dev: Some(meta.dev()),
        hash_prefix: hash_prefix_u64(expected_hash),
    })
}

#[cfg(not(unix))]
const fn stat_from_metadata(
    _meta: &fs::Metadata,
    _expected_hash: &str,
) -> Option<FileStatFingerprint> {
    None
}

#[cfg(unix)]
fn probe_fs_clock(root: &Path) -> Option<(i64, u32)> {
    use std::os::unix::fs::MetadataExt;
    let ket_lens = root.join(".ket-lens");
    if ket_lens.is_symlink() {
        return None;
    }
    if !ket_lens.exists() && fs::create_dir_all(&ket_lens).is_err() {
        return None;
    }
    let probe = tempfile::NamedTempFile::new_in(&ket_lens).ok()?;
    let meta = probe.as_file().metadata().ok()?;
    let ctime_nanos = u32::try_from(meta.ctime_nsec()).ok()?;
    Some((meta.ctime(), ctime_nanos))
}

#[cfg(not(unix))]
const fn probe_fs_clock(_root: &Path) -> Option<(i64, u32)> {
    None
}

#[cfg(unix)]
fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
const fn same_file_identity(_a: &fs::Metadata, _b: &fs::Metadata) -> bool {
    true
}

fn stat_is_clean_match(
    cached: &FileStatFingerprint,
    current: &FileStatFingerprint,
    expected_hash: &str,
    recorded_at: Option<(i64, u32)>,
) -> bool {
    let Some(recorded) = recorded_at else {
        return false;
    };
    let Some(expected_prefix) = hash_prefix_u64(expected_hash) else {
        return false;
    };
    let (Some(change_secs), Some(change_nanos), Some(_), Some(_)) = (
        cached.ctime_secs,
        cached.ctime_nanos,
        cached.ino,
        cached.dev,
    ) else {
        return false;
    };
    if cached.hash_prefix != Some(expected_prefix) {
        return false;
    }
    if cached != current {
        return false;
    }
    let change_ts = (change_secs, change_nanos);
    let modified_ts = (cached.mtime_secs, cached.mtime_nanos);
    change_ts < recorded && modified_ts < recorded
}

enum DiskFileChange {
    Clean,
    Changed(Option<String>),
}

fn hash_opened_file(file: &mut File, path: &Path, buf: &mut [u8]) -> Result<String, String> {
    let mut hasher = Sha512::new();
    loop {
        let n = file
            .read(buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn check_disk_file(
    manifest: &LocalLensManifest,
    root: &Path,
    rel: &str,
    abs_path: &Path,
    buf: &mut [u8],
) -> Result<DiskFileChange, String> {
    let expected = manifest.file_hashes.get(rel);
    let meta = match fs::symlink_metadata(abs_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if expected.is_some() && !manifest.lazy_assets.contains_key(rel) {
                return Ok(DiskFileChange::Changed(None));
            }
            return Ok(DiskFileChange::Clean);
        }
        Err(e) => return Err(format!("{}: {e}", abs_path.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        let current_hash = file_sha512_streaming(root, rel)?;
        if current_hash.is_none() && manifest.lazy_assets.contains_key(rel) {
            return Ok(DiskFileChange::Clean);
        }
        return Ok(if current_hash.as_ref() == expected {
            DiskFileChange::Clean
        } else {
            DiskFileChange::Changed(current_hash)
        });
    }
    if let (Some(expected_hash), Some(cached_stat)) = (expected, manifest.file_stats.get(rel)) {
        if let Some(current_stat) = stat_from_metadata(&meta, expected_hash) {
            if stat_is_clean_match(
                cached_stat,
                &current_stat,
                expected_hash,
                manifest.stats_recorded_at,
            ) {
                return Ok(DiskFileChange::Clean);
            }
        }
    }
    let mut file = match File::open(abs_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if expected.is_some() && !manifest.lazy_assets.contains_key(rel) {
                return Ok(DiskFileChange::Changed(None));
            }
            return Ok(DiskFileChange::Clean);
        }
        Err(e) => return Err(format!("{}: {e}", abs_path.display())),
    };
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", abs_path.display()))?;
    if !opened_meta.file_type().is_file() || !same_file_identity(&meta, &opened_meta) {
        let current_hash = file_sha512_streaming(root, rel)?;
        if current_hash.is_none() && manifest.lazy_assets.contains_key(rel) {
            return Ok(DiskFileChange::Clean);
        }
        return Ok(if current_hash.as_ref() == expected {
            DiskFileChange::Clean
        } else {
            DiskFileChange::Changed(current_hash)
        });
    }
    let current_hash = hash_opened_file(&mut file, abs_path, buf)?;
    Ok(if Some(&current_hash) == expected {
        DiskFileChange::Clean
    } else {
        DiskFileChange::Changed(Some(current_hash))
    })
}

pub(crate) fn file_sha512_streaming(work_dir: &Path, rel: &str) -> Result<Option<String>, String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut buf = vec![0u8; 64 * 1024];
    hash_opened_file(&mut file, &path, &mut buf).map(Some)
}

fn offline_registry(root: &Path) -> Result<LanguageRegistry, String> {
    let mut registry = ket_lang::create_default_language_registry();
    let config = root.join(".ket/config.json");
    if config.exists() {
        let cfg: super::PersistedKetConfig = ket_crypto::schema::read(&config)?;
        registry.set_opaque_paths(&cfg.superposition.opaque_paths);
        if !cfg.external_plugins.is_empty() {
            if !super::identity::verify_trust_anchors(root, None, &cfg, None)? {
                return Err("Cannot authenticate plugin pins".into());
            }
            crate::plugins::register(&mut registry, root, &cfg.external_plugins, true)?;
        }
    }
    Ok(registry)
}

pub(crate) fn language<'a>(registry: &'a LanguageRegistry, rel: &str) -> Option<&'a str> {
    registry.language_for_path(rel)
}

fn read_file(work_dir: &Path, rel: &str) -> Result<Option<Vec<u8>>, String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_file(work_dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), String> {
    ket_lang::write_output_file(work_dir, rel, bytes)?;
    Ok(())
}

fn write_blob_file(
    work_dir: &Path,
    rel: &str,
    blob_ref: &BlobRef,
    chunk_store: &ChunkStore,
) -> Result<(), String> {
    let dest = ket_lang::output_path(work_dir, rel)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    ket_lang::verify_canonical_parent_within_root(work_dir, &dest)?;
    chunk_store.write_blob_to_file(blob_ref, &dest, &StorageCodecRegistry::default())?;
    Ok(())
}

fn remove_file(work_dir: &Path, rel: &str) -> Result<(), String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    ket_lang::verify_canonical_parent_within_root(work_dir, &path)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

impl LocalLensManifest {
    pub fn patch_correlation(
        &self,
        overrides: ket_core::PatchCorrelation,
    ) -> Result<ket_core::PatchCorrelation, String> {
        let mut metadata = self.metadata.clone();
        metadata.extend(overrides.metadata);
        ket_core::validate_metadata(&metadata)?;
        Ok(ket_core::PatchCorrelation {
            goal_id: overrides.goal_id.or_else(|| self.goal_id.clone()),
            session_id: overrides.session_id.or_else(|| self.session_id.clone()),
            metadata,
        })
    }

    /// Validate any bound `keyFile` path against `lens_root`, manifest `storeRoot`/`sourceDir`,
    /// and any caller-supplied extra workspace roots.
    pub fn validate_bindings(
        &self,
        lens_root: &Path,
        extra_forbidden_roots: &[&Path],
    ) -> Result<(), String> {
        ket_core::validate_metadata(&self.metadata)?;
        if let Some(ref key_file) = self.key_file {
            let mut roots: Vec<&Path> = extra_forbidden_roots.to_vec();
            if let Some(ref sr) = self.store_root {
                roots.push(sr.as_path());
            }
            if let Some(ref sd) = self.source_dir {
                roots.push(sd.as_path());
            }
            validate_external_key_path(key_file, lens_root, &roots)?;
        }
        Ok(())
    }

    /// Apply self-contained binding metadata to this manifest.
    pub fn apply_binding(&mut self, binding: LensBinding) {
        self.store_root = binding.store_root;
        self.source_dir = binding.source_dir;
        self.actor_id = binding.actor_id;
        self.goal_id = binding.goal_id;
        self.session_id = binding.session_id;
        self.metadata = binding.metadata;
        self.key_file = binding.key_file;
        self.cert_file = binding.cert_file;
    }

    /// Copy self-contained binding metadata from an existing manifest so sync/land/resolve
    /// operations never drop bound context.
    pub fn copy_bindings_from(&mut self, other: &Self) {
        self.store_root.clone_from(&other.store_root);
        self.source_dir.clone_from(&other.source_dir);
        self.actor_id.clone_from(&other.actor_id);
        self.goal_id.clone_from(&other.goal_id);
        self.session_id.clone_from(&other.session_id);
        self.metadata.clone_from(&other.metadata);
        self.key_file.clone_from(&other.key_file);
        self.cert_file.clone_from(&other.cert_file);
        self.projection_mode = other.projection_mode;
    }

    pub fn load(root: &Path) -> Result<Self, String> {
        if root.join(".ket-lens").is_symlink() {
            return Err("Refusing to read through a .ket-lens symlink".into());
        }
        let manifest: Self = ket_crypto::schema::read(&root.join(".ket-lens/manifest.json"))?;
        manifest.validate_bindings(root, &[])?;
        Ok(manifest)
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        self.validate_bindings(root, &[])?;
        let dir = root.join(".ket-lens");
        if dir.is_symlink() {
            return Err("Refusing to write through a .ket-lens symlink".into());
        }
        let path = dir.join("manifest.json");
        if path.try_exists().map_err(|e| e.to_string())? {
            ket_crypto::schema::current(&fs::read(&path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        crate::write_atomic(&path, ket_crypto::schema::encode(self)?.as_bytes())
    }

    /// Record a cached filesystem stat fingerprint for `rel` when its disk metadata
    /// was observed matching `expected_hash`.
    pub fn record_file_stat(&mut self, rel: &str, meta: &fs::Metadata, expected_hash: &str) {
        if let Some(fp) = stat_from_metadata(meta, expected_hash) {
            self.file_stats.insert(rel.to_owned(), fp);
        } else {
            self.file_stats.remove(rel);
        }
    }

    /// Record a cached filesystem stat fingerprint only when metadata observed before
    /// and after hashing matches, preventing TOCTOU drift during initialization.
    pub fn record_verified_file_stat(
        &mut self,
        rel: &str,
        before: &fs::Metadata,
        after: &fs::Metadata,
        expected_hash: &str,
    ) {
        if let (Some(fp_before), Some(fp_after)) = (
            stat_from_metadata(before, expected_hash),
            stat_from_metadata(after, expected_hash),
        ) {
            if fp_before == fp_after {
                self.file_stats.insert(rel.to_owned(), fp_after);
                return;
            }
        }
        self.file_stats.remove(rel);
    }

    /// Capture the filesystem clock after recording `file_stats` so racy same-tick edits
    /// always fall back to streaming `SHA-512` hashing.
    #[cfg(unix)]
    pub fn finalize_file_stats(&mut self, root: &Path) {
        self.stats_recorded_at = if self.file_stats.is_empty() {
            None
        } else {
            probe_fs_clock(root)
        };
    }

    /// Disable stat reuse on platforms without a reliable change-time fingerprint.
    #[cfg(not(unix))]
    pub const fn finalize_file_stats(&mut self, _root: &Path) {
        self.stats_recorded_at = None;
    }

    /// Populate cached stat fingerprints for all non-lazy files tracked in `file_hashes`
    /// that were just verified or materialized cleanly under `root`.
    pub fn record_clean_stats_for_all(&mut self, root: &Path) {
        self.file_stats.clear();
        self.stats_recorded_at = None;
        let mut stats = BTreeMap::new();
        for (rel, expected_hash) in &self.file_hashes {
            if self.lazy_assets.contains_key(rel) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(root.join(rel)) {
                if let Some(fp) = stat_from_metadata(&meta, expected_hash) {
                    stats.insert(rel.clone(), fp);
                }
            }
        }
        if !stats.is_empty() {
            self.file_stats = stats;
            self.stats_recorded_at = probe_fs_clock(root);
        }
    }

    fn record_clean_stats_for_paths(&mut self, root: &Path, clean_paths: &BTreeSet<String>) {
        self.file_stats.clear();
        self.stats_recorded_at = None;
        let mut stats = BTreeMap::new();
        for rel in clean_paths {
            if self.lazy_assets.contains_key(rel) {
                continue;
            }
            let Some(expected_hash) = self.file_hashes.get(rel) else {
                continue;
            };
            if let Ok(meta) = fs::symlink_metadata(root.join(rel)) {
                if let Some(fp) = stat_from_metadata(&meta, expected_hash) {
                    stats.insert(rel.clone(), fp);
                }
            }
        }
        if !stats.is_empty() {
            self.file_stats = stats;
            self.stats_recorded_at = probe_fs_clock(root);
        }
    }

    /// Compute changed or deleted paths using a racy-safe stat fast-path with
    /// parallel bounded-memory streaming `SHA-512` hashing fallback
    /// (ignoring unmaterialized lazy binary assets unless the user creates a file there).
    pub fn changed_paths(&self, root: &Path) -> Result<BTreeMap<String, Option<String>>, String> {
        let mut disk_entries = Vec::new();
        for path in project_files(root)? {
            let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
            let rel = relative
                .to_str()
                .ok_or("Non-UTF-8 lens path")?
                .replace('\\', "/");
            ket_core::validate_relative_path(&rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            disk_entries.push((rel, path));
        }

        let disk_set: HashSet<&str> = disk_entries.iter().map(|(rel, _)| rel.as_str()).collect();
        let mut changes = BTreeMap::new();
        let mut ignores: Option<ProjectIgnores> = None;

        for rel in self.file_hashes.keys() {
            if disk_set.contains(rel.as_str()) {
                continue;
            }
            ket_core::validate_relative_path(rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            let ign = ignores.get_or_insert_with(|| ProjectIgnores::new(root));
            if ign.ignored(Path::new(rel), false)? {
                continue;
            }
            let current_hash = file_sha512_streaming(root, rel)?;
            if current_hash.is_none() && self.lazy_assets.contains_key(rel) {
                continue;
            }
            if current_hash.as_ref() != self.file_hashes.get(rel) {
                changes.insert(rel.clone(), current_hash);
            }
        }

        let worker_count = if disk_entries.len() < 32 {
            1
        } else {
            thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(8)
                .min(disk_entries.len())
        };

        if worker_count <= 1 {
            let mut buf = vec![0u8; 64 * 1024];
            for (rel, abs_path) in &disk_entries {
                if let DiskFileChange::Changed(changed) =
                    check_disk_file(self, root, rel, abs_path, &mut buf)?
                {
                    changes.insert(rel.clone(), changed);
                }
            }
            return Ok(changes);
        }

        let chunk_size = disk_entries.len().div_ceil(worker_count);
        let chunk_results = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for chunk in disk_entries.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut local = Vec::new();
                    for (rel, abs_path) in chunk {
                        if let DiskFileChange::Changed(changed) =
                            check_disk_file(self, root, rel, abs_path, &mut buf)?
                        {
                            local.push((rel.clone(), changed));
                        }
                    }
                    Ok::<_, String>(local)
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(
                    handle
                        .join()
                        .unwrap_or_else(|_| Err("Lens status scan worker panicked".into())),
                );
            }
            out
        });

        for res in chunk_results {
            for (rel, changed) in res? {
                changes.insert(rel, changed);
            }
        }
        Ok(changes)
    }

    /// All distinct base Frontiers referenced by this manifest, including any
    /// per-node or per-file preserved bases.
    pub fn referenced_base_frontiers(&self) -> BTreeSet<FrontierId> {
        let mut frontiers = BTreeSet::new();
        frontiers.insert(self.base_frontier.clone());
        for pb in self.preserved_node_bases.values() {
            frontiers.insert(pb.base_frontier.clone());
        }
        for pb in self.preserved_file_bases.values() {
            frontiers.insert(pb.base_frontier.clone());
        }
        frontiers
    }

    pub const fn has_preserved_bases(&self) -> bool {
        !self.preserved_node_bases.is_empty() || !self.preserved_file_bases.is_empty()
    }

    pub fn has_preserved_for(&self, rel: &str) -> bool {
        self.preserved_file_bases.contains_key(rel)
            || self
                .preserved_node_bases
                .values()
                .any(|pb| pb.file_path.as_deref() == Some(rel))
    }

    pub fn effective_file_base_frontier(&self, rel: &str) -> &str {
        self.preserved_file_bases
            .get(rel)
            .map_or(self.base_frontier.as_str(), |pb| pb.base_frontier.as_str())
    }

    pub fn effective_node_base_frontier(&self, node_id: &str, rel: &str) -> &str {
        self.preserved_node_bases
            .get(node_id)
            .or_else(|| self.preserved_file_bases.get(rel))
            .map_or(self.base_frontier.as_str(), |pb| pb.base_frontier.as_str())
    }

    pub fn effective_file_hash(&self, rel: &str) -> Option<&str> {
        self.preserved_file_bases
            .get(rel)
            .and_then(|pb| pb.file_hash.as_deref())
            .or_else(|| self.file_hashes.get(rel).map(String::as_str))
    }

    pub(crate) fn effective_node_hash(&self, node_id: &str, rel: &str) -> Option<&str> {
        self.preserved_node_bases
            .get(node_id)
            .and_then(|pb| pb.node_hash.as_deref())
            .or_else(|| {
                self.base_file_nodes
                    .get(rel)
                    .and_then(|nodes| nodes.get(node_id))
                    .map(String::as_str)
            })
    }

    pub(crate) fn effective_file_nodes(&self, rel: &str) -> BTreeMap<NodeId, String> {
        let mut nodes = self.base_file_nodes.get(rel).cloned().unwrap_or_default();
        for (node_id, pb) in &self.preserved_node_bases {
            if pb.file_path.as_deref() == Some(rel) {
                if let Some(ref hash) = pb.node_hash {
                    nodes.insert(node_id.clone(), hash.clone());
                } else {
                    nodes.remove(node_id);
                }
            }
        }
        nodes
    }

    pub(crate) fn effective_base_declarations(&self, rel: &str) -> Option<Hashes> {
        let mut decls = self.base_declarations.get(rel).cloned().unwrap_or_default();
        let mut any_preserved = false;
        for pb in self.preserved_node_bases.values() {
            if pb.file_path.as_deref() == Some(rel) {
                if let (Some(name), Some(hash)) = (&pb.declaration_name, &pb.declaration_hash) {
                    decls.insert(name.clone(), hash.clone());
                    any_preserved = true;
                }
            }
        }
        if decls.is_empty() && !any_preserved {
            self.base_declarations.get(rel).cloned()
        } else {
            Some(decls)
        }
    }

    pub(crate) fn node_name_for(
        &self,
        rel: &str,
        node_id: &str,
        graph: &SemanticGraph,
    ) -> Option<String> {
        self.preserved_node_bases
            .get(node_id)
            .and_then(|pb| pb.declaration_name.clone())
            .or_else(|| {
                self.base_node_names
                    .get(rel)
                    .and_then(|names| names.get(node_id))
                    .cloned()
            })
            .or_else(|| graph.get_node(node_id).map(|n| n.name.clone()))
    }

    pub fn changes(&self, root: &Path) -> Result<BTreeMap<String, Option<Vec<u8>>>, String> {
        let mut changes = BTreeMap::new();
        for (rel, hash) in self.changed_paths(root)? {
            if hash.is_some() {
                changes.insert(rel.clone(), read_file(root, &rel)?);
            } else {
                changes.insert(rel, None);
            }
        }
        Ok(changes)
    }
}

/// Return the current baseline and streaming `SHA-512` byte hashes of local edits,
/// with `None` for deletions.
pub fn human_lens_status(
    work_dir: &Path,
) -> Result<(FrontierId, BTreeMap<String, Option<String>>), String> {
    let manifest = LocalLensManifest::load(work_dir)?;
    let dirty = manifest.changed_paths(work_dir)?;
    Ok((manifest.base_frontier, dirty))
}

fn projected_file_nodes<'a>(
    graph: &'a SemanticGraph,
    lang: &str,
    module_name: &str,
    rel: &str,
    projected_count_for_module: usize,
) -> Vec<&'a ket_core::SemanticNode> {
    let lang_nodes: Vec<&ket_core::SemanticNode> = graph
        .get_nodes_by_module(module_name)
        .into_iter()
        .filter(|node| {
            node.language == lang
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
                && !node.kind.is_resource_semantic()
        })
        .collect();
    if lang_nodes.is_empty() {
        return lang_nodes;
    }
    let mut explicit_paths = BTreeSet::new();
    for node in &lang_nodes {
        if let Some(fp) = node.file_path.as_deref() {
            explicit_paths.insert(fp);
        }
    }
    if explicit_paths.is_empty() && projected_count_for_module <= 1 {
        return lang_nodes;
    }
    let fallback_path = if explicit_paths.len() == 1 {
        (*explicit_paths
            .iter()
            .next()
            .expect("single explicit path"))
        .to_owned()
    } else {
        ket_lang::official::default_path(lang, module_name)
    };
    lang_nodes
        .into_iter()
        .filter(|node| {
            let expected = node.file_path.as_deref().unwrap_or(fallback_path.as_str());
            expected == rel
                || (node.is_body_only()
                    && ket_lang::contract_stub_file_path(lang, expected) == rel)
        })
        .collect()
}

fn project(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
    previous: Option<(&LocalLensManifest, bool)>,
) -> Result<(LocalLensManifest, Files, BlobAssets), String> {
    let portable =
        crate::plugins::registry_for(graph, crate::plugins::Operation::Project, &[], false)?;
    let registry = portable.as_ref().unwrap_or(registry);
    let mut manifest = LocalLensManifest {
        base_frontier: frontier.to_string(),
        projection_mode: LensProjectionMode::Preserved,
        file_hashes: Hashes::new(),
        file_stats: BTreeMap::new(),
        stats_recorded_at: None,
        projection_hashes: Hashes::new(),
        base_file_nodes: BTreeMap::new(),
        base_node_names: BTreeMap::new(),
        base_declarations: BTreeMap::new(),
        lazy_assets: BTreeMap::new(),
        preserved_node_bases: BTreeMap::new(),
        preserved_file_bases: BTreeMap::new(),
        store_root: None,
        source_dir: None,
        actor_id: None,
        goal_id: None,
        session_id: None,
        metadata: std::collections::BTreeMap::new(),
        key_file: None,
        cert_file: None,
    };
    let mut files = Files::new();
    let mut blob_assets = BlobAssets::new();
    let mut ignores = ProjectIgnores::new(work_dir);
    let mut languages = BTreeSet::new();
    for node in graph.nodes.values() {
        if node.kind == NodeKind::Asset {
            let rel = node.file_path.as_deref().unwrap_or(&node.name);
            ket_core::validate_relative_path(rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            if ignores.ignored(Path::new(rel), false)? {
                continue;
            }
            if let Some(ref blob_ref) = node.blob_ref {
                blob_ref.validate()?;
                manifest
                    .base_file_nodes
                    .entry(rel.to_owned())
                    .or_default()
                    .insert(node.id.clone(), blob_ref.sha512.clone());
                manifest
                    .file_hashes
                    .insert(rel.to_owned(), blob_ref.sha512.clone());
                if mode.should_materialize(&node.id, rel) {
                    blob_assets.insert(rel.to_owned(), (node.id.clone(), (**blob_ref).clone()));
                } else {
                    manifest
                        .lazy_assets
                        .insert(rel.to_owned(), (**blob_ref).clone());
                }
            } else {
                manifest
                    .base_file_nodes
                    .entry(rel.to_owned())
                    .or_default()
                    .insert(node.id.clone(), digest(&node.body));
                files.insert(rel.to_owned(), asset_bytes(node)?);
            }
        } else if !node.kind.is_polyglot_resource()
            && !node.kind.is_secret()
            && !node.is_opaque_scope()
            && !node.kind.is_resource_semantic()
        {
            languages.insert(node.language.as_str());
        }
    }
    let has_semantic_resources = graph.nodes.values().any(|n| n.kind.is_resource_semantic());
    if has_semantic_resources {
        let _guard = ket_core::startup_profile_guard("lens.project", || {
            "part=resources".to_owned()
        });
        let store = graph.store_root().map(ChunkStore::open_readonly);
        let codecs = StorageCodecRegistry::default();
        let res_reg = registry.resources();
        for proj in res_reg.project_semantic_resources(graph, store.as_ref(), &codecs)? {
            ket_core::validate_relative_path(&proj.file_path)
                .map_err(|e| format!("Unsafe lens path {}: {e}", proj.file_path))?;
            if ignores.ignored(Path::new(&proj.file_path), false)? {
                continue;
            }
            let nodes = graph
                .nodes
                .values()
                .filter(|n| {
                    n.kind.is_resource_semantic()
                        && n.file_path.as_deref() == Some(proj.file_path.as_str())
                })
                .map(|n| (n.id.clone(), digest(&n.body)))
                .collect();
            manifest
                .base_file_nodes
                .insert(proj.file_path.clone(), nodes);
            files.insert(proj.file_path, proj.bytes);
        }
    }
    for lang in languages {
        let modules = {
            let _guard = ket_core::startup_profile_guard("lens.project", || {
                format!("part=adapter lang={lang}")
            });
            registry.get_adapter(lang)?.project(graph)?
        };
        let _decl_guard = ket_core::startup_profile_guard("lens.project", || {
            format!("part=declarations lang={lang} modules={}", modules.len())
        });
        let mut projected_count_by_module: BTreeMap<String, usize> = BTreeMap::new();
        for module in &modules {
            *projected_count_by_module
                .entry(module.module_name.clone())
                .or_insert(0) += 1;
        }
        for module in modules {
            let rel = module.file_path.unwrap_or(module.file_name);
            ket_core::validate_relative_path(&rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            if ignores.ignored(Path::new(&rel), false)? {
                continue;
            }
            let projected_count = projected_count_by_module
                .get(&module.module_name)
                .copied()
                .unwrap_or(1);
            let module_nodes = projected_file_nodes(
                graph,
                lang,
                &module.module_name,
                &rel,
                projected_count,
            );
            let nodes: BTreeMap<NodeId, String> = module_nodes
                .iter()
                .map(|node| (node.id.clone(), digest(&node.body)))
                .collect();
            let names: BTreeMap<NodeId, String> = module_nodes
                .iter()
                .map(|node| (node.id.clone(), node.name.clone()))
                .collect();
            let raw_hash = digest(module.code.as_bytes());
            let reused_hashes = if portable.is_none() {
                previous.and_then(|(old, allow_formatted)| {
                    let raw_matches = if old.projection_hashes.contains_key(&rel) {
                        allow_formatted
                            && old.file_hashes.contains_key(&rel)
                            && old.projection_hashes.get(&rel).map(String::as_str)
                                == Some(raw_hash.as_str())
                    } else {
                        old.file_hashes.get(&rel).map(String::as_str) == Some(raw_hash.as_str())
                    };
                    if raw_matches
                        && old.base_file_nodes.get(&rel) == Some(&nodes)
                        && old.base_node_names.get(&rel) == Some(&names)
                    {
                        old.base_declarations.get(&rel).cloned()
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            manifest.base_file_nodes.insert(rel.clone(), nodes);
            manifest.base_node_names.insert(rel.clone(), names);
            let decl_hashes = match reused_hashes {
                Some(hashes) => Some(hashes),
                None => merge::hashes(registry, lang, &module.code),
            };
            if let Some(hashes) = decl_hashes {
                manifest.base_declarations.insert(rel.clone(), hashes);
            }
            if blob_assets.contains_key(&rel)
                || manifest.lazy_assets.contains_key(&rel)
                || files
                    .insert(rel.clone(), module.code.into_bytes())
                    .is_some()
            {
                return Err(format!("Conflicting projections for {rel}"));
            }
            manifest.file_hashes.insert(rel, raw_hash);
        }
    }
    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(graph) {
        if !files.contains_key(".env.example") && !ignores.ignored(Path::new(".env.example"), false)? {
            files.insert(".env.example".to_string(), redacted_env.into_bytes());
        }
    }
    for (rel, bytes) in &files {
        if !manifest.file_hashes.contains_key(rel) {
            manifest.file_hashes.insert(rel.clone(), digest(bytes));
        }
    }
    Ok((manifest, files, blob_assets))
}

/// Open a safe schema-only lens for an unauthorized or agent session.
///
/// Projects `.env.example` and `.env` with non-secret defaults + `<REDACTED:scope>` placeholders
/// and never writes decrypted secret values to disk.
pub fn open_agent_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    if work_dir
        .join(".ket-lens/manifest.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        LocalLensManifest::load(work_dir)?;
    }
    let (mut manifest, mut files, blob_assets) = project(
        registry,
        graph,
        work_dir,
        frontier,
        &LensMaterializationMode::Eager,
        None,
    )?;
    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(graph) {
        let bytes = redacted_env.into_bytes();
        files.insert(".env.example".to_string(), bytes.clone());
        files.insert(".env".to_string(), bytes);
        for (rel, b) in &files {
            manifest.file_hashes.insert(rel.clone(), digest(b));
        }
    }
    {
        let _write_guard = ket_core::startup_profile_guard("lens.materialize", || {
            format!("part=write_files files={} blobs={}", files.len(), blob_assets.len())
        });
        for (rel, bytes) in files {
            write_file(work_dir, &rel, &bytes)?;
        }
        if !blob_assets.is_empty() {
            let store_root = graph.store_root().ok_or_else(|| {
                "Cannot materialize BlobRef binary assets in lens without a graph store_root"
                    .to_string()
            })?;
            let chunk_store = ChunkStore::open_readonly(store_root);
            for (rel, (_, blob_ref)) in blob_assets {
                write_blob_file(work_dir, &rel, &blob_ref, &chunk_store)?;
            }
        }
        manifest.record_clean_stats_for_all(work_dir);
    }
    {
        let _save_guard = ket_core::startup_profile_guard("lens.materialize", || {
            "part=manifest".to_owned()
        });
        manifest.save(work_dir)?;
    }
    Ok(manifest)
}

/// Compare raw projections before formatting. A formatted disk hash alone would
/// otherwise cause every subsequent sync to invoke the formatter again.
fn prepare_projection(
    registry: &LanguageRegistry,
    work_dir: &Path,
    old: Option<&LocalLensManifest>,
    next: &mut LocalLensManifest,
    files: &mut Files,
    accepted: Option<&Hashes>,
    project_root: Option<&Path>,
) -> Result<BTreeSet<String>, String> {
    let _guard = ket_core::startup_profile_guard("lens.project", || "part=prepare".to_owned());
    let mut unchanged = BTreeSet::new();
    if registry.formatters.is_none() && old.is_none_or(|m| m.projection_hashes.is_empty()) {
        return Ok(unchanged);
    }
    for rel in next.base_node_names.keys() {
        let Some(lang) = language(registry, rel) else {
            continue;
        };
        let raw = &next.file_hashes[rel];
        let previous = old.filter(|m| {
            m.file_hashes.contains_key(rel)
                && m.projection_hashes
                    .get(rel)
                    .or_else(|| m.file_hashes.get(rel))
                    == Some(raw)
        });
        if let Some(m) = previous {
            if accepted.is_some()
                || file_sha512_streaming(work_dir, rel)?.as_ref() == m.file_hashes.get(rel)
            {
                if let Some(hash) = m.projection_hashes.get(rel) {
                    next.projection_hashes.insert(rel.clone(), hash.clone());
                    next.file_hashes
                        .insert(rel.clone(), m.file_hashes[rel].clone());
                    if let Some(decls) = m.base_declarations.get(rel) {
                        next.base_declarations.insert(rel.clone(), decls.clone());
                    }
                }
                unchanged.insert(rel.clone());
                continue;
            }
        }
        let Some(fmt) = registry
            .formatters
            .as_ref()
            .filter(|f| f.commands.contains_key(lang))
        else {
            continue;
        };
        if !accepted.is_some_and(|paths| paths.contains_key(rel))
            && file_sha512_streaming(work_dir, rel)?.as_ref() == Some(raw)
        {
            continue;
        }
        let formatted = fmt.format(project_root, lang, rel, &files[rel], |path| {
            files.get(path).map(Vec::as_slice)
        })?;
        let source = std::str::from_utf8(&formatted).map_err(|e| e.to_string())?;
        if let Some(decls) = merge::hashes(registry, lang, source) {
            next.base_declarations.insert(rel.clone(), decls);
        } else if next.base_declarations.contains_key(rel) {
            return Err(format!("Formatter produced invalid declarations in {rel}"));
        }
        next.projection_hashes.insert(rel.clone(), raw.clone());
        let hash = digest(&formatted);
        let cache = work_dir.join(".ket-lens/base");
        if work_dir.join(".ket-lens").is_symlink() || cache.is_symlink() {
            return Err("Refusing to store the base in a symlink".into());
        }
        crate::write_atomic(&cache.join(&hash), &formatted)?;
        next.file_hashes.insert(rel.clone(), hash);
        files.insert(rel.clone(), formatted);
    }
    Ok(unchanged)
}

/// Project an unformatted base for initialization or a read-only diff.
pub fn open_raw_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    materialize_lens(
        registry,
        graph,
        work_dir,
        frontier,
        &LensMaterializationMode::Eager,
        false,
    )
}

pub fn open_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    open_human_lens_with_mode(
        registry,
        graph,
        work_dir,
        frontier,
        &LensMaterializationMode::Eager,
    )
}

/// Open a human lens working directory with explicit [`LensMaterializationMode`]
/// (`Eager`, `Lazy`, or `Selective` dirty-cone hydration).
pub fn open_human_lens_with_mode(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
) -> Result<LocalLensManifest, String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let manifest = materialize_lens(registry, graph, work_dir, frontier, mode, true)?;
    {
        let _cache_guard = ket_core::startup_profile_guard("lens.materialize", || {
            "part=cache_sources".to_owned()
        });
        merge::cache_sources(work_dir, graph, &manifest)?;
    }
    Ok(manifest)
}

fn materialize_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
    format: bool,
) -> Result<LocalLensManifest, String> {
    let old = work_dir
        .join(".ket-lens/manifest.json")
        .try_exists()
        .map_err(|e| e.to_string())?
        .then(|| LocalLensManifest::load(work_dir))
        .transpose()?;
    let (mut manifest, mut files, blob_assets) = project(
        registry,
        graph,
        work_dir,
        frontier,
        mode,
        old.as_ref().map(|m| (m, false)),
    )?;
    let unchanged = if format {
        prepare_projection(
            registry,
            work_dir,
            old.as_ref(),
            &mut manifest,
            &mut files,
            None,
            graph.project_root(),
        )?
    } else {
        BTreeSet::new()
    };
    {
        let _write_guard = ket_core::startup_profile_guard("lens.materialize", || {
            format!("part=write_files files={} blobs={}", files.len(), blob_assets.len())
        });
        for (rel, bytes) in files {
            if !unchanged.contains(&rel)
                && (registry.formatters.is_none()
                    || file_sha512_streaming(work_dir, &rel)?.as_ref()
                        != manifest.file_hashes.get(&rel))
            {
                write_file(work_dir, &rel, &bytes)?;
            }
        }
        if !blob_assets.is_empty() {
            let store_root = graph.store_root().ok_or_else(|| {
                "Cannot materialize BlobRef binary assets in lens without a graph store_root"
                    .to_string()
            })?;
            let chunk_store = ChunkStore::open_readonly(store_root);
            for (rel, (_, blob_ref)) in blob_assets {
                write_blob_file(work_dir, &rel, &blob_ref, &chunk_store)?;
            }
        }
        if format {
            manifest.record_clean_stats_for_all(work_dir);
        }
    }
    {
        let _save_guard = ket_core::startup_profile_guard("lens.materialize", || {
            "part=manifest".to_owned()
        });
        manifest.save(work_dir)?;
    }
    Ok(manifest)
}

/// Immutable, revision-consistent workspace snapshot for detached lens projection.
///
/// Captured under a brief `.ket/lock` so slow lens materialization, formatting, and
/// reconciliation (`ket lens spawn`, `ket open`, `ket sync`) run completely outside
/// `.ket/lock` and workspace mutexes.
#[derive(Clone)]
pub struct LensProjectionSnapshot {
    pub registry: std::sync::Arc<LanguageRegistry>,
    pub graph: SemanticGraph,
    pub frontier: FrontierId,
    pub revision: String,
    pub source_dir: PathBuf,
    pub store_root: PathBuf,
    pub decrypted_confidential: bool,
    pub eager_human: bool,
}

impl std::fmt::Debug for LensProjectionSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LensProjectionSnapshot")
            .field("frontier", &self.frontier)
            .field("revision", &self.revision)
            .field("source_dir", &self.source_dir)
            .field("store_root", &self.store_root)
            .field("decrypted_confidential", &self.decrypted_confidential)
            .field("eager_human", &self.eager_human)
            .finish_non_exhaustive()
    }
}

impl LensProjectionSnapshot {
    /// Capture a revision-consistent projection snapshot from an already-locked workspace.
    pub fn capture_locked(ws: &KetWorkspaceServer) -> Result<Self, String> {
        Ok(Self {
            registry: std::sync::Arc::clone(&ws.registry),
            graph: ws.repo.graph.clone(),
            frontier: ws.repo.frontier_id(),
            revision: ws.revision_id()?,
            source_dir: ws
                .source_dir
                .canonicalize()
                .unwrap_or_else(|_| ws.source_dir.clone()),
            store_root: ws
                .store_root
                .canonicalize()
                .unwrap_or_else(|_| ws.store_root.clone()),
            decrypted_confidential: false,
            eager_human: true,
        })
    }

    /// Capture an actor-scoped projection snapshot (enforcing read ACLs and confidentiality
    /// scopes) from an already-locked workspace.
    pub fn capture_for_actor_locked(
        ws: &KetWorkspaceServer,
        policy: &ket_crypto::CapabilityPolicy,
        enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
    ) -> Result<Self, String> {
        let view = ws.decrypt_graph_for_actor(policy, enc_kp)?;
        Ok(Self {
            registry: std::sync::Arc::clone(&ws.registry),
            graph: view.graph,
            frontier: ws.repo.frontier_id(),
            revision: ws.revision_id()?,
            source_dir: ws
                .source_dir
                .canonicalize()
                .unwrap_or_else(|_| ws.source_dir.clone()),
            store_root: ws
                .store_root
                .canonicalize()
                .unwrap_or_else(|_| ws.store_root.clone()),
            decrypted_confidential: view.decrypted_confidential,
            eager_human: enc_kp.is_some(),
        })
    }

    /// Resolve `actor_id`'s effective policy and capture an actor-scoped projection snapshot
    /// from an already-locked workspace.
    pub fn capture_for_actor_id_locked(
        ws: &KetWorkspaceServer,
        actor_id: &str,
        enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
    ) -> Result<Self, String> {
        let policy = ws
            .effective_actor_policy(actor_id)
            .ok_or_else(|| format!("Failed to resolve effective policy for '{actor_id}'"))?;
        Self::capture_for_actor_locked(ws, &policy, enc_kp)
    }

    /// Materialize this snapshot into `work_dir` completely outside `.ket/lock`, acquiring
    /// only Level 1 `<lens>/.ket-lens/lock`.
    pub fn materialize_lens(
        &self,
        work_dir: &Path,
        binding: Option<LensBinding>,
    ) -> Result<LocalLensManifest, String> {
        let mut manifest = if self.decrypted_confidential {
            let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
            materialize_lens(
                &self.registry,
                &self.graph,
                work_dir,
                &self.frontier,
                &LensMaterializationMode::Eager,
                true,
            )?
        } else if self.eager_human {
            open_human_lens(&self.registry, &self.graph, work_dir, &self.frontier)?
        } else {
            open_agent_lens(&self.registry, &self.graph, work_dir, &self.frontier)?
        };
        if let Some(binding) = binding {
            manifest.apply_binding(binding);
            let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
            manifest.save(work_dir)?;
        }
        Ok(manifest)
    }

    /// Ensure an in-place workspace root has a `.ket-lens/manifest.json` baseline using
    /// this captured snapshot without touching `.ket/lock`.
    pub fn ensure_in_place_lens(&self, dir: &Path) -> Result<(), String> {
        let canon_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        if (dir == self.source_dir || canon_dir == self.source_dir)
            && !dir.join(".ket-lens/manifest.json").exists()
        {
            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
            let manifest = open_raw_lens(&self.registry, &self.graph, tmp.path(), &self.frontier)?;
            let _lens_lock = super::commit::LensLock::acquire(dir)?;
            manifest.save(dir)?;
        }
        Ok(())
    }

    /// Reconcile an existing human lens working directory against this captured snapshot
    /// completely outside `.ket/lock`.
    pub fn sync_human_lens(&self, work_dir: &Path) -> Result<(Vec<String>, Vec<String>), String> {
        sync_human_lens(&self.registry, &self.graph, work_dir, &self.frontier)
    }
}

/// Acquire a brief `.ket/lock`, validate an optional `expected_revision`, capture an
/// immutable [`LensProjectionSnapshot`], and immediately release `.ket/lock`.
pub fn capture_lens_projection_snapshot(
    ws: &mut KetWorkspaceServer,
    expected_revision: Option<&str>,
    stale_error: &str,
) -> Result<LensProjectionSnapshot, String> {
    ws.with_snapshot(|ws| {
        let snapshot = LensProjectionSnapshot::capture_locked(ws)?;
        if let Some(expected) = expected_revision {
            if expected != snapshot.revision {
                return Err(stale_error.to_owned());
            }
        }
        Ok(snapshot)
    })
}

/// Acquire a brief `.ket/lock`, resolve `actor_id`'s effective policy and scoped graph view,
/// capture an immutable [`LensProjectionSnapshot`], and immediately release `.ket/lock`.
pub fn capture_lens_projection_snapshot_for_actor_id(
    ws: &mut KetWorkspaceServer,
    actor_id: &str,
    enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
) -> Result<LensProjectionSnapshot, String> {
    ws.with_snapshot(|ws| LensProjectionSnapshot::capture_for_actor_id_locked(ws, actor_id, enc_kp))
}

/// Open a capability- and confidentiality-scoped lens for a principal.
///
/// - Authorized principals holding a scope's DEK (and allowed by `policy.allowed_secret_scopes`
///   and `policy.allowed_read_modules`) transparently receive decrypted source bodies.
/// - Unauthorized principals/agents receive compilable contract stubs (`.d.ts`, `.pyi`, Rust
///   `unimplemented!()` stubs) for `BodyOnly` and read-restricted modules, zero files for
///   `OpaqueScope` modules, and schema-only `<REDACTED:scope>` `.env.example` / `.env` files.
pub fn open_lens_for_actor(
    ws: &KetWorkspaceServer,
    work_dir: &Path,
    policy: &ket_crypto::CapabilityPolicy,
    enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
) -> Result<LocalLensManifest, String> {
    let view = ws.decrypt_graph_for_actor(policy, enc_kp)?;
    let frontier = ws.repo.frontier_id();
    if view.decrypted_confidential {
        let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
        materialize_lens(
            &ws.registry,
            &view.graph,
            work_dir,
            &frontier,
            &LensMaterializationMode::Eager,
            true,
        )
    } else if enc_kp.is_some() {
        open_human_lens(&ws.registry, &view.graph, work_dir, &frontier)
    } else {
        open_agent_lens(&ws.registry, &view.graph, work_dir, &frontier)
    }
}

/// Hydrate a single lazy binary [`BlobRef`] asset in `work_dir` on demand by streaming
/// directly from `store_root`'s chunk store.
pub fn hydrate_lens_asset(
    work_dir: &Path,
    store_root: &Path,
    rel_path: &str,
) -> Result<bool, String> {
    ket_core::validate_relative_path(rel_path)
        .map_err(|e| format!("Unsafe lens path {rel_path}: {e}"))?;
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let mut manifest = LocalLensManifest::load(work_dir)?;
    let Some(blob_ref) = manifest.lazy_assets.remove(rel_path) else {
        return Ok(false);
    };
    let chunk_store = ChunkStore::open_readonly(store_root);
    write_blob_file(work_dir, rel_path, &blob_ref, &chunk_store)?;
    if let Ok(meta) = fs::symlink_metadata(work_dir.join(rel_path)) {
        manifest.record_file_stat(rel_path, &meta, &blob_ref.sha512);
    } else {
        manifest.file_stats.remove(rel_path);
    }
    manifest
        .file_hashes
        .insert(rel_path.to_string(), blob_ref.sha512);
    manifest.finalize_file_stats(work_dir);
    manifest.save(work_dir)?;
    Ok(true)
}

/// Selectively hydrate ONLY lazy binary [`BlobRef`] assets whose `NodeId`s fall within
/// `dirty_cone_node_ids`, returning the list of hydrated relative paths.
pub fn hydrate_lens_cone(
    graph: &SemanticGraph,
    work_dir: &Path,
    store_root: &Path,
    dirty_cone_node_ids: &BTreeSet<NodeId>,
) -> Result<Vec<String>, String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let mut manifest = LocalLensManifest::load(work_dir)?;
    if manifest.lazy_assets.is_empty() {
        return Ok(Vec::new());
    }
    let chunk_store = ChunkStore::open_readonly(store_root);
    let mut hydrated = Vec::new();
    for id in dirty_cone_node_ids {
        let Some(node) = graph.get_node(id).filter(|n| n.kind == NodeKind::Asset) else {
            continue;
        };
        let rel = node.file_path.as_deref().unwrap_or(&node.name);
        if let Some(blob_ref) = manifest.lazy_assets.remove(rel) {
            write_blob_file(work_dir, rel, &blob_ref, &chunk_store)?;
            if let Ok(meta) = fs::symlink_metadata(work_dir.join(rel)) {
                manifest.record_file_stat(rel, &meta, &blob_ref.sha512);
            } else {
                manifest.file_stats.remove(rel);
            }
            manifest
                .file_hashes
                .insert(rel.to_string(), blob_ref.sha512);
            hydrated.push(rel.to_string());
        }
    }
    if !hydrated.is_empty() {
        manifest.finalize_file_stats(work_dir);
        manifest.save(work_dir)?;
    }
    Ok(hydrated)
}

/// Ensure an in-place workspace root has a `.ket-lens/manifest.json` baseline
/// without rewriting working files on disk.
pub fn ensure_in_place_lens(ws: &KetWorkspaceServer, dir: &Path) -> Result<(), String> {
    if dir == ws.source_dir && !dir.join(".ket-lens/manifest.json").exists() {
        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let manifest = open_raw_lens(
            &ws.registry,
            &ws.repo.graph,
            tmp.path(),
            &ws.repo.frontier_id(),
        )?;
        manifest.save(dir)?;
    }
    Ok(())
}

pub fn sync_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let old = LocalLensManifest::load(work_dir)?;
    let mode = if old.lazy_assets.is_empty() {
        LensMaterializationMode::Eager
    } else {
        let mut hydrate_paths = BTreeSet::new();
        for rel in old.file_hashes.keys() {
            if !old.lazy_assets.contains_key(rel) {
                hydrate_paths.insert(rel.clone());
            }
        }
        LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths,
        }
    };
    reconcile(
        registry,
        graph,
        work_dir,
        frontier,
        &old,
        &Hashes::new(),
        &BTreeSet::new(),
        &mode,
    )
}

/// Sync a human lens working directory with an explicit [`LensMaterializationMode`].
pub fn sync_human_lens_with_mode(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let old = LocalLensManifest::load(work_dir)?;
    reconcile(
        registry,
        graph,
        work_dir,
        frontier,
        &old,
        &Hashes::new(),
        &BTreeSet::new(),
        mode,
    )
}

/// Refresh `.ket-lens/manifest.json` after resolving a superposition on `resolved_node_id`,
/// clearing its preserved base state while retaining any unrelated dirty local edits.
pub fn refresh_lens_after_resolve(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    resolved_node_id: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let _lens_lock = super::commit::LensLock::acquire(work_dir)?;
    let old = LocalLensManifest::load(work_dir)?;
    let mode = if old.lazy_assets.is_empty() {
        LensMaterializationMode::Eager
    } else {
        let mut hydrate_paths = BTreeSet::new();
        for rel in old.file_hashes.keys() {
            if !old.lazy_assets.contains_key(rel) {
                hydrate_paths.insert(rel.clone());
            }
        }
        LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths,
        }
    };
    let mut landed_nodes = BTreeSet::new();
    landed_nodes.insert(resolved_node_id.to_owned());
    let mut accepted = Hashes::new();
    let target_rel = graph
        .get_node(resolved_node_id)
        .and_then(|n| n.file_path.as_deref())
        .or_else(|| {
            old.preserved_node_bases
                .get(resolved_node_id)
                .and_then(|pb| pb.file_path.as_deref())
        })
        .or_else(|| {
            old.base_file_nodes
                .iter()
                .find_map(|(rel, nodes)| nodes.contains_key(resolved_node_id).then_some(rel.as_str()))
        });
    if let Some(rel) = target_rel {
        let other_preserved = old
            .preserved_node_bases
            .iter()
            .any(|(nid, pb)| nid != resolved_node_id && pb.file_path.as_deref() == Some(rel));
        if !other_preserved {
            if let Some(hash) = file_sha512_streaming(work_dir, rel)? {
                accepted.insert(rel.to_owned(), hash);
            }
        }
    }
    reconcile(
        registry,
        graph,
        work_dir,
        frontier,
        &old,
        &accepted,
        &landed_nodes,
        &mode,
    )
}

fn collect_file_node_ids(
    old: &LocalLensManifest,
    next: &LocalLensManifest,
    rel: &str,
) -> BTreeSet<NodeId> {
    let mut ids = BTreeSet::new();
    if let Some(old_nodes) = old.base_file_nodes.get(rel) {
        ids.extend(old_nodes.keys().cloned());
    }
    if let Some(next_nodes) = next.base_file_nodes.get(rel) {
        ids.extend(next_nodes.keys().cloned());
    }
    for (node_id, pb) in &old.preserved_node_bases {
        if pb.file_path.as_deref() == Some(rel) {
            ids.insert(node_id.clone());
        }
    }
    ids
}

fn preserve_whole_file(
    old: &LocalLensManifest,
    next: &mut LocalLensManifest,
    graph: &SemanticGraph,
    frontier: &str,
    rel: &str,
    landed_nodes: &BTreeSet<NodeId>,
) {
    let node_ids = collect_file_node_ids(old, next, rel);
    let eff_decls = old.effective_base_declarations(rel);
    let mut any_unlanded_node = false;
    for node_id in &node_ids {
        if landed_nodes.contains(node_id) {
            continue;
        }
        any_unlanded_node = true;
        let eff_frontier = old.effective_node_base_frontier(node_id, rel);
        if eff_frontier == frontier {
            continue;
        }
        let decl_name = old.node_name_for(rel, node_id, graph);
        let decl_hash = decl_name
            .as_deref()
            .and_then(|name| eff_decls.as_ref().and_then(|d| d.get(name)))
            .cloned();
        next.preserved_node_bases.insert(
            node_id.clone(),
            PreservedBase {
                base_frontier: eff_frontier.to_owned(),
                file_path: Some(rel.to_owned()),
                declaration_name: decl_name,
                node_hash: old.effective_node_hash(node_id, rel).map(str::to_owned),
                declaration_hash: decl_hash,
                file_hash: None,
            },
        );
    }
    let eff_file_frontier = old.effective_file_base_frontier(rel);
    if eff_file_frontier != frontier && (node_ids.is_empty() || any_unlanded_node) {
        next.preserved_file_bases.insert(
            rel.to_owned(),
            PreservedBase {
                base_frontier: eff_file_frontier.to_owned(),
                file_path: Some(rel.to_owned()),
                declaration_name: None,
                node_hash: None,
                declaration_hash: None,
                file_hash: old.effective_file_hash(rel).map(str::to_owned),
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn preserve_dirty_code_nodes(
    old: &LocalLensManifest,
    next: &mut LocalLensManifest,
    graph: &SemanticGraph,
    frontier: &str,
    rel: &str,
    local_decls: &Hashes,
    landed_nodes: &BTreeSet<NodeId>,
) {
    let eff_base_decls = old.effective_base_declarations(rel);
    let remote_decls = next.base_declarations.get(rel);
    let node_ids = collect_file_node_ids(old, next, rel);
    for node_id in node_ids {
        if landed_nodes.contains(&node_id) {
            continue;
        }
        let old_name = old.node_name_for(rel, &node_id, graph);
        let new_name = next
            .base_node_names
            .get(rel)
            .and_then(|names| names.get(&node_id))
            .cloned()
            .or_else(|| graph.get_node(&node_id).map(|n| n.name.clone()))
            .or_else(|| old_name.clone());
        let exists_in_next = next
            .base_file_nodes
            .get(rel)
            .is_some_and(|nodes| nodes.contains_key(&node_id));
        let is_clean = if exists_in_next {
            new_name.as_deref().is_some_and(|name| {
                let local_h = local_decls.get(name);
                let remote_h = remote_decls.and_then(|d| d.get(name));
                local_h.is_some() && local_h == remote_h
            })
        } else {
            old_name
                .as_deref()
                .is_some_and(|name| !local_decls.contains_key(name))
        };
        if is_clean {
            continue;
        }
        let eff_frontier = old.effective_node_base_frontier(&node_id, rel);
        if eff_frontier == frontier {
            continue;
        }
        let decl_name = old_name.or(new_name);
        let decl_hash = decl_name
            .as_deref()
            .and_then(|name| eff_base_decls.as_ref().and_then(|d| d.get(name)))
            .cloned();
        next.preserved_node_bases.insert(
            node_id.clone(),
            PreservedBase {
                base_frontier: eff_frontier.to_owned(),
                file_path: Some(rel.to_owned()),
                declaration_name: decl_name,
                node_hash: old.effective_node_hash(&node_id, rel).map(str::to_owned),
                declaration_hash: decl_hash,
                file_hash: None,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    old: &LocalLensManifest,
    accepted: &Hashes,
    landed_nodes: &BTreeSet<NodeId>,
    mode: &LensMaterializationMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut next, mut files, blob_assets) =
        project(registry, graph, work_dir, frontier, mode, Some((old, true)))?;
    let unchanged = prepare_projection(
        registry,
        work_dir,
        Some(old),
        &mut next,
        &mut files,
        Some(accepted),
        graph.project_root(),
    )?;
    let chunk_store = graph.store_root().map(ChunkStore::open_readonly);
    let mut updated = Vec::new();
    let mut preserved = Vec::new();
    let mut clean_paths = BTreeSet::new();
    let paths: BTreeSet<String> = old
        .file_hashes
        .keys()
        .chain(old.preserved_file_bases.keys())
        .chain(
            old.preserved_node_bases
                .values()
                .filter_map(|pb| pb.file_path.as_ref()),
        )
        .chain(files.keys())
        .chain(blob_assets.keys())
        .chain(next.lazy_assets.keys())
        .cloned()
        .collect();
    let reconcile_guard = ket_core::startup_profile_guard("lens.materialize", || {
        format!("part=reconcile_files paths={}", paths.len())
    });
    let mut ignores = ProjectIgnores::new(work_dir);
    let mut hash_buf = vec![0u8; 64 * 1024];
    for rel in &paths {
        ket_core::validate_relative_path(rel)
            .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
        if ignores.ignored(Path::new(rel), false)? {
            continue;
        }
        let abs_path = ket_lang::resolve_output_file(work_dir, rel)?;
        let local_hash = match check_disk_file(old, work_dir, rel, &abs_path, &mut hash_buf)? {
            DiskFileChange::Clean => {
                if old.lazy_assets.contains_key(rel) && !abs_path.exists() {
                    None
                } else {
                    old.file_hashes.get(rel).cloned()
                }
            }
            DiskFileChange::Changed(h) => h,
        };
        if let Some((_, blob_ref)) = blob_assets.get(rel) {
            if local_hash.as_deref() == Some(blob_ref.sha512.as_str()) {
                clean_paths.insert(rel.clone());
                continue;
            }
            let base = old.effective_file_hash(rel);
            let was_lazy = old.lazy_assets.contains_key(rel) && local_hash.is_none();
            if was_lazy
                || local_hash.as_deref() == base
                || local_hash
                    .as_ref()
                    .is_some_and(|h| accepted.get(rel) == Some(h))
            {
                let cs = chunk_store.as_ref().ok_or_else(|| {
                    format!(
                        "Cannot materialize BlobRef asset '{rel}' without a graph store_root"
                    )
                })?;
                write_blob_file(work_dir, rel, blob_ref, cs)?;
                updated.push(rel.clone());
                clean_paths.insert(rel.clone());
            } else {
                preserved.push(rel.clone());
                preserve_whole_file(old, &mut next, graph, frontier, rel, landed_nodes);
            }
            continue;
        }
        if next.lazy_assets.contains_key(rel) {
            if local_hash.is_none() {
                continue;
            }
            let base = old.effective_file_hash(rel);
            if local_hash.as_deref() == base {
                remove_file(work_dir, rel)?;
                updated.push(rel.clone());
            } else {
                preserved.push(rel.clone());
                preserve_whole_file(old, &mut next, graph, frontier, rel, landed_nodes);
            }
            continue;
        }
        let remote = files.get(rel);
        if remote.is_none()
            && !old.base_file_nodes.contains_key(rel)
            && !old.lazy_assets.contains_key(rel)
            && !old.has_preserved_for(rel)
            && rel != ".env.example"
            && rel != ".env"
        {
            if let Some(local_h) = local_hash {
                if Some(&local_h) == accepted.get(rel)
                    || Some(local_h.as_str()) == old.effective_file_hash(rel)
                {
                    next.file_hashes.insert(rel.clone(), local_h);
                    clean_paths.insert(rel.clone());
                } else if let Some(old_h) = old.file_hashes.get(rel) {
                    next.file_hashes.insert(rel.clone(), old_h.clone());
                    preserved.push(rel.clone());
                }
            }
            continue;
        }
        if unchanged.contains(rel) && next.projection_hashes.contains_key(rel) {
            if local_hash.as_ref() == next.file_hashes.get(rel) {
                clean_paths.insert(rel.clone());
                continue;
            }
            let local = if local_hash.is_some() {
                read_file(work_dir, rel)?
            } else {
                None
            };
            preserved.push(rel.clone());
            if let Some(decls) = local
                .as_deref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(|source| merge::hashes(registry, language(registry, rel)?, source))
            {
                preserve_dirty_code_nodes(
                    old,
                    &mut next,
                    graph,
                    frontier,
                    rel,
                    &decls,
                    landed_nodes,
                );
            } else {
                preserve_whole_file(old, &mut next, graph, frontier, rel, landed_nodes);
            }
            continue;
        }
        if remote.is_some()
            && !next.projection_hashes.contains_key(rel)
            && local_hash.as_ref() == next.file_hashes.get(rel)
        {
            clean_paths.insert(rel.clone());
            continue;
        }
        if remote.is_none() && local_hash.is_none() {
            continue;
        }
        let base = old.effective_file_hash(rel);
        if accepted.get(rel).is_none()
            && (local_hash.as_deref() == base
                || (local_hash.is_none() && old.lazy_assets.contains_key(rel)))
        {
            if let Some(bytes) = remote {
                write_file(work_dir, rel, bytes)?;
                clean_paths.insert(rel.clone());
            } else {
                remove_file(work_dir, rel)?;
            }
            updated.push(rel.clone());
            continue;
        }
        let local = if local_hash.is_some() {
            read_file(work_dir, rel)?
        } else {
            None
        };
        if local.as_ref() == remote {
            if remote.is_some() {
                clean_paths.insert(rel.clone());
            }
            continue;
        }
        if let (Some(hash), Some(local), Some(remote)) = (accepted.get(rel), &local, remote) {
            if local_hash.as_ref() == Some(hash)
                && (next.projection_hashes.contains_key(rel)
                    || graph.find_asset_by_path(rel).is_some())
            {
                write_file(work_dir, rel, remote)?;
                updated.push(rel.clone());
                clean_paths.insert(rel.clone());
                continue;
            }
            if local_hash.as_ref() == Some(hash)
                && local
                    .split(u8::is_ascii_whitespace)
                    .filter(|s| !s.is_empty())
                    .eq(remote
                        .split(u8::is_ascii_whitespace)
                        .filter(|s| !s.is_empty()))
            {
                next.file_hashes.insert(rel.clone(), hash.clone());
                clean_paths.insert(rel.clone());
                continue;
            }
        }
        if local_hash.as_deref() == base || (local_hash.is_none() && old.lazy_assets.contains_key(rel))
        {
            if let Some(bytes) = remote {
                write_file(work_dir, rel, bytes)?;
                clean_paths.insert(rel.clone());
            } else {
                remove_file(work_dir, rel)?;
            }
            updated.push(rel.clone());
            continue;
        }
        let landed_names: BTreeSet<String> = landed_nodes
            .iter()
            .filter_map(|id| {
                let in_old = old
                    .base_file_nodes
                    .get(rel)
                    .is_some_and(|nodes| nodes.contains_key(id))
                    || old
                        .preserved_node_bases
                        .get(id)
                        .is_some_and(|pb| pb.file_path.as_deref() == Some(rel));
                in_old
                    .then(|| old.node_name_for(rel, id, graph))
                    .flatten()
            })
            .collect();
        if let (Some(local_bytes), Some(lang)) = (
            local.as_deref(),
            language(registry, rel).filter(|_| graph.find_asset_by_path(rel).is_none()),
        ) {
            if !landed_names.is_empty() {
                if let Some(decls) = old.effective_base_declarations(rel) {
                    if merge::all_declarations_clean_or_landed(
                        registry,
                        lang,
                        &decls,
                        local_bytes,
                        &landed_names,
                    ) {
                        if let Some(bytes) = remote {
                            write_file(work_dir, rel, bytes)?;
                            clean_paths.insert(rel.clone());
                        } else {
                            remove_file(work_dir, rel)?;
                        }
                        updated.push(rel.clone());
                        continue;
                    }
                }
            }
        }
        preserved.push(rel.clone());
        let remote_changed = old.file_hashes.get(rel) != next.file_hashes.get(rel);
        let had_preserved = old.has_preserved_for(rel);
        if let (Some(local_bytes), Some(remote_bytes), Some(lang)) = (
            local,
            remote,
            language(registry, rel).filter(|_| graph.find_asset_by_path(rel).is_none()),
        ) {
            let eff_decls = old.effective_base_declarations(rel);
            let final_local = if let Some(decls) = eff_decls
                .as_ref()
                .filter(|_| remote_changed || had_preserved || !landed_names.is_empty())
            {
                let context = old.base_node_names.get(rel).map(|names| merge::Context {
                    dir: work_dir,
                    graph,
                    names,
                });
                if let Some(merged) = merge::three_way(
                    registry,
                    lang,
                    context,
                    decls,
                    &local_bytes,
                    remote_bytes,
                    &landed_names,
                ) {
                    if merged != local_bytes {
                        write_file(work_dir, rel, &merged)?;
                        updated.push(rel.clone());
                    }
                    merged
                } else {
                    preserve_whole_file(old, &mut next, graph, frontier, rel, landed_nodes);
                    continue;
                }
            } else {
                local_bytes
            };
            if final_local == *remote_bytes {
                preserved.pop();
                clean_paths.insert(rel.clone());
                continue;
            }
            if let Some(local_decls) = std::str::from_utf8(&final_local)
                .ok()
                .and_then(|s| merge::hashes(registry, lang, s))
            {
                preserve_dirty_code_nodes(
                    old,
                    &mut next,
                    graph,
                    frontier,
                    rel,
                    &local_decls,
                    landed_nodes,
                );
                continue;
            }
        }
        preserve_whole_file(old, &mut next, graph, frontier, rel, landed_nodes);
    }
    next.copy_bindings_from(old);
    next.record_clean_stats_for_paths(work_dir, &clean_paths);
    drop(reconcile_guard);
    {
        let _cache_guard = ket_core::startup_profile_guard("lens.materialize", || {
            "part=cache_sources".to_owned()
        });
        merge::cache_sources(work_dir, graph, &next)?;
    }
    {
        let _save_guard = ket_core::startup_profile_guard("lens.materialize", || {
            "part=manifest".to_owned()
        });
        next.save(work_dir)?;
    }
    Ok((updated, preserved))
}

/// Advance the local lens after a byte-preserving migration without rewriting any source.
pub(super) fn advance_schema(
    server: &KetWorkspaceServer,
    previous: &str,
    reviewed: Option<&str>,
    receipt: &ket_core::schema_change::Receipt,
) -> Result<(), String> {
    fn replace<T>(path: &str, previous: &mut BTreeMap<String, T>, next: &mut BTreeMap<String, T>) {
        previous.remove(path);
        if let Some(value) = next.remove(path) {
            previous.insert(path.into(), value);
        }
    }
    let root = &server.source_dir;
    if !root.join(".ket-lens/manifest.json").exists() {
        return Ok(());
    }
    let mut manifest = LocalLensManifest::load(root)?;
    if manifest.base_frontier != previous {
        return Err("Lens has another base. Run ket sync".into());
    }
    let file = crate::plugins::FILE;
    if file_sha512_streaming(root, file)?.as_deref() != reviewed {
        return Err("Local plugin proposal changed during apply".into());
    }
    let frontier = server.repo.frontier_id();
    let (mut next, files, _) = project(
        &server.registry,
        &server.repo.graph,
        root,
        &frontier,
        &LensMaterializationMode::Eager,
        None,
    )?;
    for path in receipt.content.keys().map(String::as_str).chain([file]) {
        if path != file
            && (manifest.has_preserved_for(path)
                || file_sha512_streaming(root, path)?.as_ref() != next.file_hashes.get(path))
        {
            return Err(format!(
                "Migration conflict on local {path}. Reconcile against {previous}"
            ));
        }
        replace(path, &mut manifest.file_hashes, &mut next.file_hashes);
        replace(
            path,
            &mut manifest.base_declarations,
            &mut next.base_declarations,
        );
        replace(
            path,
            &mut manifest.base_file_nodes,
            &mut next.base_file_nodes,
        );
        replace(
            path,
            &mut manifest.base_node_names,
            &mut next.base_node_names,
        );
        manifest.projection_hashes.remove(path);
        manifest.lazy_assets.remove(path);
        manifest.file_stats.remove(path);
    }
    match files.get(file) {
        Some(bytes) => write_file(root, file, bytes)?,
        None if reviewed.is_some() => remove_file(root, file)?,
        None => {}
    }
    for path in receipt.content.keys().map(String::as_str).chain([file]) {
        if let Some(expected_hash) = manifest.file_hashes.get(path).cloned() {
            if let Ok(meta) = fs::symlink_metadata(root.join(path)) {
                manifest.record_file_stat(path, &meta, &expected_hash);
            }
        }
    }
    manifest.finalize_file_stats(root);
    manifest.base_frontier = frontier;
    manifest.save(root)
}

#[cfg(test)]
mod stat_fast_path_tests {
    use super::*;

    fn sample_stat(hash: &str) -> FileStatFingerprint {
        FileStatFingerprint {
            len: 42,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 100,
            ctime_secs: Some(1_700_000_000),
            ctime_nanos: Some(100),
            ino: Some(99),
            dev: Some(7),
            hash_prefix: hash_prefix_u64(hash),
        }
    }

    #[test]
    fn stat_match_accepts_older_unmodified_and_rejects_every_mutation_and_racy_tick() {
        let hash = digest(b"hello world");
        let cached = sample_stat(&hash);
        let recorded = Some((1_700_000_000, 200));

        assert!(stat_is_clean_match(&cached, &cached, &hash, recorded));
        assert!(!stat_is_clean_match(&cached, &cached, &hash, None));
        assert!(!stat_is_clean_match(
            &cached,
            &cached,
            &hash,
            Some((1_700_000_000, 100))
        ));
        assert!(!stat_is_clean_match(
            &cached,
            &cached,
            &hash,
            Some((1_700_000_000, 50))
        ));

        let mut ctime_changed = cached.clone();
        ctime_changed.ctime_nanos = Some(101);
        assert!(!stat_is_clean_match(&cached, &ctime_changed, &hash, recorded));

        let mut len_changed = cached.clone();
        len_changed.len = 43;
        assert!(!stat_is_clean_match(&cached, &len_changed, &hash, recorded));

        let mut ino_changed = cached.clone();
        ino_changed.ino = Some(100);
        assert!(!stat_is_clean_match(&cached, &ino_changed, &hash, recorded));

        let mut no_ctime = cached.clone();
        no_ctime.ctime_secs = None;
        assert!(!stat_is_clean_match(&no_ctime, &no_ctime, &hash, recorded));

        let other_hash = digest(b"hello worle");
        assert!(!stat_is_clean_match(&cached, &cached, &other_hash, recorded));

        let mut no_prefix = cached;
        no_prefix.hash_prefix = None;
        assert!(!stat_is_clean_match(&no_prefix, &no_prefix, "short", recorded));
    }
}
