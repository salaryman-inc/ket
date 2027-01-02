//! Copy-on-write and safe atomic lens file/asset materialization built on Ket's
//! shared `#352`/`#353` [`FilesystemMaterializer`].
//!
//! Enforces:
//! - Exact authorized rendered-byte reuse only (keyed by rendered `SHA-512` and length,
//!   after frontier selection, formatting, personal projection, redactions, and stubs).
//! - Never clones an entire backing directory or another agent's dirty lens.
//! - Keeps `.ket-lens/`, credentials, confidential decrypted files, `.env`, personal
//!   projections, and private lenses isolated from shared backing caches and enforces
//!   owner-only permissions (`FileConfidentiality::Private`) where required.
//! - Populates `.ket/cache/lens-backing/` only when verified native `CoW` is active so
//!   forced-copy and non-CoW filesystems never pay double disk writes.

use super::{LensProjectionMode, LocalLensManifest};
use ket_core::{BlobRef, NodeId, RedactionRegistry};
use ket_lang::filesystem::{
    canonicalize_safe_root, is_meta_link_or_reparse, is_symlink_or_reparse_point,
    open_source_nofollow, validate_source_file,
};
use ket_lang::{
    default_clone_backend, force_copy_env_enabled, sweep_stale_interrupted_staging_in_dirs,
    CapabilityStatus, ChunkStore, CloneBackend, FallbackReason, FileMaterializeRequest,
    FilesystemMaterializer, MaterializationError, MaterializationErrorKind,
    MaterializationOutcome, MaterializationStrategy, MaterializerConfig, MaterializerPolicy,
    PermissionPolicy, ProbeOptions, StorageCodecRegistry, StreamMaterializeRequest,
    DEFAULT_TRANSIENT_STALE_AFTER,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Relative path inside `<store_root>` for the non-authoritative, content-addressed
/// verified backing cache used when native copy-on-write is verified.
pub const LENS_BACKING_CACHE_REL: &str = ".ket/cache/lens-backing";

const HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Configuration and security context controlling how lens files and assets are materialized.
#[derive(Debug, Clone, Default)]
pub struct LensMaterializeOptions {
    /// Explicit copy-on-write vs forced-copy policy (`None` honors `KET_LENS_FS_FORCE_COPY`).
    pub policy: Option<MaterializerPolicy>,
    /// Optional custom [`CloneBackend`] (defaults to [`default_clone_backend`]).
    pub clone_backend: Option<Arc<dyn CloneBackend>>,
    /// Optional explicit backing workspace `source_dir` (defaults to `graph.project_root()`).
    pub source_dir: Option<PathBuf>,
    /// Optional explicit backing `.ket/` `store_root` (defaults to `graph.store_root()`).
    pub store_root: Option<PathBuf>,
    /// Whether this projection decrypted any confidential (`BodyOnly` / `OpaqueScope`) nodes.
    pub decrypted_confidential: bool,
    /// Exact node IDs decrypted from confidential scopes so their projected files are forced private.
    pub decrypted_node_ids: BTreeSet<NodeId>,
    /// Whether this materialization is an unregistered private lens checkout (`0o600`/`0o700`).
    pub private_lens: bool,
    /// Projection mode governing whether output is isolated from shared backing caches.
    pub projection_mode: LensProjectionMode,
    /// Optional project canonical projection configuration used when `projection_mode == Canonical`.
    pub canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
    /// Optional workspace redaction registry used to scrub sensitive tokens/paths from errors.
    pub redaction: Option<RedactionRegistry>,
    /// Conservative minimum age before automatic scoped sweeps may remove orphaned dead-process
    /// staging/probe files (defaults to [`DEFAULT_TRANSIENT_STALE_AFTER`]).
    pub stale_sweep_after: Option<Duration>,
}

impl LensMaterializeOptions {
    /// Construct default options honoring `KET_LENS_FS_FORCE_COPY`.
    pub fn from_env() -> Self {
        Self {
            policy: Some(if force_copy_env_enabled() {
                MaterializerPolicy::ForceCopy
            } else {
                MaterializerPolicy::PreferCopyOnWrite
            }),
            ..Self::default()
        }
    }

    /// Construct options for a strictly private lens checkout (`FileConfidentiality::Private`).
    pub fn private_lens() -> Self {
        Self {
            private_lens: true,
            ..Self::from_env()
        }
    }

    /// Override the effective materializer policy (`PreferCopyOnWrite` or `ForceCopy`).
    pub fn with_policy(mut self, policy: MaterializerPolicy) -> Self {
        self.policy = Some(effective_policy(policy));
        self
    }

    /// Inject a custom [`CloneBackend`] (for example [`ket_lang::RecordingCloneBackend`]).
    pub fn with_backend(mut self, backend: Arc<dyn CloneBackend>) -> Self {
        self.clone_backend = Some(backend);
        self
    }

    pub(crate) fn effective_policy(&self) -> MaterializerPolicy {
        match self.policy {
            Some(policy) => effective_policy(policy),
            None => {
                if force_copy_env_enabled() {
                    MaterializerPolicy::ForceCopy
                } else {
                    MaterializerPolicy::PreferCopyOnWrite
                }
            }
        }
    }
}

fn effective_policy(requested: MaterializerPolicy) -> MaterializerPolicy {
    if requested == MaterializerPolicy::ForceCopy || force_copy_env_enabled() {
        MaterializerPolicy::ForceCopy
    } else {
        MaterializerPolicy::PreferCopyOnWrite
    }
}

/// Structured materialization telemetry produced by lens spawn, open, sync, refresh, and hydrate.
///
/// Explicitly separates native copy-on-write clones from private-copy fallbacks and tracks
/// logical vs materialized vs copied vs dehydrated byte counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensMaterializationSummary {
    pub native_copy_on_write_files: usize,
    pub private_copy_files: usize,
    pub reused_from_source_dir_files: usize,
    pub reused_from_backing_cache_files: usize,
    pub skipped_unchanged_files: usize,
    pub dehydrated_assets: usize,
    pub removed_files: usize,
    pub swept_transient_files: usize,
    pub logical_bytes: u64,
    pub materialized_bytes: u64,
    pub native_cloned_bytes: u64,
    pub copied_bytes: u64,
    pub dehydrated_asset_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_reasons: Vec<FallbackReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
}

impl LensMaterializationSummary {
    fn push_reason(&mut self, reason: FallbackReason) {
        if !self.fallback_reasons.contains(&reason) {
            self.fallback_reasons.push(reason);
        }
    }

    fn record_outcome(&mut self, outcome: &MaterializationOutcome, backing: BackingOrigin) {
        self.logical_bytes = self.logical_bytes.saturating_add(outcome.bytes_written);
        self.materialized_bytes = self
            .materialized_bytes
            .saturating_add(outcome.bytes_written);
        match outcome.strategy {
            MaterializationStrategy::NativeCopyOnWrite => {
                self.native_copy_on_write_files += 1;
                self.native_cloned_bytes = self
                    .native_cloned_bytes
                    .saturating_add(outcome.bytes_written);
                if self.backend_id.is_none() {
                    self.backend_id.clone_from(&outcome.backend_id);
                }
            }
            MaterializationStrategy::PrivateCopy
            | MaterializationStrategy::ProtectedImmutableHardlink => {
                self.private_copy_files += 1;
                self.copied_bytes = self.copied_bytes.saturating_add(outcome.bytes_written);
            }
        }
        match backing {
            BackingOrigin::SourceDir => self.reused_from_source_dir_files += 1,
            BackingOrigin::BackingCache => self.reused_from_backing_cache_files += 1,
            BackingOrigin::DirectWrite => {}
        }
        for &reason in &outcome.fallback_reasons {
            self.push_reason(reason);
        }
    }

    pub(crate) const fn record_skipped_unchanged(&mut self, byte_len: u64) {
        self.skipped_unchanged_files += 1;
        self.logical_bytes = self.logical_bytes.saturating_add(byte_len);
        self.materialized_bytes = self.materialized_bytes.saturating_add(byte_len);
    }

    pub(crate) const fn record_dehydrated_asset(&mut self, byte_len: u64) {
        self.dehydrated_assets += 1;
        self.logical_bytes = self.logical_bytes.saturating_add(byte_len);
        self.dehydrated_asset_bytes = self.dehydrated_asset_bytes.saturating_add(byte_len);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackingOrigin {
    SourceDir,
    BackingCache,
    DirectWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateMatch {
    Matched,
    Missing,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateOutcome {
    Materialized,
    Missing,
    Mismatch,
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn hash_file_stream(path: &Path, buf: &mut [u8]) -> Result<(u64, String), MaterializationError> {
    let mut file = open_source_nofollow(path)?;
    let mut hasher = Sha512::new();
    let mut total = 0u64;
    loop {
        let n = file
            .read(buf)
            .map_err(|e| MaterializationError::from_io("hash_backing_candidate", Some(path), &e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn backing_cache_rel_for_sha512(sha512: &str) -> Option<(String, String)> {
    if sha512.len() != 128 || !sha512.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lowered = sha512.to_ascii_lowercase();
    let shard = lowered[..2].to_owned();
    let rel = format!("v1/{shard}/{lowered}");
    Some((shard, rel))
}

fn ensure_safe_subdir(parent: &Path, child: &str) -> Result<PathBuf, MaterializationError> {
    let target = parent.join(child);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::ContainmentViolation,
                    "ensure_backing_cache_dir",
                    "refusing symlink or reparse point in .ket/cache/lens-backing chain",
                )
                .with_path(&target));
            }
            if !meta.is_dir() {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::InvalidPath,
                    "ensure_backing_cache_dir",
                    "backing cache path component is not a directory",
                )
                .with_path(&target));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match fs::create_dir(&target) {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&target).map_err(|me| {
                        MaterializationError::from_io("ensure_backing_cache_dir", Some(&target), &me)
                    })?;
                    if is_meta_link_or_reparse(&meta) || !meta.is_dir() {
                        return Err(MaterializationError::new(
                            MaterializationErrorKind::ContainmentViolation,
                            "ensure_backing_cache_dir",
                            "backing cache path became unsafe during creation",
                        )
                        .with_path(&target));
                    }
                }
                Err(ce) => {
                    return Err(MaterializationError::from_io(
                        "ensure_backing_cache_dir",
                        Some(&target),
                        &ce,
                    ));
                }
            }
        }
        Err(err) => {
            return Err(MaterializationError::from_io(
                "ensure_backing_cache_dir",
                Some(&target),
                &err,
            ));
        }
    }
    Ok(target)
}

/// Determine whether a projected file must be materialized with [`FileConfidentiality::Private`]
/// and excluded from all shared backing reuse.
pub(crate) fn is_file_confidential(
    rel: &str,
    manifest: &LocalLensManifest,
    options: &LensMaterializeOptions,
) -> bool {
    if options.private_lens {
        return true;
    }
    if options.decrypted_confidential && options.decrypted_node_ids.is_empty() {
        return true;
    }
    manifest.base_file_nodes.get(rel).is_some_and(|nodes| {
        nodes
            .keys()
            .any(|node_id| options.decrypted_node_ids.contains(node_id))
    })
}

/// Stateful per-operation materialization session sharing one [`FilesystemMaterializer`]
/// capability cache and reusable hash buffer across all files in a lens operation.
pub(crate) struct LensMaterializationSession {
    materializer: FilesystemMaterializer,
    work_dir: PathBuf,
    verified_source_root: Option<PathBuf>,
    store_ket_dir: Option<PathBuf>,
    backing_cache_root: Option<PathBuf>,
    backing_cow_verified: Option<bool>,
    swept_cache_shards: BTreeSet<String>,
    stale_sweep_after: Duration,
    projection_mode: LensProjectionMode,
    redaction: Option<RedactionRegistry>,
    hash_buf: Vec<u8>,
    summary: LensMaterializationSummary,
}

impl LensMaterializationSession {
    pub(crate) fn open(
        work_dir: &Path,
        source_dir: Option<&Path>,
        store_root: Option<&Path>,
        options: &LensMaterializeOptions,
    ) -> Result<Self, String> {
        let format_err = |err: &MaterializationError| -> String {
            options
                .redaction
                .as_ref()
                .map_or_else(|| err.to_string(), |r| err.redacted(r).to_string())
        };

        if !work_dir.exists() {
            fs::create_dir_all(work_dir).map_err(|e| {
                let err = MaterializationError::from_io("create_lens_root", Some(work_dir), &e);
                format_err(&err)
            })?;
        }
        let canon_work =
            canonicalize_safe_root(work_dir, "open_lens_materializer").map_err(|e| format_err(&e))?;

        let policy = options.effective_policy();
        let config = MaterializerConfig {
            policy,
            ..MaterializerConfig::default()
        };
        let backend = options
            .clone_backend
            .clone()
            .unwrap_or_else(default_clone_backend);
        let materializer = FilesystemMaterializer::with_backend(config, backend);

        let verified_source_root = if options.private_lens {
            None
        } else {
            source_dir.and_then(|src| {
                let canon_src = canonicalize_safe_root(src, "lens_source_root").ok()?;
                (!paths_overlap(&canon_src, &canon_work)).then_some(canon_src)
            })
        };

        let store_ket_dir = if options.private_lens
            || options.projection_mode == LensProjectionMode::Personal
        {
            None
        } else {
            store_root.and_then(|sr| {
                let canon_sr = canonicalize_safe_root(sr, "lens_store_root").ok()?;
                if paths_overlap(&canon_sr, &canon_work) {
                    return None;
                }
                let ket_dir = canon_sr.join(".ket");
                let canon_ket = canonicalize_safe_root(&ket_dir, "lens_store_ket_dir").ok()?;
                Some(canon_ket)
            })
        };

        let backing_cache_root = store_ket_dir.as_ref().and_then(|ket_dir| {
            let cache_dir = ket_dir.join("cache");
            if is_symlink_or_reparse_point(&cache_dir).unwrap_or(true) {
                return None;
            }
            let backing = cache_dir.join("lens-backing");
            if is_symlink_or_reparse_point(&backing).unwrap_or(true) {
                return None;
            }
            backing
                .is_dir()
                .then(|| canonicalize_safe_root(&backing, "lens_backing_cache_root").ok())
                .flatten()
        });

        let mut summary = LensMaterializationSummary::default();
        if policy == MaterializerPolicy::ForceCopy {
            summary.push_reason(FallbackReason::ForcedCopyPolicy);
        }

        Ok(Self {
            materializer,
            work_dir: canon_work,
            verified_source_root,
            store_ket_dir,
            backing_cache_root,
            backing_cow_verified: None,
            swept_cache_shards: BTreeSet::new(),
            stale_sweep_after: options
                .stale_sweep_after
                .unwrap_or(DEFAULT_TRANSIENT_STALE_AFTER),
            projection_mode: options.projection_mode,
            redaction: options.redaction.clone(),
            hash_buf: vec![0u8; HASH_BUFFER_BYTES],
            summary,
        })
    }

    fn format_error(&self, err: &MaterializationError) -> String {
        self.redaction
            .as_ref()
            .map_or_else(|| err.to_string(), |r| err.redacted(r).to_string())
    }

    /// Non-recursively sweep genuinely stale Ket-generated staging/probe files strictly inside
    /// `work_dir` and the existing parent directories of `rel_paths` (never walking unrelated,
    /// private, or ignored subtrees).
    pub(crate) fn sweep_stale_for_rel_paths<'a>(
        &mut self,
        rel_paths: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), String> {
        let mut target_dirs = Vec::new();
        target_dirs.push(self.work_dir.clone());
        for rel in rel_paths {
            if ket_core::validate_relative_path(rel).is_err() {
                continue;
            }
            if let Some(parent) = Path::new(rel).parent() {
                if !parent.as_os_str().is_empty() {
                    target_dirs.push(self.work_dir.join(parent));
                }
            }
        }
        let report = sweep_stale_interrupted_staging_in_dirs(
            &self.work_dir,
            &target_dirs,
            self.stale_sweep_after,
        )
        .map_err(|e| self.format_error(&e))?;
        self.summary.swept_transient_files += report.removed_files;
        Ok(())
    }

    fn sweep_backing_cache_shard(&mut self, cache_root: &Path, shard: &str) {
        if !self.swept_cache_shards.insert(shard.to_owned()) {
            return;
        }
        let dirs = vec![cache_root.to_path_buf(), cache_root.join("v1").join(shard)];
        if let Ok(report) =
            sweep_stale_interrupted_staging_in_dirs(cache_root, &dirs, self.stale_sweep_after)
        {
            self.summary.swept_transient_files += report.removed_files;
        }
    }

    fn backing_cow_supported(&mut self) -> bool {
        if let Some(verified) = self.backing_cow_verified {
            return verified;
        }
        if self.projection_mode == LensProjectionMode::Personal
            || self.materializer.config().policy == MaterializerPolicy::ForceCopy
        {
            self.backing_cow_verified = Some(false);
            return false;
        }
        let Some(probe_dir) = self
            .backing_cache_root
            .clone()
            .or_else(|| self.store_ket_dir.clone())
        else {
            self.backing_cow_verified = Some(false);
            return false;
        };
        let report = self.materializer.probe_cached(
            &probe_dir,
            &self.work_dir,
            &ProbeOptions {
                policy: self.materializer.config().policy,
                ..ProbeOptions::default()
            },
        );
        let verified = report.clone_capability.status == CapabilityStatus::Verified;
        if !verified {
            if let Some(reason) = report.clone_capability.reason {
                self.summary.push_reason(reason);
            }
        }
        self.backing_cow_verified = Some(verified);
        verified
    }

    fn ensure_backing_cache_root(&mut self) -> Option<PathBuf> {
        if let Some(existing) = self.backing_cache_root.clone() {
            return Some(existing);
        }
        let ket_dir = self.store_ket_dir.clone()?;
        let cache_dir = ensure_safe_subdir(&ket_dir, "cache").ok()?;
        let backing_dir = ensure_safe_subdir(&cache_dir, "lens-backing").ok()?;
        let canon = canonicalize_safe_root(&backing_dir, "lens_backing_cache_root").ok()?;
        self.backing_cache_root = Some(canon.clone());
        Some(canon)
    }

    fn classify_candidate(
        &mut self,
        candidate_path: &Path,
        authorized_root: &Path,
        expected_len: u64,
        expected_sha512: &str,
    ) -> Result<CandidateMatch, MaterializationError> {
        let validated = match validate_source_file(candidate_path, Some(authorized_root)) {
            Ok(v) => v,
            Err(err) if err.kind == MaterializationErrorKind::NotFound => {
                return Ok(CandidateMatch::Missing);
            }
            Err(err)
                if matches!(
                    err.kind,
                    MaterializationErrorKind::InvalidPath
                        | MaterializationErrorKind::ContainmentViolation
                        | MaterializationErrorKind::PermissionDenied
                ) =>
            {
                return Ok(CandidateMatch::Mismatch);
            }
            Err(err) => return Err(err),
        };
        if validated.len != expected_len {
            return Ok(CandidateMatch::Mismatch);
        }
        let (actual_len, actual_sha512) =
            match hash_file_stream(&validated.canon_path, &mut self.hash_buf) {
                Ok(v) => v,
                Err(err) if err.kind == MaterializationErrorKind::NotFound => {
                    return Ok(CandidateMatch::Missing);
                }
                Err(err)
                    if matches!(
                        err.kind,
                        MaterializationErrorKind::PermissionDenied
                            | MaterializationErrorKind::ContainmentViolation
                    ) =>
                {
                    return Ok(CandidateMatch::Mismatch);
                }
                Err(err) => return Err(err),
            };
        if actual_len == expected_len && actual_sha512.eq_ignore_ascii_case(expected_sha512) {
            Ok(CandidateMatch::Matched)
        } else {
            Ok(CandidateMatch::Mismatch)
        }
    }

    fn try_materialize_from_candidate(
        &mut self,
        candidate_path: &Path,
        authorized_root: &Path,
        rel: &str,
        expected_len: u64,
        expected_sha512: &str,
        origin: BackingOrigin,
    ) -> Result<CandidateOutcome, String> {
        match self
            .classify_candidate(candidate_path, authorized_root, expected_len, expected_sha512)
            .map_err(|e| self.format_error(&e))?
        {
            CandidateMatch::Matched => {}
            CandidateMatch::Missing => return Ok(CandidateOutcome::Missing),
            CandidateMatch::Mismatch => return Ok(CandidateOutcome::Mismatch),
        }

        let mut req = FileMaterializeRequest::editable(candidate_path, &self.work_dir, rel);
        req.authorized_source_root = Some(authorized_root);
        req.expected_sha512 = Some(expected_sha512);
        req.permissions = PermissionPolicy::standard();
        req.overwrite = true;

        match self.materializer.materialize_from_file(&req) {
            Ok(outcome) => {
                self.summary.record_outcome(&outcome, origin);
                Ok(CandidateOutcome::Materialized)
            }
            Err(err) if err.kind == MaterializationErrorKind::NotFound => {
                Ok(CandidateOutcome::Missing)
            }
            Err(err) if err.kind == MaterializationErrorKind::Integrity => {
                Ok(CandidateOutcome::Mismatch)
            }
            Err(err) => Err(self.format_error(&err)),
        }
    }

    /// Check whether `work_dir/<rel>` is already a verified, non-symlink regular file matching
    /// `expected_len`, `expected_sha512`, and confidentiality mode requirements.
    pub(crate) fn work_dir_file_matches_exact(
        &mut self,
        rel: &str,
        expected_len: u64,
        expected_sha512: &str,
        confidential: bool,
    ) -> bool {
        if ket_core::validate_relative_path(rel).is_err() {
            return false;
        }
        let target = self.work_dir.join(rel);
        let Ok(validated) = validate_source_file(&target, Some(&self.work_dir)) else {
            return false;
        };
        if validated.len != expected_len {
            return false;
        }
        if confidential && !validated.is_private_mode {
            return false;
        }
        match hash_file_stream(&validated.canon_path, &mut self.hash_buf) {
            Ok((len, sha)) => len == expected_len && sha.eq_ignore_ascii_case(expected_sha512),
            Err(_) => false,
        }
    }

    /// Materialize an exact authorized rendered source/text file into `work_dir/<rel>`.
    pub(crate) fn materialize_source_file(
        &mut self,
        rel: &str,
        bytes: &[u8],
        expected_sha512: &str,
        confidential: bool,
    ) -> Result<(), String> {
        let expected_len = bytes.len() as u64;
        let allow_shared_backing = !confidential && rel != ".env";

        if allow_shared_backing {
            if let Some(source_root) = self.verified_source_root.clone() {
                let source_candidate = source_root.join(rel);
                if self.try_materialize_from_candidate(
                    &source_candidate,
                    &source_root,
                    rel,
                    expected_len,
                    expected_sha512,
                    BackingOrigin::SourceDir,
                )? == CandidateOutcome::Materialized
                {
                    return Ok(());
                }
            }

            if self.projection_mode != LensProjectionMode::Personal {
                if let Some((shard, cache_rel)) = backing_cache_rel_for_sha512(expected_sha512) {
                    let mut replace_corrupt = false;
                    if let Some(existing_cache_root) = self.backing_cache_root.clone() {
                        self.sweep_backing_cache_shard(&existing_cache_root, &shard);
                        let cache_candidate = existing_cache_root.join(&cache_rel);
                        match self.try_materialize_from_candidate(
                            &cache_candidate,
                            &existing_cache_root,
                            rel,
                            expected_len,
                            expected_sha512,
                            BackingOrigin::BackingCache,
                        )? {
                            CandidateOutcome::Materialized => return Ok(()),
                            CandidateOutcome::Missing => {}
                            CandidateOutcome::Mismatch => {
                                replace_corrupt = true;
                            }
                        }
                    }

                    if self.backing_cow_supported() {
                        if let Some(cache_root) = self.ensure_backing_cache_root() {
                            self.sweep_backing_cache_shard(&cache_root, &shard);
                            let mut cache_req =
                                StreamMaterializeRequest::editable(&cache_root, &cache_rel);
                            cache_req.expected_sha512 = Some(expected_sha512);
                            cache_req.permissions = PermissionPolicy::standard();
                            cache_req.overwrite = replace_corrupt;
                            let populated = match self
                                .materializer
                                .materialize_bytes(&cache_req, bytes)
                            {
                                Ok(_) => true,
                                Err(err) if err.kind == MaterializationErrorKind::AlreadyExists => {
                                    true
                                }
                                Err(_) => false,
                            };
                            if populated {
                                let cache_candidate = cache_root.join(&cache_rel);
                                if self.try_materialize_from_candidate(
                                    &cache_candidate,
                                    &cache_root,
                                    rel,
                                    expected_len,
                                    expected_sha512,
                                    BackingOrigin::BackingCache,
                                )? == CandidateOutcome::Materialized
                                {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut req = StreamMaterializeRequest::editable(&self.work_dir, rel);
        req.expected_sha512 = Some(expected_sha512);
        req.permissions = if confidential {
            PermissionPolicy::private()
        } else {
            PermissionPolicy::standard()
        };
        req.overwrite = true;

        let outcome = self
            .materializer
            .materialize_bytes(&req, bytes)
            .map_err(|e| self.format_error(&e))?;
        self.summary
            .record_outcome(&outcome, BackingOrigin::DirectWrite);
        Ok(())
    }

    /// Materialize a verified [`BlobRef`] binary asset into `work_dir/<rel>` using `CoW` from a
    /// verified backing copy when available, or bounded-memory streaming from [`ChunkStore`].
    pub(crate) fn materialize_blob_asset(
        &mut self,
        rel: &str,
        blob_ref: &BlobRef,
        chunk_store: &ChunkStore,
        confidential: bool,
    ) -> Result<(), String> {
        blob_ref.validate()?;
        let expected_sha512 = blob_ref.sha512.as_str();
        let expected_len = blob_ref.byte_len;
        let allow_shared_backing = !confidential && rel != ".env";

        if allow_shared_backing {
            if let Some(source_root) = self.verified_source_root.clone() {
                let source_candidate = source_root.join(rel);
                if self.try_materialize_from_candidate(
                    &source_candidate,
                    &source_root,
                    rel,
                    expected_len,
                    expected_sha512,
                    BackingOrigin::SourceDir,
                )? == CandidateOutcome::Materialized
                {
                    return Ok(());
                }
            }

            if self.projection_mode != LensProjectionMode::Personal {
                if let Some((shard, cache_rel)) = backing_cache_rel_for_sha512(expected_sha512) {
                    let mut replace_corrupt = false;
                    if let Some(existing_cache_root) = self.backing_cache_root.clone() {
                        self.sweep_backing_cache_shard(&existing_cache_root, &shard);
                        let cache_candidate = existing_cache_root.join(&cache_rel);
                        match self.try_materialize_from_candidate(
                            &cache_candidate,
                            &existing_cache_root,
                            rel,
                            expected_len,
                            expected_sha512,
                            BackingOrigin::BackingCache,
                        )? {
                            CandidateOutcome::Materialized => return Ok(()),
                            CandidateOutcome::Missing => {}
                            CandidateOutcome::Mismatch => {
                                replace_corrupt = true;
                            }
                        }
                    }

                    if self.backing_cow_supported() {
                        if let Some(cache_root) = self.ensure_backing_cache_root() {
                            self.sweep_backing_cache_shard(&cache_root, &shard);
                            let codecs = StorageCodecRegistry::default();
                            let reader = chunk_store.open_blob_reader(blob_ref, &codecs)?;
                            let mut cache_req =
                                StreamMaterializeRequest::editable(&cache_root, &cache_rel);
                            cache_req.expected_sha512 = Some(expected_sha512);
                            cache_req.permissions = PermissionPolicy::standard();
                            cache_req.overwrite = replace_corrupt;
                            let populated = match self
                                .materializer
                                .materialize_reader(&cache_req, reader)
                            {
                                Ok(_) => true,
                                Err(err) if err.kind == MaterializationErrorKind::AlreadyExists => {
                                    true
                                }
                                Err(_) => false,
                            };
                            if populated {
                                let cache_candidate = cache_root.join(&cache_rel);
                                if self.try_materialize_from_candidate(
                                    &cache_candidate,
                                    &cache_root,
                                    rel,
                                    expected_len,
                                    expected_sha512,
                                    BackingOrigin::BackingCache,
                                )? == CandidateOutcome::Materialized
                                {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        }

        let codecs = StorageCodecRegistry::default();
        let reader = chunk_store.open_blob_reader(blob_ref, &codecs)?;
        let mut req = StreamMaterializeRequest::editable(&self.work_dir, rel);
        req.expected_sha512 = Some(expected_sha512);
        req.permissions = if confidential {
            PermissionPolicy::private()
        } else {
            PermissionPolicy::standard()
        };
        req.overwrite = true;

        let outcome = self
            .materializer
            .materialize_reader(&req, reader)
            .map_err(|e| self.format_error(&e))?;
        self.summary
            .record_outcome(&outcome, BackingOrigin::DirectWrite);
        Ok(())
    }

    /// Materialize local lens-only bytes (for example a three-way merged dirty file) directly
    /// via atomic staging without consulting or populating any shared backing source or cache.
    pub(crate) fn materialize_local_bytes(
        &mut self,
        rel: &str,
        bytes: &[u8],
        expected_sha512: &str,
        confidential: bool,
    ) -> Result<(), String> {
        let mut req = StreamMaterializeRequest::editable(&self.work_dir, rel);
        req.expected_sha512 = Some(expected_sha512);
        req.permissions = if confidential {
            PermissionPolicy::private()
        } else {
            PermissionPolicy::standard()
        };
        req.overwrite = true;

        let outcome = self
            .materializer
            .materialize_bytes(&req, bytes)
            .map_err(|e| self.format_error(&e))?;
        self.summary
            .record_outcome(&outcome, BackingOrigin::DirectWrite);
        Ok(())
    }

    /// Safely remove a regular file inside `work_dir` without following symlinks or reparse points.
    pub(crate) fn remove_file(&mut self, rel: &str) -> Result<(), String> {
        let removed = self
            .materializer
            .remove_materialized_file(&self.work_dir, rel)
            .map_err(|e| self.format_error(&e))?;
        if removed {
            self.summary.removed_files += 1;
        }
        Ok(())
    }

    pub(crate) const fn record_skipped_unchanged(&mut self, byte_len: u64) {
        self.summary.record_skipped_unchanged(byte_len);
    }

    pub(crate) const fn record_dehydrated_asset(&mut self, byte_len: u64) {
        self.summary.record_dehydrated_asset(byte_len);
    }

    pub(crate) fn into_summary(self) -> LensMaterializationSummary {
        self.summary
    }
}
