//! Safe atomic file materialization, copy-on-write fallback, private writable copies,
//! and interrupted staging cleanup.

use super::backend::{
    default_clone_backend, force_copy_env_enabled, CloneBackend, CloneFailureKind,
};
#[cfg(unix)]
use super::containment::sync_directory;
use super::containment::{
    apply_staged_file_permissions, apply_staged_path_permissions, canonicalize_safe_root,
    is_meta_link_or_reparse, is_same_file, open_source_nofollow,
    reverify_destination_before_publish, strip_verbatim, sync_file,
    validate_and_prepare_destination, validate_source_file, verify_source_protected_immutable,
    OsVolumeDetector, VolumeDetector,
};
use super::probe::{
    probe_filesystem_capabilities_with, CapabilityCache, SharedCapabilityCache,
};
use super::types::{
    classify_io_error, parse_transient_ket_fs_file, CapabilityCacheConfig, CapabilityStatus,
    DataClass, FallbackReason, FileConfidentiality, FileMaterializeRequest,
    FilesystemCapabilityReport, MaterializationError, MaterializationErrorKind,
    MaterializationOutcome, MaterializationStrategy, MaterializerPolicy, PermissionPolicy,
    ProbeOptions, SourceImmutabilityProof, StreamMaterializeRequest, SweepReport,
    ToolLinkSemantics, VolumeRelationship, STAGING_FILE_PREFIX,
};
use rand_core::RngCore as _;
use sha2::{Digest, Sha512};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

const STREAM_BUFFER_BYTES: usize = 64 * 1024;
const LIVE_PID_REUSE_STALE_AFTER: Duration = Duration::from_hours(1);

static STAGE_NONCE: AtomicU64 = AtomicU64::new(1);
static ACTIVE_TRANSIENT_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn active_transient_paths() -> &'static Mutex<HashSet<PathBuf>> {
    ACTIVE_TRANSIENT_PATHS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn normalize_transient_path(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return strip_verbatim(canon_parent).join(name);
        }
    }
    strip_verbatim(path.to_path_buf())
}

pub(super) fn register_active_transient_path(path: &Path) -> PathBuf {
    let key = normalize_transient_path(path);
    let mut guard = active_transient_paths()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.insert(key.clone());
    key
}

pub(super) fn unregister_active_transient_path(key: &Path) {
    let mut guard = active_transient_paths()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.remove(key);
}

fn is_active_transient_path(path: &Path) -> bool {
    let key = normalize_transient_path(path);
    let guard = active_transient_paths()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.contains(&key)
}

/// Configuration for [`FilesystemMaterializer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaterializerConfig {
    /// Whether to prefer verified native copy-on-write or force private copies.
    pub policy: MaterializerPolicy,
    /// Whether to `fsync` staged files and parent directories on publish.
    pub sync_on_publish: bool,
    /// Configuration for the valid-only capability cache.
    pub cache_config: CapabilityCacheConfig,
}

impl Default for MaterializerConfig {
    fn default() -> Self {
        Self {
            policy: MaterializerPolicy::PreferCopyOnWrite,
            sync_on_publish: false,
            cache_config: CapabilityCacheConfig::default(),
        }
    }
}

impl MaterializerConfig {
    /// Build configuration honoring [`super::types::FORCE_COPY_ENV`].
    pub fn from_env() -> Self {
        let policy = if force_copy_env_enabled() {
            MaterializerPolicy::ForceCopy
        } else {
            MaterializerPolicy::PreferCopyOnWrite
        };
        Self {
            policy,
            ..Self::default()
        }
    }
}

struct StagingGuard {
    path: PathBuf,
    active_key: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        let active_key = register_active_transient_path(&path);
        Self {
            path,
            active_key,
            armed: true,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
        unregister_active_transient_path(&self.active_key);
    }
}

fn unique_staging_path(parent_dir: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    let _ = rand_core::OsRng.try_fill_bytes(&mut rand_bytes);
    let suffix = hex::encode(rand_bytes);
    parent_dir.join(format!("{STAGING_FILE_PREFIX}{pid}-{seq}-{suffix}.tmp"))
}

fn create_private_staged_file(
    path: &Path,
    confidentiality: FileConfidentiality,
) -> Result<File, MaterializationError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| MaterializationError::from_io("create_staged_file", Some(path), &e))?;
    #[cfg(windows)]
    if confidentiality == FileConfidentiality::Private {
        super::containment::restrict_windows_private_acl(path)?;
    }
    #[cfg(not(windows))]
    let _ = confidentiality;
    Ok(file)
}

fn hash_file_sha512(path: &Path) -> Result<(u64, String), MaterializationError> {
    let mut file = open_source_nofollow(path)?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| MaterializationError::from_io("hash_file_sha512", Some(path), &e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn verify_expected_sha512(
    actual: &str,
    expected: Option<&str>,
    path: &Path,
) -> Result<(), MaterializationError> {
    if let Some(exp) = expected {
        if !actual.eq_ignore_ascii_case(exp) {
            return Err(MaterializationError::new(
                MaterializationErrorKind::Integrity,
                "verify_sha512",
                format!("SHA-512 digest mismatch: expected {exp}, got {actual}"),
            )
            .with_path(path));
        }
    }
    Ok(())
}

fn publish_staged_file(
    staged: &mut StagingGuard,
    canon_root: &Path,
    dest: &Path,
    overwrite: bool,
    sync_parent: bool,
) -> Result<(), MaterializationError> {
    #[cfg(not(unix))]
    let _ = sync_parent;
    reverify_destination_before_publish(canon_root, dest)?;

    if !overwrite {
        if fs::symlink_metadata(dest).is_ok() {
            return Err(MaterializationError::new(
                MaterializationErrorKind::AlreadyExists,
                "publish_staged_file",
                "destination file already exists and overwrite is disabled",
            )
            .with_path(dest));
        }
        match fs::hard_link(staged.path(), dest) {
            Ok(()) => {
                let _ = fs::remove_file(staged.path());
                staged.disarm();
                #[cfg(unix)]
                if sync_parent {
                    if let Some(parent) = dest.parent() {
                        sync_directory(parent)?;
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::AlreadyExists,
                    "publish_staged_file",
                    "destination file already exists and overwrite is disabled",
                )
                .with_path(dest));
            }
            Err(e) if classify_io_error(&e) == MaterializationErrorKind::Unsupported => {
                if fs::symlink_metadata(dest).is_ok() {
                    return Err(MaterializationError::new(
                        MaterializationErrorKind::AlreadyExists,
                        "publish_staged_file",
                        "destination file already exists and overwrite is disabled",
                    )
                    .with_path(dest));
                }
            }
            Err(e) => {
                return Err(MaterializationError::from_io(
                    "publish_staged_file",
                    Some(dest),
                    &e,
                ));
            }
        }
    }

    let rename_res = fs::rename(staged.path(), dest);
    #[cfg(windows)]
    let rename_res = match rename_res {
        Ok(()) => Ok(()),
        Err(err) if overwrite && err.kind() == io::ErrorKind::PermissionDenied => {
            if let Ok(meta) = fs::symlink_metadata(dest) {
                if !is_meta_link_or_reparse(&meta)
                    && meta.file_type().is_file()
                    && meta.permissions().readonly()
                {
                    let mut perms = meta.permissions();
                    super::containment::clear_readonly_attribute(&mut perms);
                    let _ = fs::set_permissions(dest, perms);
                }
            }
            fs::rename(staged.path(), dest)
        }
        Err(err) => Err(err),
    };
    rename_res
        .map_err(|e| MaterializationError::from_io("publish_staged_file", Some(dest), &e))?;
    staged.disarm();
    #[cfg(unix)]
    if sync_parent {
        if let Some(parent) = dest.parent() {
            sync_directory(parent)?;
        }
    }
    Ok(())
}

fn push_unique_reason(reasons: &mut Vec<FallbackReason>, reason: FallbackReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

/// Shared production API for capability probing, safe atomic file materialization,
/// native copy-on-write cloning with verified isolation, and private writable copies.
#[derive(Debug, Clone)]
pub struct FilesystemMaterializer {
    config: MaterializerConfig,
    clone_backend: Arc<dyn CloneBackend>,
    volume_detector: Arc<dyn VolumeDetector>,
    capability_cache: SharedCapabilityCache,
}

impl Default for FilesystemMaterializer {
    fn default() -> Self {
        Self::new(MaterializerConfig::default())
    }
}

impl FilesystemMaterializer {
    /// Construct a materializer using the default platform [`CloneBackend`] and [`OsVolumeDetector`].
    pub fn new(config: MaterializerConfig) -> Self {
        Self::with_components(
            config,
            default_clone_backend(),
            Arc::new(OsVolumeDetector),
            Arc::new(CapabilityCache::new(config.cache_config)),
        )
    }

    /// Construct a materializer honoring [`super::types::FORCE_COPY_ENV`].
    pub fn from_env() -> Self {
        Self::new(MaterializerConfig::from_env())
    }

    /// Construct a materializer with a custom [`CloneBackend`] (primary extension point for #353).
    pub fn with_backend(
        config: MaterializerConfig,
        clone_backend: Arc<dyn CloneBackend>,
    ) -> Self {
        Self::with_components(
            config,
            clone_backend,
            Arc::new(OsVolumeDetector),
            Arc::new(CapabilityCache::new(config.cache_config)),
        )
    }

    /// Construct a materializer with explicit backend, volume detector, and shared capability cache.
    pub fn with_components(
        config: MaterializerConfig,
        clone_backend: Arc<dyn CloneBackend>,
        volume_detector: Arc<dyn VolumeDetector>,
        capability_cache: SharedCapabilityCache,
    ) -> Self {
        Self {
            config,
            clone_backend,
            volume_detector,
            capability_cache,
        }
    }

    /// Return the active [`MaterializerConfig`].
    pub const fn config(&self) -> MaterializerConfig {
        self.config
    }

    /// Return the shared [`CapabilityCache`].
    pub const fn capability_cache(&self) -> &SharedCapabilityCache {
        &self.capability_cache
    }

    /// Run a fresh, uncached disposable capability probe between `cache_dir` and `destination_dir`.
    pub fn probe(
        &self,
        cache_dir: &Path,
        destination_dir: &Path,
        options: &ProbeOptions,
    ) -> FilesystemCapabilityReport {
        let mut effective = options.clone();
        if self.config.policy == MaterializerPolicy::ForceCopy {
            effective.policy = MaterializerPolicy::ForceCopy;
        }
        probe_filesystem_capabilities_with(
            cache_dir,
            destination_dir,
            &effective,
            self.clone_backend.as_ref(),
            self.volume_detector.as_ref(),
        )
    }

    /// Return a cached capability report while valid, otherwise execute a fresh disposable probe.
    pub fn probe_cached(
        &self,
        cache_dir: &Path,
        destination_dir: &Path,
        options: &ProbeOptions,
    ) -> FilesystemCapabilityReport {
        let mut effective = options.clone();
        if self.config.policy == MaterializerPolicy::ForceCopy {
            effective.policy = MaterializerPolicy::ForceCopy;
        }
        self.capability_cache.get_or_probe(
            cache_dir,
            destination_dir,
            &effective,
            self.clone_backend.as_ref(),
            self.volume_detector.as_ref(),
        )
    }

    /// Materialize a file from `request.source_path` into `request.destination_root/request.relative_path`.
    ///
    /// Guarantees:
    /// - Full destination and source containment validation (blocks symlinks, reparse points, and NTFS bypasses).
    /// - Prefers verified native copy-on-write for editable data; falls back safely to a private writable copy.
    /// - Never shares writable hardlinks or links to mutable caches or same-user read-only mode bits.
    /// - Preserves executable bits, strips special bits, and enforces private creation modes/ACLs for confidential files.
    /// - Stages atomically in the destination parent directory and cleans up partial staging files on any error.
    pub fn materialize_from_file(
        &self,
        request: &FileMaterializeRequest<'_>,
    ) -> Result<MaterializationOutcome, MaterializationError> {
        let dest = validate_and_prepare_destination(
            request.destination_root,
            request.relative_path,
            true,
        )?;
        if !request.overwrite && dest.target_exists {
            return Err(MaterializationError::new(
                MaterializationErrorKind::AlreadyExists,
                "materialize_from_file",
                "destination file already exists and overwrite is disabled",
            )
            .with_path(&dest.target_path));
        }

        let source = validate_source_file(request.source_path, request.authorized_source_root)?;
        if dest.target_exists && is_same_file(&source.canon_path, &dest.target_path) {
            return Err(MaterializationError::new(
                MaterializationErrorKind::InvalidPath,
                "materialize_from_file",
                "refusing to materialize a source file onto itself",
            )
            .with_path(&dest.target_path));
        }

        let probe_cache_dir = request
            .authorized_source_root
            .or_else(|| request.source_path.parent())
            .unwrap_or(&dest.parent_dir);
        let probe_opts = ProbeOptions {
            policy: self.config.policy,
            readonly_sample_source: Some(source.canon_path.clone()),
            probe_symlinks: false,
            dependency_link_semantics: request.link_semantics,
            dependency_source_protection: request.source_protection,
        };
        let report = self.probe_cached(probe_cache_dir, request.destination_root, &probe_opts);

        let mut fallback_reasons: Vec<FallbackReason> = Vec::new();

        if request.data_class == DataClass::ImmutableDependency
            && request.link_semantics == ToolLinkSemantics::AllowImmutableLinks
        {
            if request.permissions.confidentiality == FileConfidentiality::Private {
                push_unique_reason(
                    &mut fallback_reasons,
                    FallbackReason::ConfidentialityRequiresPrivateCopy,
                );
            } else if matches!(
                request.source_protection,
                SourceImmutabilityProof::Mutable | SourceImmutabilityProof::ReadOnlyBitsOnly
            ) {
                push_unique_reason(
                    &mut fallback_reasons,
                    FallbackReason::SourceNotProtectedImmutable,
                );
            } else if report.volume_relationship == VolumeRelationship::CrossVolume {
                push_unique_reason(&mut fallback_reasons, FallbackReason::CrossVolumeBoundary);
            } else if report.hardlink_capability.status != CapabilityStatus::Verified {
                push_unique_reason(
                    &mut fallback_reasons,
                    report
                        .hardlink_capability
                        .reason
                        .unwrap_or(FallbackReason::HardlinkUnsupported),
                );
            } else {
                let anchor_guard = StagingGuard::new(unique_staging_path(&dest.parent_dir));
                let anchor_file = create_private_staged_file(
                    anchor_guard.path(),
                    FileConfidentiality::Private,
                )?;
                drop(anchor_file);
                let protection_check = verify_source_protected_immutable(
                    &source.canon_path,
                    Some(anchor_guard.path()),
                    request.source_protection,
                );
                drop(anchor_guard);

                match protection_check {
                    Ok(()) => {
                        let verified_sha512 = if request.expected_sha512.is_some() {
                            let (_, actual) = hash_file_sha512(&source.canon_path)?;
                            verify_expected_sha512(
                                &actual,
                                request.expected_sha512,
                                &source.canon_path,
                            )?;
                            Some(actual)
                        } else {
                            None
                        };

                        let mut staged = StagingGuard::new(unique_staging_path(&dest.parent_dir));
                        match fs::hard_link(&source.canon_path, staged.path()) {
                            Ok(()) => {
                                publish_staged_file(
                                    &mut staged,
                                    &dest.canon_root,
                                    &dest.target_path,
                                    request.overwrite,
                                    self.config.sync_on_publish,
                                )?;
                                let executable = source.unix_mode.is_some_and(|m| (m & 0o111) != 0);
                                return Ok(MaterializationOutcome {
                                    destination: dest.target_path,
                                    strategy: MaterializationStrategy::ProtectedImmutableHardlink,
                                    backend_id: None,
                                    bytes_written: source.len,
                                    sha512: verified_sha512,
                                    executable,
                                    confidentiality: request.permissions.confidentiality,
                                    fallback_reasons,
                                });
                            }
                            Err(err) => {
                                let is_cross_dev = err.kind() == io::ErrorKind::CrossesDevices || {
                                    #[cfg(unix)]
                                    {
                                        err.raw_os_error() == Some(nix::libc::EXDEV)
                                    }
                                    #[cfg(windows)]
                                    {
                                        err.raw_os_error() == Some(17)
                                    }
                                    #[cfg(not(any(unix, windows)))]
                                    {
                                        false
                                    }
                                };
                                if is_cross_dev {
                                    self.capability_cache
                                        .invalidate_pair(probe_cache_dir, request.destination_root);
                                    push_unique_reason(
                                        &mut fallback_reasons,
                                        FallbackReason::CrossVolumeBoundary,
                                    );
                                } else {
                                    match classify_io_error(&err) {
                                        MaterializationErrorKind::PermissionDenied => {
                                            push_unique_reason(
                                                &mut fallback_reasons,
                                                FallbackReason::HardlinkPermissionDenied,
                                            );
                                        }
                                        MaterializationErrorKind::Unsupported => {
                                            self.capability_cache.invalidate_pair(
                                                probe_cache_dir,
                                                request.destination_root,
                                            );
                                            push_unique_reason(
                                                &mut fallback_reasons,
                                                FallbackReason::HardlinkUnsupported,
                                            );
                                        }
                                        _ => {
                                            return Err(MaterializationError::from_io(
                                                "hardlink_immutable_file",
                                                Some(&dest.target_path),
                                                &err,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(reason) => {
                        push_unique_reason(&mut fallback_reasons, reason);
                    }
                }
            }
        } else if request.data_class == DataClass::ImmutableDependency
            && request.link_semantics != ToolLinkSemantics::AllowImmutableLinks
        {
            push_unique_reason(
                &mut fallback_reasons,
                FallbackReason::LinkDisallowedByToolSemantics,
            );
        }

        if self.config.policy == MaterializerPolicy::ForceCopy {
            push_unique_reason(&mut fallback_reasons, FallbackReason::ForcedCopyPolicy);
        } else if request.permissions.confidentiality == FileConfidentiality::Private
            && !source.is_private_mode
        {
            push_unique_reason(
                &mut fallback_reasons,
                FallbackReason::ConfidentialityRequiresPrivateCopy,
            );
        } else if report.clone_capability.status == CapabilityStatus::Verified {
            let mut staged = StagingGuard::new(unique_staging_path(&dest.parent_dir));
            match self
                .clone_backend
                .clone_file(&source.canon_path, staged.path())
            {
                Ok(clone_outcome) => {
                    verify_cloned_staged_file(&source, staged.path())?;
                    let verified_sha512 = if request.expected_sha512.is_some() {
                        let (_, actual) = hash_file_sha512(staged.path())?;
                        verify_expected_sha512(&actual, request.expected_sha512, staged.path())?;
                        Some(actual)
                    } else {
                        None
                    };

                    let executable = apply_staged_path_permissions(
                        staged.path(),
                        source.unix_mode,
                        request.permissions,
                    )?;
                    if self.config.sync_on_publish {
                        let f = open_source_nofollow(staged.path())?;
                        sync_file(&f, staged.path())?;
                    }
                    publish_staged_file(
                        &mut staged,
                        &dest.canon_root,
                        &dest.target_path,
                        request.overwrite,
                        self.config.sync_on_publish,
                    )?;

                    return Ok(MaterializationOutcome {
                        destination: dest.target_path,
                        strategy: MaterializationStrategy::NativeCopyOnWrite,
                        backend_id: Some(clone_outcome.backend_id),
                        bytes_written: clone_outcome.bytes_cloned,
                        sha512: verified_sha512,
                        executable,
                        confidentiality: request.permissions.confidentiality,
                        fallback_reasons,
                    });
                }
                Err(failure) if failure.is_fallback_eligible() => {
                    drop(staged);
                    self.capability_cache
                        .invalidate_pair(probe_cache_dir, request.destination_root);
                    push_unique_reason(&mut fallback_reasons, FallbackReason::PerFileCloneFallback);
                    push_unique_reason(&mut fallback_reasons, failure.reason);
                }
                Err(failure) => {
                    if failure.raw_os_error.is_some_and(|code| {
                        std::io::Error::from_raw_os_error(code).kind()
                            == std::io::ErrorKind::AlreadyExists
                    }) {
                        staged.disarm();
                    }
                    drop(staged);
                    let err_kind = match failure.kind {
                        CloneFailureKind::PermissionDenied => {
                            MaterializationErrorKind::PermissionDenied
                        }
                        CloneFailureKind::StorageFailure => {
                            MaterializationErrorKind::StorageFailure
                        }
                        CloneFailureKind::Integrity => MaterializationErrorKind::Integrity,
                        CloneFailureKind::Unsupported | CloneFailureKind::CrossVolume => {
                            MaterializationErrorKind::Unsupported
                        }
                        CloneFailureKind::Io => MaterializationErrorKind::Io,
                    };
                    return Err(MaterializationError::new(
                        err_kind,
                        "native_clone_file",
                        failure.detail,
                    )
                    .with_path(&dest.target_path)
                    .with_raw_os_error(failure.raw_os_error)
                    .with_fallback_reason(failure.reason));
                }
            }
        } else if let Some(reason) = report.clone_capability.reason {
            push_unique_reason(&mut fallback_reasons, reason);
        }

        let source_file = open_source_nofollow(&source.canon_path)?;
        self.stage_and_publish_reader(
            &dest.canon_root,
            &dest.parent_dir,
            &dest.target_path,
            source_file,
            Some(source.len),
            request.expected_sha512,
            source.unix_mode,
            request.permissions,
            request.overwrite,
            fallback_reasons,
        )
    }

    /// Atomically materialize an in-memory byte slice into an authorized destination tree.
    pub fn materialize_bytes(
        &self,
        request: &StreamMaterializeRequest<'_>,
        bytes: &[u8],
    ) -> Result<MaterializationOutcome, MaterializationError> {
        let dest = validate_and_prepare_destination(
            request.destination_root,
            request.relative_path,
            true,
        )?;
        if !request.overwrite && dest.target_exists {
            return Err(MaterializationError::new(
                MaterializationErrorKind::AlreadyExists,
                "materialize_bytes",
                "destination file already exists and overwrite is disabled",
            )
            .with_path(&dest.target_path));
        }

        self.stage_and_publish_reader(
            &dest.canon_root,
            &dest.parent_dir,
            &dest.target_path,
            Cursor::new(bytes),
            Some(bytes.len() as u64),
            request.expected_sha512,
            None,
            request.permissions,
            request.overwrite,
            Vec::new(),
        )
    }

    /// Atomically materialize a streaming reader into an authorized destination tree.
    ///
    /// If the stream fails, is interrupted, or mismatches `expected_sha512`, any partial
    /// staging file is immediately deleted and the destination path remains untouched.
    pub fn materialize_reader<R: Read>(
        &self,
        request: &StreamMaterializeRequest<'_>,
        reader: R,
    ) -> Result<MaterializationOutcome, MaterializationError> {
        let dest = validate_and_prepare_destination(
            request.destination_root,
            request.relative_path,
            true,
        )?;
        if !request.overwrite && dest.target_exists {
            return Err(MaterializationError::new(
                MaterializationErrorKind::AlreadyExists,
                "materialize_reader",
                "destination file already exists and overwrite is disabled",
            )
            .with_path(&dest.target_path));
        }

        self.stage_and_publish_reader(
            &dest.canon_root,
            &dest.parent_dir,
            &dest.target_path,
            reader,
            None,
            request.expected_sha512,
            None,
            request.permissions,
            request.overwrite,
            Vec::new(),
        )
    }

    /// Safely remove a regular file inside `destination_root` without following any symlink
    /// or reparse point. Returns `Ok(true)` if removed, `Ok(false)` if already absent.
    pub fn remove_materialized_file(
        &self,
        destination_root: &Path,
        relative_path: &str,
    ) -> Result<bool, MaterializationError> {
        let dest = validate_and_prepare_destination(destination_root, relative_path, false)?;
        if !dest.target_exists {
            return Ok(false);
        }
        reverify_destination_before_publish(&dest.canon_root, &dest.target_path)?;
        match fs::remove_file(&dest.target_path) {
            Ok(()) => {
                #[cfg(unix)]
                if self.config.sync_on_publish {
                    sync_directory(&dest.parent_dir)?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(MaterializationError::from_io(
                "remove_materialized_file",
                Some(&dest.target_path),
                &e,
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_and_publish_reader<R: Read>(
        &self,
        canon_root: &Path,
        parent_dir: &Path,
        target_path: &Path,
        mut reader: R,
        expected_len: Option<u64>,
        expected_sha512: Option<&str>,
        source_mode: Option<u32>,
        permissions: PermissionPolicy,
        overwrite: bool,
        fallback_reasons: Vec<FallbackReason>,
    ) -> Result<MaterializationOutcome, MaterializationError> {
        let mut staged = StagingGuard::new(unique_staging_path(parent_dir));
        let mut file = create_private_staged_file(staged.path(), permissions.confidentiality)?;

        let mut hasher = Sha512::new();
        let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
        let mut total_written = 0u64;

        loop {
            let n = reader.read(&mut buf).map_err(|e| {
                MaterializationError::from_io("read_materialization_source", Some(target_path), &e)
            })?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).map_err(|e| {
                MaterializationError::from_io("write_staged_file", Some(staged.path()), &e)
            })?;
            hasher.update(&buf[..n]);
            total_written = total_written.saturating_add(n as u64);
        }

        if let Some(exp_len) = expected_len {
            if total_written != exp_len {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::Integrity,
                    "verify_copied_length",
                    format!(
                        "copied byte count {total_written} does not match expected source length {exp_len}"
                    ),
                )
                .with_path(target_path));
            }
        }

        let actual_sha512 = hex::encode(hasher.finalize());
        verify_expected_sha512(&actual_sha512, expected_sha512, target_path)?;

        let executable =
            apply_staged_file_permissions(&file, staged.path(), source_mode, permissions)?;

        file.flush()
            .map_err(|e| MaterializationError::from_io("flush_staged_file", Some(staged.path()), &e))?;
        if self.config.sync_on_publish {
            sync_file(&file, staged.path())?;
        }
        drop(file);

        publish_staged_file(
            &mut staged,
            canon_root,
            target_path,
            overwrite,
            self.config.sync_on_publish,
        )?;

        Ok(MaterializationOutcome {
            destination: target_path.to_path_buf(),
            strategy: MaterializationStrategy::PrivateCopy,
            backend_id: None,
            bytes_written: total_written,
            sha512: Some(actual_sha512),
            executable,
            confidentiality: permissions.confidentiality,
            fallback_reasons,
        })
    }
}

fn verify_cloned_staged_file(
    source: &super::containment::ValidatedSource,
    staged_path: &Path,
) -> Result<(), MaterializationError> {
    let meta = fs::symlink_metadata(staged_path).map_err(|e| {
        MaterializationError::from_io("verify_cloned_staged_file", Some(staged_path), &e)
    })?;
    if is_meta_link_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::Integrity,
            "verify_cloned_staged_file",
            "clone backend created a symlink, reparse point, or non-regular file",
        )
        .with_path(staged_path)
        .with_fallback_reason(FallbackReason::CloneSharedWriteDetected));
    }
    if meta.len() != source.len {
        return Err(MaterializationError::new(
            MaterializationErrorKind::Integrity,
            "verify_cloned_staged_file",
            format!(
                "cloned file length {} does not match source length {}",
                meta.len(),
                source.len
            ),
        )
        .with_path(staged_path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if Some(meta.dev()) == source.unix_dev && Some(meta.ino()) == source.unix_ino {
            return Err(MaterializationError::new(
                MaterializationErrorKind::Integrity,
                "verify_cloned_staged_file",
                "clone backend shared the source inode instead of creating an isolated clone",
            )
            .with_path(staged_path)
            .with_fallback_reason(FallbackReason::CloneSharedWriteDetected));
        }
        if meta.nlink() != 1 {
            return Err(MaterializationError::new(
                MaterializationErrorKind::Integrity,
                "verify_cloned_staged_file",
                format!("cloned file has unexpected link count {}", meta.nlink()),
            )
            .with_path(staged_path)
            .with_fallback_reason(FallbackReason::CloneSharedWriteDetected));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return true;
    };
    if raw <= 0 {
        return false;
    }
    !matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
        Err(nix::errno::Errno::ESRCH)
    )
}

#[cfg(not(unix))]
const fn is_process_alive(_pid: u32) -> bool {
    false
}

/// Recursively remove orphaned Ket-generated staging and probe files inside `root` left behind
/// by an abruptly terminated process (such as `SIGKILL` or power loss).
///
/// Matches only exact Ket-generated staging/probe filenames, never deletes active in-process
/// staging/probe files, never follows symlinks or Windows reparse points, and never deletes
/// user files or lookalikes.
pub fn sweep_interrupted_staging(root: &Path) -> Result<SweepReport, MaterializationError> {
    let canon_root = canonicalize_safe_root(root, "sweep_interrupted_staging")?;
    let mut report = SweepReport::default();
    let mut stack = vec![canon_root];

    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| MaterializationError::from_io("sweep_read_dir", Some(&dir), &e))?;
        for entry_res in entries {
            let Ok(entry) = entry_res else { continue };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_meta_link_or_reparse(&meta) {
                report.skipped_symlinks += 1;
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if meta.file_type().is_file() {
                let is_temp = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| parse_transient_ket_fs_file(n).is_some());
                if is_temp && !is_active_transient_path(&path) {
                    match fs::remove_file(&path) {
                        Ok(()) => report.removed_files += 1,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => report.failed_paths.push(path),
                    }
                }
            }
        }
    }

    Ok(report)
}

/// Non-recursively sweep genuinely stale Ket-generated staging and probe files strictly inside
/// the specified `target_dirs` contained within `root`.
///
/// Enforces:
/// - Exact Ket-generated staging/probe filename grammar (never removes user lookalikes).
/// - Strict directory scoping (never walks unrelated, private, or ignored subtrees).
/// - Same-owner verification on Unix and symlink/reparse-point refusal.
/// - Active in-process path protection, cross-process PID liveness checks on Unix, and
///   conservative `stale_after` mtime age criteria so concurrent operations across threads
///   and processes are never disrupted.
pub fn sweep_stale_interrupted_staging_in_dirs(
    root: &Path,
    target_dirs: &[PathBuf],
    stale_after: Duration,
) -> Result<SweepReport, MaterializationError> {
    let canon_root = canonicalize_safe_root(root, "sweep_stale_interrupted_staging")?;
    #[cfg(unix)]
    let root_uid = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(&canon_root)
            .map_err(|e| {
                MaterializationError::from_io(
                    "sweep_stale_interrupted_staging",
                    Some(&canon_root),
                    &e,
                )
            })?
            .uid()
    };

    let mut report = SweepReport::default();
    let mut dirs_to_scan = BTreeSet::new();
    for dir in target_dirs {
        let Ok(meta) = fs::symlink_metadata(dir) else {
            continue;
        };
        if is_meta_link_or_reparse(&meta) {
            report.skipped_symlinks += 1;
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let Ok(canon_dir) = fs::canonicalize(dir).map(strip_verbatim) else {
            continue;
        };
        if canon_dir == canon_root || canon_dir.starts_with(&canon_root) {
            dirs_to_scan.insert(canon_dir);
        }
    }

    let now = SystemTime::now();
    let my_pid = std::process::id();

    for dir in dirs_to_scan {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else { continue };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_meta_link_or_reparse(&meta) {
                report.skipped_symlinks += 1;
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(artifact) = entry
                .file_name()
                .to_str()
                .and_then(parse_transient_ket_fs_file)
            else {
                continue;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != root_uid {
                    continue;
                }
            }
            if is_active_transient_path(&path) {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let Ok(age) = now.duration_since(modified) else {
                continue;
            };
            let pid_is_alive = artifact.pid == my_pid || is_process_alive(artifact.pid);
            let required_age = if pid_is_alive {
                stale_after.max(LIVE_PID_REUSE_STALE_AFTER)
            } else {
                stale_after
            };
            if age < required_age {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => report.removed_files += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => report.failed_paths.push(path),
            }
        }
    }

    Ok(report)
}
