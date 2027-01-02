//! Disposable-file filesystem capability prober and valid-only capability cache.
//!
//! Probes actual `(cache_dir, destination_dir)` paths without elevated privileges,
//! verifies copy-on-write write isolation on disposable probe files, cleans up every
//! probe artifact via RAII guards, and caches results only while directory identities,
//! permissions, policy, and TTL remain valid.

use super::backend::{default_clone_backend, CloneBackend, CloneFailureKind};
use super::containment::{
    canonicalize_safe_root, capture_dir_identity, is_meta_link_or_reparse, open_source_nofollow,
    validate_source_file, DirIdentity, OsVolumeDetector, VolumeDetector,
};
use super::materialize::{register_active_transient_path, unregister_active_transient_path};
use super::types::{
    classify_io_error, CapabilityAssessment, CapabilityCacheConfig, CapabilityStatus, DataClass,
    EffectiveStrategies, FallbackReason, FilesystemCapabilityReport, MaterializationError,
    MaterializationErrorKind, MaterializationStrategy, MaterializerPolicy, PathAccessStatus,
    ProbeOptions, SourceImmutabilityProof, StrategyDecision, ToolLinkSemantics, VolumeRelationship,
    FILESYSTEM_REPORT_SCHEMA_VERSION, PROBE_FILE_PREFIX,
};
use rand_core::RngCore as _;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const PROBE_PAYLOAD_BYTES: usize = 8192;

static PROBE_NONCE: AtomicU64 = AtomicU64::new(1);

struct ProbeArtifactGuard {
    paths: Vec<(PathBuf, PathBuf)>,
}

impl ProbeArtifactGuard {
    const fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn track(&mut self, path: PathBuf) {
        let active_key = register_active_transient_path(&path);
        self.paths.push((path, active_key));
    }
}

impl Drop for ProbeArtifactGuard {
    fn drop(&mut self) {
        for (path, active_key) in self.paths.iter().rev() {
            let _ = fs::remove_file(path);
            unregister_active_transient_path(active_key);
        }
    }
}

fn unique_probe_path(dir: &Path, label: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = PROBE_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 6];
    let _ = rand_core::OsRng.try_fill_bytes(&mut rand_bytes);
    let suffix = hex::encode(rand_bytes);
    dir.join(format!("{PROBE_FILE_PREFIX}{label}-{pid}-{seq}-{suffix}.tmp"))
}

fn build_probe_payload() -> Vec<u8> {
    let mut payload = vec![0u8; PROBE_PAYLOAD_BYTES];
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte = ((idx.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8;
    }
    payload
}

fn create_private_probe_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

fn inspect_directory_access(
    dir: &Path,
    guard: &mut ProbeArtifactGuard,
) -> (PathAccessStatus, Option<PathBuf>) {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) => {
            let status = match err.kind() {
                io::ErrorKind::NotFound => PathAccessStatus::Missing,
                io::ErrorKind::PermissionDenied => PathAccessStatus::PermissionDenied,
                _ => PathAccessStatus::Error,
            };
            return (status, None);
        }
    };

    if is_meta_link_or_reparse(&meta) {
        return (PathAccessStatus::UnsafeLink, None);
    }
    if !meta.is_dir() {
        return (PathAccessStatus::NotADirectory, None);
    }

    let probe_path = unique_probe_path(dir, "access");
    guard.track(probe_path.clone());
    let payload = build_probe_payload();
    match create_private_probe_file(&probe_path, &payload) {
        Ok(()) => (PathAccessStatus::Writable, Some(probe_path)),
        Err(err) => {
            let status = classify_directory_write_error(dir, &err);
            (status, None)
        }
    }
}

fn classify_directory_write_error(dir: &Path, err: &io::Error) -> PathAccessStatus {
    if err.kind() == io::ErrorKind::ReadOnlyFilesystem {
        return PathAccessStatus::ReadOnly;
    }
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(nix::libc::EROFS) {
            return PathAccessStatus::ReadOnly;
        }
        if let Ok(vfs) = nix::sys::statvfs::statvfs(dir) {
            if vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) {
                return PathAccessStatus::ReadOnly;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;

    match classify_io_error(err) {
        MaterializationErrorKind::PermissionDenied => PathAccessStatus::PermissionDenied,
        MaterializationErrorKind::StorageFailure => PathAccessStatus::ReadOnly,
        _ => PathAccessStatus::Error,
    }
}

fn probe_symlink_in_dir(dest_dir: &Path, guard: &mut ProbeArtifactGuard) -> CapabilityAssessment {
    let target = unique_probe_path(dest_dir, "sym-target");
    guard.track(target.clone());
    if let Err(err) = create_private_probe_file(&target, b"ket-symlink-probe") {
        let kind = classify_io_error(&err);
        let reason = match kind {
            MaterializationErrorKind::PermissionDenied => FallbackReason::SymlinkPermissionDenied,
            _ => FallbackReason::DestinationNotWritable,
        };
        return CapabilityAssessment::restricted(None, reason, err.to_string());
    }

    let link_path = unique_probe_path(dest_dir, "sym-link");
    guard.track(link_path.clone());

    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(&target, &link_path);
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(&target, &link_path);
    #[cfg(not(any(unix, windows)))]
    let res: io::Result<()> = Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks unsupported on this platform",
    ));

    match res {
        Ok(()) => {
            let is_sym = fs::symlink_metadata(&link_path)
                .is_ok_and(|meta| meta.file_type().is_symlink());
            let _ = fs::remove_file(&link_path);
            let _ = fs::remove_file(&target);
            if is_sym {
                CapabilityAssessment::verified(
                    None,
                    Some("disposable symlink creation verified".to_string()),
                )
            } else {
                CapabilityAssessment::restricted(
                    None,
                    FallbackReason::SymlinkUnsupported,
                    "created symlink did not report symlink metadata",
                )
            }
        }
        Err(err) => {
            let _ = fs::remove_file(&target);
            match classify_io_error(&err) {
                MaterializationErrorKind::PermissionDenied => CapabilityAssessment::restricted(
                    None,
                    FallbackReason::SymlinkPermissionDenied,
                    err.to_string(),
                ),
                MaterializationErrorKind::Unsupported => CapabilityAssessment::unsupported(
                    None,
                    FallbackReason::SymlinkUnsupported,
                    err.to_string(),
                ),
                _ => CapabilityAssessment::restricted(
                    None,
                    FallbackReason::SymlinkUnsupported,
                    err.to_string(),
                ),
            }
        }
    }
}

fn verify_cloned_probe_isolation(
    src_path: &Path,
    expected_src_bytes: &[u8],
    cloned_path: &Path,
    backend_id: &str,
) -> CapabilityAssessment {
    let cloned_meta = match fs::symlink_metadata(cloned_path) {
        Ok(meta) => meta,
        Err(err) => {
            return CapabilityAssessment::restricted(
                Some(backend_id.to_string()),
                FallbackReason::CloneBackendRuntimeFailure,
                format!("cloned probe missing after backend reported success: {err}"),
            );
        }
    };

    if is_meta_link_or_reparse(&cloned_meta) || !cloned_meta.file_type().is_file() {
        return CapabilityAssessment::restricted(
            Some(backend_id.to_string()),
            FallbackReason::CloneSharedWriteDetected,
            "clone backend produced a symlink, reparse point, or non-regular file",
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(src_meta) = fs::symlink_metadata(src_path) {
            if src_meta.dev() == cloned_meta.dev() && src_meta.ino() == cloned_meta.ino() {
                return CapabilityAssessment::restricted(
                    Some(backend_id.to_string()),
                    FallbackReason::CloneSharedWriteDetected,
                    "clone backend shared the source inode instead of creating a copy-on-write clone",
                );
            }
            if cloned_meta.nlink() != 1 {
                return CapabilityAssessment::restricted(
                    Some(backend_id.to_string()),
                    FallbackReason::CloneSharedWriteDetected,
                    format!(
                        "clone backend produced unexpected hardlink count {}",
                        cloned_meta.nlink()
                    ),
                );
            }
        }
    }

    let cloned_bytes = match fs::read(cloned_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return CapabilityAssessment::restricted(
                Some(backend_id.to_string()),
                FallbackReason::CloneBackendRuntimeFailure,
                format!("unable to read cloned probe file: {err}"),
            );
        }
    };
    if cloned_bytes != expected_src_bytes {
        return CapabilityAssessment::restricted(
            Some(backend_id.to_string()),
            FallbackReason::CloneBackendRuntimeFailure,
            "cloned probe bytes did not match source payload",
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(cloned_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    if let Ok(meta) = fs::metadata(cloned_path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            super::containment::clear_readonly_attribute(&mut perms);
            let _ = fs::set_permissions(cloned_path, perms);
        }
    }

    let mut mutated_prefix = [0u8; 64];
    for (idx, b) in mutated_prefix.iter_mut().enumerate() {
        *b = expected_src_bytes.get(idx).copied().unwrap_or(0) ^ 0xA5;
    }

    let mut cloned_file = match OpenOptions::new().read(true).write(true).open(cloned_path) {
        Ok(f) => f,
        Err(err) => {
            return CapabilityAssessment::restricted(
                Some(backend_id.to_string()),
                FallbackReason::CloneBackendRuntimeFailure,
                format!("unable to open cloned probe for write-isolation test: {err}"),
            );
        }
    };
    if let Err(err) = cloned_file
        .seek(SeekFrom::Start(0))
        .and_then(|_| cloned_file.write_all(&mutated_prefix))
        .and_then(|()| cloned_file.flush())
    {
        return CapabilityAssessment::restricted(
            Some(backend_id.to_string()),
            FallbackReason::CloneBackendRuntimeFailure,
            format!("unable to mutate cloned probe for write-isolation test: {err}"),
        );
    }
    drop(cloned_file);

    let mut src_file = match open_source_nofollow(src_path) {
        Ok(f) => f,
        Err(err) => {
            return CapabilityAssessment::restricted(
                Some(backend_id.to_string()),
                FallbackReason::CloneBackendRuntimeFailure,
                format!("unable to re-read source probe after mutation test: {err}"),
            );
        }
    };
    let mut observed_src = Vec::with_capacity(expected_src_bytes.len());
    if let Err(err) = src_file.read_to_end(&mut observed_src) {
        return CapabilityAssessment::restricted(
            Some(backend_id.to_string()),
            FallbackReason::CloneBackendRuntimeFailure,
            format!("unable to read source probe bytes after mutation test: {err}"),
        );
    }
    if observed_src != expected_src_bytes {
        return CapabilityAssessment::restricted(
            Some(backend_id.to_string()),
            FallbackReason::CloneSharedWriteDetected,
            "mutating cloned probe file modified source bytes; backend is not copy-on-write isolated",
        );
    }

    CapabilityAssessment::verified(
        Some(backend_id.to_string()),
        Some("verified copy-on-write clone with isolated in-place write test".to_string()),
    )
}

fn synthesize_strategies(
    clone_cap: &CapabilityAssessment,
    hardlink_cap: &CapabilityAssessment,
    volume: VolumeRelationship,
    options: &ProbeOptions,
) -> (EffectiveStrategies, Vec<FallbackReason>) {
    let mut all_reasons: BTreeSet<FallbackReason> = BTreeSet::new();

    let source = if clone_cap.status == CapabilityStatus::Verified
        && options.policy != MaterializerPolicy::ForceCopy
    {
        StrategyDecision {
            data_class: DataClass::EditableSource,
            strategy: MaterializationStrategy::NativeCopyOnWrite,
            backend_id: clone_cap.backend_id.clone(),
            fallback_reasons: Vec::new(),
        }
    } else {
        let mut reasons = Vec::new();
        if options.policy == MaterializerPolicy::ForceCopy {
            reasons.push(FallbackReason::ForcedCopyPolicy);
        }
        if let Some(reason) = clone_cap.reason {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        if volume == VolumeRelationship::CrossVolume
            && !reasons.contains(&FallbackReason::CrossVolumeBoundary)
        {
            reasons.push(FallbackReason::CrossVolumeBoundary);
        }
        for &r in &reasons {
            all_reasons.insert(r);
        }
        StrategyDecision {
            data_class: DataClass::EditableSource,
            strategy: MaterializationStrategy::PrivateCopy,
            backend_id: None,
            fallback_reasons: reasons,
        }
    };

    let build_output = StrategyDecision {
        data_class: DataClass::BuildOutput,
        strategy: source.strategy,
        backend_id: source.backend_id.clone(),
        fallback_reasons: source.fallback_reasons.clone(),
    };

    let dependency = if clone_cap.status == CapabilityStatus::Verified
        && options.policy != MaterializerPolicy::ForceCopy
    {
        StrategyDecision {
            data_class: DataClass::ImmutableDependency,
            strategy: MaterializationStrategy::NativeCopyOnWrite,
            backend_id: clone_cap.backend_id.clone(),
            fallback_reasons: Vec::new(),
        }
    } else {
        let link_allowed = options.dependency_link_semantics
            == ToolLinkSemantics::AllowImmutableLinks
            && matches!(
                options.dependency_source_protection,
                SourceImmutabilityProof::ProtectedImmutable { .. }
            )
            && hardlink_cap.status == CapabilityStatus::Verified
            && volume == VolumeRelationship::SameVolume;

        let mut reasons = source.fallback_reasons.clone();
        if link_allowed {
            for &r in &reasons {
                all_reasons.insert(r);
            }
            reasons.sort();
            reasons.dedup();
            StrategyDecision {
                data_class: DataClass::ImmutableDependency,
                strategy: MaterializationStrategy::ProtectedImmutableHardlink,
                backend_id: None,
                fallback_reasons: reasons,
            }
        } else {
            if options.dependency_link_semantics != ToolLinkSemantics::AllowImmutableLinks {
                reasons.push(FallbackReason::LinkDisallowedByToolSemantics);
            } else if !matches!(
                options.dependency_source_protection,
                SourceImmutabilityProof::ProtectedImmutable { .. }
            ) {
                reasons.push(FallbackReason::SourceNotProtectedImmutable);
            } else if let Some(hl_reason) = hardlink_cap.reason {
                reasons.push(hl_reason);
            }
            reasons.sort();
            reasons.dedup();
            for &r in &reasons {
                all_reasons.insert(r);
            }
            StrategyDecision {
                data_class: DataClass::ImmutableDependency,
                strategy: MaterializationStrategy::PrivateCopy,
                backend_id: None,
                fallback_reasons: reasons,
            }
        }
    };

    (
        EffectiveStrategies {
            source,
            dependency,
            build_output,
        },
        all_reasons.into_iter().collect(),
    )
}

/// Probe actual filesystem capabilities between `cache_dir` and `destination_dir` using
/// the default platform [`CloneBackend`] and [`OsVolumeDetector`].
///
/// Leaves no files behind and requires no elevated privileges.
pub fn probe_filesystem_capabilities(
    cache_dir: &Path,
    destination_dir: &Path,
    options: &ProbeOptions,
) -> FilesystemCapabilityReport {
    let backend = default_clone_backend();
    let volume_detector = OsVolumeDetector;
    probe_filesystem_capabilities_with(
        cache_dir,
        destination_dir,
        options,
        backend.as_ref(),
        &volume_detector,
    )
}

/// Probe actual filesystem capabilities between `cache_dir` and `destination_dir` using
/// an explicit [`CloneBackend`] and [`VolumeDetector`].
pub fn probe_filesystem_capabilities_with(
    cache_dir: &Path,
    destination_dir: &Path,
    options: &ProbeOptions,
    clone_backend: &dyn CloneBackend,
    volume_detector: &dyn VolumeDetector,
) -> FilesystemCapabilityReport {
    let mut guard = ProbeArtifactGuard::new();
    let probed_at_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let (cache_access, cache_probe_file) = inspect_directory_access(cache_dir, &mut guard);
    let (destination_access, dest_probe_file) = inspect_directory_access(destination_dir, &mut guard);
    drop(dest_probe_file);

    let mut volume_relationship = if matches!(
        cache_access,
        PathAccessStatus::Writable | PathAccessStatus::ReadOnly | PathAccessStatus::PermissionDenied
    ) && matches!(
        destination_access,
        PathAccessStatus::Writable | PathAccessStatus::ReadOnly | PathAccessStatus::PermissionDenied
    ) {
        volume_detector.detect_volume_relationship(cache_dir, destination_dir)
    } else {
        VolumeRelationship::Indeterminate
    };

    let symlink_capability = if !options.probe_symlinks {
        CapabilityAssessment::untested(
            FallbackReason::ProbeSkipped,
            "symlink probe disabled by ProbeOptions",
        )
    } else if destination_access == PathAccessStatus::Writable {
        probe_symlink_in_dir(destination_dir, &mut guard)
    } else {
        CapabilityAssessment::untested(
            FallbackReason::DestinationNotWritable,
            format!("destination directory is {destination_access}"),
        )
    };

    let probe_source: Option<(PathBuf, Vec<u8>)> = if let Some(probe_path) = cache_probe_file {
        Some((probe_path, build_probe_payload()))
    } else if matches!(
        cache_access,
        PathAccessStatus::ReadOnly | PathAccessStatus::PermissionDenied
    ) {
        options.readonly_sample_source.as_ref().and_then(|sample| {
            let validated = validate_source_file(sample, Some(cache_dir)).ok()?;
            let mut file = open_source_nofollow(&validated.canon_path).ok()?;
            let mut bytes = Vec::with_capacity(usize::try_from(validated.len).unwrap_or(0));
            file.read_to_end(&mut bytes).ok()?;
            Some((validated.canon_path, bytes))
        })
    } else {
        None
    };

    let hardlink_capability = if destination_access != PathAccessStatus::Writable {
        CapabilityAssessment::untested(
            FallbackReason::DestinationNotWritable,
            format!("destination directory is {destination_access}"),
        )
    } else if let Some((ref src_path, _)) = probe_source {
        if volume_relationship == VolumeRelationship::CrossVolume {
            CapabilityAssessment::unsupported(
                None,
                FallbackReason::CrossVolumeBoundary,
                "cache and destination reside on different volumes",
            )
        } else {
            let link_dst = unique_probe_path(destination_dir, "hardlink");
            guard.track(link_dst.clone());
            match fs::hard_link(src_path, &link_dst) {
                Ok(()) => {
                    let verified_same_inode = {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            match (fs::symlink_metadata(src_path), fs::symlink_metadata(&link_dst))
                            {
                                (Ok(sm), Ok(lm)) => sm.dev() == lm.dev() && sm.ino() == lm.ino(),
                                _ => false,
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            fs::symlink_metadata(&link_dst).is_ok()
                        }
                    };
                    let _ = fs::remove_file(&link_dst);
                    if verified_same_inode {
                        volume_relationship = VolumeRelationship::SameVolume;
                        CapabilityAssessment::verified(
                            None,
                            Some("verified disposable hardlink between cache and destination".to_string()),
                        )
                    } else {
                        CapabilityAssessment::restricted(
                            None,
                            FallbackReason::HardlinkUnsupported,
                            "hardlink succeeded but did not reference the same underlying file",
                        )
                    }
                }
                Err(err) => {
                    let is_exdev = err.kind() == io::ErrorKind::CrossesDevices || {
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
                    if is_exdev {
                        volume_relationship = VolumeRelationship::CrossVolume;
                        CapabilityAssessment::unsupported(
                            None,
                            FallbackReason::CrossVolumeBoundary,
                            err.to_string(),
                        )
                    } else {
                        match classify_io_error(&err) {
                            MaterializationErrorKind::PermissionDenied => {
                                CapabilityAssessment::restricted(
                                    None,
                                    FallbackReason::HardlinkPermissionDenied,
                                    err.to_string(),
                                )
                            }
                            _ => CapabilityAssessment::unsupported(
                                None,
                                FallbackReason::HardlinkUnsupported,
                                err.to_string(),
                            ),
                        }
                    }
                }
            }
        }
    } else {
        let reason = match cache_access {
            PathAccessStatus::ReadOnly | PathAccessStatus::PermissionDenied => {
                FallbackReason::CacheDirectoryNotWritable
            }
            _ => FallbackReason::SourceUnavailable,
        };
        CapabilityAssessment::untested(
            reason,
            format!("cache directory is {cache_access} with no disposable probe source"),
        )
    };

    let clone_capability = if destination_access != PathAccessStatus::Writable {
        CapabilityAssessment::untested(
            FallbackReason::DestinationNotWritable,
            format!("destination directory is {destination_access}"),
        )
    } else if probe_source.is_none() {
        let reason = match cache_access {
            PathAccessStatus::ReadOnly | PathAccessStatus::PermissionDenied => {
                FallbackReason::CacheDirectoryNotWritable
            }
            _ => FallbackReason::SourceUnavailable,
        };
        CapabilityAssessment::untested(
            reason,
            format!("cache directory is {cache_access} with no disposable probe source"),
        )
    } else if options.policy == MaterializerPolicy::ForceCopy {
        CapabilityAssessment::restricted(
            Some(clone_backend.id().to_string()),
            FallbackReason::ForcedCopyPolicy,
            "native copy-on-write disabled by forced-copy policy",
        )
    } else if volume_relationship == VolumeRelationship::CrossVolume {
        CapabilityAssessment::unsupported(
            Some(clone_backend.id().to_string()),
            FallbackReason::CrossVolumeBoundary,
            "native copy-on-write cloning is unsupported across volumes",
        )
    } else if !clone_backend.is_available_on_platform() {
        CapabilityAssessment::unsupported(
            Some(clone_backend.id().to_string()),
            FallbackReason::NoNativeCloneBackend,
            "no native copy-on-write backend available for this platform",
        )
    } else if let Some((ref src_path, ref expected_bytes)) = probe_source {
        let clone_dst = unique_probe_path(destination_dir, "clone");
        guard.track(clone_dst.clone());
        match clone_backend.clone_file(src_path, &clone_dst) {
            Ok(outcome) => {
                let assessment = verify_cloned_probe_isolation(
                    src_path,
                    expected_bytes,
                    &clone_dst,
                    &outcome.backend_id,
                );
                let _ = fs::remove_file(&clone_dst);
                assessment
            }
            Err(failure) => {
                let _ = fs::remove_file(&clone_dst);
                if failure.kind == CloneFailureKind::CrossVolume {
                    volume_relationship = VolumeRelationship::CrossVolume;
                }
                match failure.kind {
                    CloneFailureKind::Unsupported | CloneFailureKind::CrossVolume => {
                        CapabilityAssessment::unsupported(
                            Some(clone_backend.id().to_string()),
                            failure.reason,
                            failure.detail,
                        )
                    }
                    CloneFailureKind::PermissionDenied
                    | CloneFailureKind::StorageFailure
                    | CloneFailureKind::Integrity
                    | CloneFailureKind::Io => CapabilityAssessment::restricted(
                        Some(clone_backend.id().to_string()),
                        failure.reason,
                        failure.detail,
                    ),
                }
            }
        }
    } else {
        CapabilityAssessment::untested(
            FallbackReason::SourceUnavailable,
            "no disposable probe source available",
        )
    };

    drop(guard);

    let (strategies, fallback_reasons) = synthesize_strategies(
        &clone_capability,
        &hardlink_capability,
        volume_relationship,
        options,
    );

    FilesystemCapabilityReport {
        schema_version: FILESYSTEM_REPORT_SCHEMA_VERSION,
        os: std::env::consts::OS.to_string(),
        cache_dir: cache_dir.display().to_string(),
        destination_dir: destination_dir.display().to_string(),
        policy: options.policy,
        volume_relationship,
        cache_access,
        destination_access,
        clone_capability,
        hardlink_capability,
        symlink_capability,
        strategies,
        fallback_reasons,
        probed_at_unix_secs,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    cache_canon: PathBuf,
    dest_canon: PathBuf,
    backend_id: String,
    policy: MaterializerPolicy,
    probe_symlinks: bool,
    has_readonly_sample: bool,
    dependency_link_semantics: ToolLinkSemantics,
    dependency_source_protection: SourceImmutabilityProof,
}

#[derive(Debug, Clone)]
struct CachedCapabilityEntry {
    cache_identity: DirIdentity,
    dest_identity: DirIdentity,
    report: FilesystemCapabilityReport,
    probed_at: Instant,
}

/// Bounded in-memory cache of [`FilesystemCapabilityReport`] results.
///
/// Entries are served only while the TTL has not expired AND both probed directories
/// retain identical device/inode/permission identities (and have not been replaced by
/// symlinks or reparse points).
#[derive(Debug)]
pub struct CapabilityCache {
    config: CapabilityCacheConfig,
    entries: RwLock<HashMap<CacheKey, CachedCapabilityEntry>>,
    probe_count: AtomicU64,
}

impl Default for CapabilityCache {
    fn default() -> Self {
        Self::new(CapabilityCacheConfig::default())
    }
}

impl CapabilityCache {
    /// Create a capability cache with the given TTL and capacity bounds.
    pub fn new(config: CapabilityCacheConfig) -> Self {
        Self {
            config,
            entries: RwLock::new(HashMap::new()),
            probe_count: AtomicU64::new(0),
        }
    }

    /// Return the total number of fresh probes executed through this cache.
    pub fn probe_count(&self) -> u64 {
        self.probe_count.load(Ordering::Relaxed)
    }

    /// Return a cached [`FilesystemCapabilityReport`] if still valid, otherwise run a fresh
    /// disposable probe and cache it when both directories have stable identities.
    pub fn get_or_probe(
        &self,
        cache_dir: &Path,
        destination_dir: &Path,
        options: &ProbeOptions,
        clone_backend: &dyn CloneBackend,
        volume_detector: &dyn VolumeDetector,
    ) -> FilesystemCapabilityReport {
        let identities = (
            capture_dir_identity(cache_dir).ok(),
            capture_dir_identity(destination_dir).ok(),
        );

        if let (Some(ref cache_id), Some(ref dest_id)) = identities {
            let key = CacheKey {
                cache_canon: cache_id.canon_path.clone(),
                dest_canon: dest_id.canon_path.clone(),
                backend_id: clone_backend.id().to_string(),
                policy: options.policy,
                probe_symlinks: options.probe_symlinks,
                has_readonly_sample: options.readonly_sample_source.is_some(),
                dependency_link_semantics: options.dependency_link_semantics,
                dependency_source_protection: options.dependency_source_protection,
            };
            if let Ok(guard) = self.entries.read() {
                if let Some(entry) = guard.get(&key) {
                    if entry.probed_at.elapsed() < self.config.ttl
                        && entry.cache_identity == *cache_id
                        && entry.dest_identity == *dest_id
                    {
                        return entry.report.clone();
                    }
                }
            }
        }

        self.probe_count.fetch_add(1, Ordering::Relaxed);
        let report = probe_filesystem_capabilities_with(
            cache_dir,
            destination_dir,
            options,
            clone_backend,
            volume_detector,
        );

        if let (Some(cache_id), Some(dest_id)) = identities {
            let key = CacheKey {
                cache_canon: cache_id.canon_path.clone(),
                dest_canon: dest_id.canon_path.clone(),
                backend_id: clone_backend.id().to_string(),
                policy: options.policy,
                probe_symlinks: options.probe_symlinks,
                has_readonly_sample: options.readonly_sample_source.is_some(),
                dependency_link_semantics: options.dependency_link_semantics,
                dependency_source_protection: options.dependency_source_protection,
            };
            if let Ok(mut guard) = self.entries.write() {
                if guard.len() >= self.config.max_entries && !guard.contains_key(&key) {
                    guard.clear();
                }
                guard.insert(
                    key,
                    CachedCapabilityEntry {
                        cache_identity: cache_id,
                        dest_identity: dest_id,
                        report: report.clone(),
                        probed_at: Instant::now(),
                    },
                );
            }
        }

        report
    }

    /// Invalidate cached entries for `(cache_dir, destination_dir)`.
    pub fn invalidate_pair(&self, cache_dir: &Path, destination_dir: &Path) {
        let cache_canon = canonicalize_safe_root(cache_dir, "invalidate_cache").ok();
        let dest_canon = canonicalize_safe_root(destination_dir, "invalidate_cache").ok();
        if let Ok(mut guard) = self.entries.write() {
            if cache_canon.is_none() && dest_canon.is_none() {
                guard.clear();
                return;
            }
            guard.retain(|k, _| {
                let cache_match = cache_canon
                    .as_ref()
                    .is_none_or(|c| k.cache_canon == *c);
                let dest_match = dest_canon
                    .as_ref()
                    .is_none_or(|d| k.dest_canon == *d);
                !(cache_match && dest_match)
            });
        }
    }

    /// Clear all cached capability entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.write() {
            guard.clear();
        }
    }

    /// Validate that a cached entry for `(cache_dir, destination_dir)` still matches live disk
    /// state, returning `Err` if either directory became invalid or a symlink.
    pub fn verify_pair_roots(
        cache_dir: &Path,
        destination_dir: &Path,
    ) -> Result<(DirIdentity, DirIdentity), MaterializationError> {
        Ok((
            capture_dir_identity(cache_dir)?,
            capture_dir_identity(destination_dir)?,
        ))
    }
}

/// Shared reference-counted wrapper around [`CapabilityCache`] for reuse across concurrent lenses.
pub type SharedCapabilityCache = Arc<CapabilityCache>;
