//! Deterministic test suite for Ket's shared lens filesystem capability probing,
//! isolation guarantees, link-escape protection, interruption cleanup, cross-volume
//! copies, forced fallback, and permission/confidentiality semantics (#352).

use ket_core::RedactionRegistry;
use ket_lang::filesystem::{
    classify_apfs_errno, classify_io_error, classify_linux_ficlone_errno,
    classify_windows_refs_error, compute_target_unix_mode, is_generated_transient_ket_fs_file,
    native_clone_backend, parse_transient_ket_fs_file, probe_filesystem_capabilities,
    probe_filesystem_capabilities_with, sweep_interrupted_staging,
    sweep_stale_interrupted_staging_in_dirs, ApfsCloneBackend, CapabilityCache,
    CapabilityCacheConfig, CapabilityStatus, CloneAttemptResult, CloneBackend, CloneBackendChain,
    CloneFailure, CloneFailureKind, CloneOutcome, DataClass, FallbackReason, FileConfidentiality,
    FileMaterializeRequest, FilesystemMaterializer, ForcedFallbackCloneBackend,
    ImmutabilityMechanism, LinuxFicloneBackend, MaterializationErrorKind, MaterializationStrategy,
    MaterializerConfig, MaterializerPolicy, OsVolumeDetector, PathAccessStatus, PermissionPolicy,
    ProbeOptions, RecordingCloneBackend, SourceImmutabilityProof, StreamMaterializeRequest,
    ToolLinkSemantics, TransientKetFsKind, UnsupportedCloneBackend, VolumeDetector,
    VolumeRelationship, WindowsRefsCloneBackend, APFS_BACKEND_ID, DEFAULT_TRANSIENT_STALE_AFTER,
    FILESYSTEM_REPORT_SCHEMA_VERSION, LINUX_FICLONE_BACKEND_ID, PROBE_FILE_PREFIX,
    STAGING_FILE_PREFIX, WINDOWS_REFS_BACKEND_ID,
};
use sha2::{Digest, Sha512};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn count_transient_files(root: &Path) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(STAGING_FILE_PREFIX) || name.starts_with(PROBE_FILE_PREFIX) {
                    count += 1;
                }
            }
        }
    }
    count
}

#[derive(Debug)]
struct SimulatedCowBackend {
    id: &'static str,
    calls: AtomicUsize,
}

impl SimulatedCowBackend {
    const fn new(id: &'static str) -> Self {
        Self {
            id,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl CloneBackend for SimulatedCowBackend {
    fn id(&self) -> &'static str {
        self.id
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let bytes = fs::copy(src, dst).map_err(|e| CloneFailure::from_io(&e))?;
        Ok(CloneOutcome {
            backend_id: self.id.to_string(),
            bytes_cloned: bytes,
            preserved_permissions: true,
        })
    }
}

#[derive(Debug)]
struct UnsafeHardlinkCloneBackend;

impl CloneBackend for UnsafeHardlinkCloneBackend {
    fn id(&self) -> &'static str {
        "buggy-hardlink-backend"
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        fs::hard_link(src, dst).map_err(|e| CloneFailure::from_io(&e))?;
        let len = fs::metadata(src).map_or(0, |m| m.len());
        Ok(CloneOutcome {
            backend_id: self.id().to_string(),
            bytes_cloned: len,
            preserved_permissions: true,
        })
    }
}

#[derive(Debug)]
struct FixedVolumeDetector(VolumeRelationship);

impl VolumeDetector for FixedVolumeDetector {
    fn detect_volume_relationship(&self, _cache_dir: &Path, _dest_dir: &Path) -> VolumeRelationship {
        self.0
    }
}

#[derive(Debug)]
struct CrossVolumeCloneBackend {
    calls: AtomicUsize,
}

impl CrossVolumeCloneBackend {
    const fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

impl CloneBackend for CrossVolumeCloneBackend {
    fn id(&self) -> &'static str {
        "simulated-native-cow"
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, _src: &Path, _dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Err(CloneFailure::cross_volume(
            "simulated EXDEV cross-volume clone rejection",
        ))
    }
}

#[derive(Debug, Clone, Copy)]
enum PerFileFault {
    Unsupported,
    CrossVolume,
    PermissionDenied,
    StorageFull,
    Integrity,
}

#[derive(Debug)]
struct FaultInjectingCowBackend {
    fail_on_file_name: String,
    fault: PerFileFault,
    write_partial_before_fail: bool,
    calls: AtomicUsize,
}

impl CloneBackend for FaultInjectingCowBackend {
    fn id(&self) -> &'static str {
        "fault-injecting-cow"
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let matches = src
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == self.fail_on_file_name);
        if matches {
            if self.write_partial_before_fail {
                let _ = fs::write(dst, b"partial-corrupt-staged-bytes");
            }
            return Err(match self.fault {
                PerFileFault::Unsupported => CloneFailure::unsupported(
                    FallbackReason::CloneUnsupportedByFilesystem,
                    "per-file clone unsupported",
                ),
                PerFileFault::CrossVolume => {
                    CloneFailure::cross_volume("per-file cross-volume submount")
                }
                PerFileFault::PermissionDenied => {
                    CloneFailure::permission_denied("per-file clone EACCES", Some(13))
                }
                PerFileFault::StorageFull => {
                    CloneFailure::storage_failure("per-file clone ENOSPC", Some(28))
                }
                PerFileFault::Integrity => {
                    CloneFailure::integrity("per-file clone extent checksum mismatch")
                }
            });
        }
        let bytes = fs::copy(src, dst).map_err(|e| CloneFailure::from_io(&e))?;
        Ok(CloneOutcome {
            backend_id: self.id().to_string(),
            bytes_cloned: bytes,
            preserved_permissions: true,
        })
    }
}

struct FailingReader {
    prefix: Vec<u8>,
    offset: usize,
    err_kind: io::ErrorKind,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.offset += n;
            return Ok(n);
        }
        Err(io::Error::new(self.err_kind, "injected mid-stream failure"))
    }
}

#[test]
fn disposable_probe_reports_actual_capabilities_leaves_no_files_and_supports_json_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache-secret-tenant");
    let lens = tmp.path().join("lens-private-workspace");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let default_report = probe_filesystem_capabilities(&cache, &lens, &ProbeOptions::for_doctor());
    assert_eq!(default_report.schema_version, FILESYSTEM_REPORT_SCHEMA_VERSION);
    assert_eq!(default_report.os, std::env::consts::OS);
    assert_eq!(default_report.volume_relationship, VolumeRelationship::SameVolume);
    assert_eq!(default_report.cache_access, PathAccessStatus::Writable);
    assert_eq!(default_report.destination_access, PathAccessStatus::Writable);
    assert_eq!(default_report.hardlink_capability.status, CapabilityStatus::Verified);
    let expected_backend = if cfg!(target_os = "macos") {
        APFS_BACKEND_ID
    } else if cfg!(target_os = "linux") {
        LINUX_FICLONE_BACKEND_ID
    } else if cfg!(target_os = "windows") {
        WINDOWS_REFS_BACKEND_ID
    } else {
        "none"
    };
    assert_eq!(
        default_report.clone_capability.backend_id.as_deref(),
        Some(expected_backend)
    );
    match default_report.clone_capability.status {
        CapabilityStatus::Verified => {
            assert_eq!(
                default_report.strategies.source.strategy,
                MaterializationStrategy::NativeCopyOnWrite
            );
            assert_eq!(
                default_report.strategies.build_output.strategy,
                MaterializationStrategy::NativeCopyOnWrite
            );
            assert_eq!(
                default_report.strategies.dependency.strategy,
                MaterializationStrategy::NativeCopyOnWrite
            );
        }
        CapabilityStatus::Unsupported => {
            assert_eq!(
                default_report.clone_capability.reason,
                Some(FallbackReason::CloneUnsupportedByFilesystem)
            );
            assert_eq!(
                default_report.strategies.source.strategy,
                MaterializationStrategy::PrivateCopy
            );
            assert_eq!(
                default_report.strategies.build_output.strategy,
                MaterializationStrategy::PrivateCopy
            );
            assert_eq!(
                default_report.strategies.dependency.strategy,
                MaterializationStrategy::PrivateCopy
            );
        }
        other => panic!("unexpected default clone_capability status: {other:?}"),
    }

    let no_backend_report = probe_filesystem_capabilities_with(
        &cache,
        &lens,
        &ProbeOptions::for_doctor(),
        &UnsupportedCloneBackend,
        &OsVolumeDetector,
    );
    assert_eq!(
        no_backend_report.clone_capability.status,
        CapabilityStatus::Unsupported
    );
    assert_eq!(
        no_backend_report.clone_capability.reason,
        Some(FallbackReason::NoNativeCloneBackend)
    );
    assert_eq!(
        no_backend_report.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&lens), 0);

    let json = serde_json::to_string(&default_report).unwrap();
    let decoded: ket_lang::FilesystemCapabilityReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, default_report);

    let mut registry = RedactionRegistry::new();
    registry.register_opaque_identifier("cache-secret-tenant");
    registry.register_opaque_identifier("lens-private-workspace");
    let redacted = default_report.redacted(&registry);
    assert!(!redacted.cache_dir.contains("cache-secret-tenant"));
    assert!(!redacted.destination_dir.contains("lens-private-workspace"));

    let missing_report = probe_filesystem_capabilities(
        &tmp.path().join("does-not-exist"),
        &lens,
        &ProbeOptions::default(),
    );
    assert_eq!(missing_report.cache_access, PathAccessStatus::Missing);
    assert_eq!(
        missing_report.volume_relationship,
        VolumeRelationship::Indeterminate
    );
    assert_eq!(missing_report.clone_capability.status, CapabilityStatus::Untested);
    assert_eq!(
        missing_report.hardlink_capability.status,
        CapabilityStatus::Untested
    );
    assert_eq!(
        missing_report.symlink_capability.status,
        CapabilityStatus::Untested
    );
    assert_eq!(count_transient_files(&lens), 0);
}

#[test]
fn clone_probe_verifies_write_isolation_and_rejects_shared_write_backends() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let good_backend = SimulatedCowBackend::new("sim-apfs");
    let good_report = probe_filesystem_capabilities_with(
        &cache,
        &lens,
        &ProbeOptions::default(),
        &good_backend,
        &OsVolumeDetector,
    );
    assert_eq!(good_report.clone_capability.status, CapabilityStatus::Verified);
    assert_eq!(
        good_report.clone_capability.backend_id.as_deref(),
        Some("sim-apfs")
    );
    assert_eq!(
        good_report.strategies.source.strategy,
        MaterializationStrategy::NativeCopyOnWrite
    );
    assert!(good_report.strategies.source.fallback_reasons.is_empty());
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&lens), 0);

    let unsafe_report = probe_filesystem_capabilities_with(
        &cache,
        &lens,
        &ProbeOptions::default(),
        &UnsafeHardlinkCloneBackend,
        &OsVolumeDetector,
    );
    assert_eq!(unsafe_report.clone_capability.status, CapabilityStatus::Restricted);
    assert_eq!(
        unsafe_report.clone_capability.reason,
        Some(FallbackReason::CloneSharedWriteDetected)
    );
    assert_eq!(
        unsafe_report.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert!(unsafe_report
        .fallback_reasons
        .contains(&FallbackReason::CloneSharedWriteDetected));
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&lens), 0);

    let chain = CloneBackendChain::new(vec![
        Arc::new(UnsupportedCloneBackend),
        Arc::new(SimulatedCowBackend::new("chained-cow")),
    ]);
    let chain_report = probe_filesystem_capabilities_with(
        &cache,
        &lens,
        &ProbeOptions::default(),
        &chain,
        &OsVolumeDetector,
    );
    assert_eq!(chain_report.clone_capability.status, CapabilityStatus::Verified);
    assert_eq!(
        chain_report.clone_capability.backend_id.as_deref(),
        Some("chained-cow")
    );
}

#[test]
fn capability_cache_reuses_valid_entries_and_invalidates_on_dir_replace_ttl_or_invalidation() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let cap_cache = CapabilityCache::new(CapabilityCacheConfig {
        ttl: Duration::from_secs(60),
        max_entries: 16,
    });
    let backend = SimulatedCowBackend::new("cached-cow");
    let opts = ProbeOptions::default();

    let r1 = cap_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
    let r2 = cap_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
    assert_eq!(cap_cache.probe_count(), 1);
    assert_eq!(r1.clone_capability.status, CapabilityStatus::Verified);
    assert_eq!(r2.clone_capability.status, CapabilityStatus::Verified);

    cap_cache.invalidate_pair(&cache, &lens);
    let _ = cap_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
    assert_eq!(cap_cache.probe_count(), 2);

    #[cfg(unix)]
    {
        fs::rename(&lens, tmp.path().join("previous-lens")).unwrap();
        fs::create_dir_all(&lens).unwrap();
        let _ = cap_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
        assert_eq!(
            cap_cache.probe_count(),
            3,
            "replacing destination directory with a new inode must invalidate cached probe"
        );
    }

    let short_ttl_cache = CapabilityCache::new(CapabilityCacheConfig {
        ttl: Duration::from_millis(15),
        max_entries: 16,
    });
    let _ = short_ttl_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
    assert_eq!(short_ttl_cache.probe_count(), 1);
    std::thread::sleep(Duration::from_millis(25));
    let _ = short_ttl_cache.get_or_probe(&cache, &lens, &opts, &backend, &OsVolumeDetector);
    assert_eq!(short_ttl_cache.probe_count(), 2);
}

#[test]
fn forced_fallback_bypasses_native_clone_and_reports_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let src = cache.join("app.ts");
    let payload = b"export const version = 1;\n";
    fs::write(&src, payload).unwrap();

    let cow_backend = Arc::new(SimulatedCowBackend::new("sim-cow"));
    let forced_materializer = FilesystemMaterializer::with_backend(
        MaterializerConfig {
            policy: MaterializerPolicy::ForceCopy,
            ..MaterializerConfig::default()
        },
        cow_backend.clone(),
    );

    let report = forced_materializer.probe(&cache, &lens, &ProbeOptions::default());
    assert_eq!(report.clone_capability.status, CapabilityStatus::Restricted);
    assert_eq!(
        report.clone_capability.reason,
        Some(FallbackReason::ForcedCopyPolicy)
    );
    assert_eq!(
        report.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert_eq!(cow_backend.call_count(), 0);

    let req = FileMaterializeRequest::editable(&src, &lens, "src/app.ts");
    let outcome = forced_materializer.materialize_from_file(&req).unwrap();
    assert_eq!(outcome.strategy, MaterializationStrategy::PrivateCopy);
    assert_eq!(outcome.backend_id, None);
    assert!(outcome
        .fallback_reasons
        .contains(&FallbackReason::ForcedCopyPolicy));
    assert_eq!(cow_backend.call_count(), 0);
    assert_eq!(fs::read(lens.join("src/app.ts")).unwrap(), payload);

    let explicit_forced = FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        Arc::new(ForcedFallbackCloneBackend),
    );
    let out2 = explicit_forced
        .materialize_from_file(&FileMaterializeRequest::editable(&src, &lens, "src/app2.ts"))
        .unwrap();
    assert_eq!(out2.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out2
        .fallback_reasons
        .contains(&FallbackReason::NoNativeCloneBackend));
}

#[test]
fn cross_volume_probe_and_materialization_stage_atomically_and_isolate_two_lenses() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("vol_a_cache");
    let lens_a = tmp.path().join("vol_b_lens_a");
    let lens_b = tmp.path().join("vol_b_lens_b");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens_a).unwrap();
    fs::create_dir_all(&lens_b).unwrap();

    let src = cache.join("module.rs");
    let original = b"pub fn quote() -> i64 { 42 }\n";
    fs::write(&src, original).unwrap();

    let materializer = FilesystemMaterializer::with_components(
        MaterializerConfig::default(),
        Arc::new(CrossVolumeCloneBackend::new()),
        Arc::new(FixedVolumeDetector(VolumeRelationship::CrossVolume)),
        Arc::new(CapabilityCache::default()),
    );

    let report = materializer.probe(&cache, &lens_a, &ProbeOptions::for_doctor());
    assert_eq!(report.volume_relationship, VolumeRelationship::CrossVolume);
    assert_eq!(report.clone_capability.status, CapabilityStatus::Unsupported);
    assert_eq!(
        report.clone_capability.reason,
        Some(FallbackReason::CrossVolumeBoundary)
    );
    assert_eq!(
        report.hardlink_capability.status,
        CapabilityStatus::Unsupported
    );
    assert_eq!(
        report.hardlink_capability.reason,
        Some(FallbackReason::CrossVolumeBoundary)
    );
    assert_eq!(
        report.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );
    assert!(report
        .fallback_reasons
        .contains(&FallbackReason::CrossVolumeBoundary));

    let out_a = materializer
        .materialize_from_file(&FileMaterializeRequest::editable(&src, &lens_a, "src/module.rs"))
        .unwrap();
    let out_b = materializer
        .materialize_from_file(&FileMaterializeRequest::editable(&src, &lens_b, "src/module.rs"))
        .unwrap();
    assert_eq!(out_a.strategy, MaterializationStrategy::PrivateCopy);
    assert_eq!(out_b.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out_a
        .fallback_reasons
        .contains(&FallbackReason::CrossVolumeBoundary));
    assert!(out_b
        .fallback_reasons
        .contains(&FallbackReason::CrossVolumeBoundary));

    let mut dep_req = FileMaterializeRequest::editable(&src, &lens_a, "deps/module.rs");
    dep_req.data_class = DataClass::ImmutableDependency;
    dep_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    dep_req.source_protection = SourceImmutabilityProof::ProtectedImmutable {
        mechanism: ImmutabilityMechanism::ReadOnlyMount,
    };
    let dep_out = materializer.materialize_from_file(&dep_req).unwrap();
    assert_eq!(dep_out.strategy, MaterializationStrategy::PrivateCopy);
    assert!(dep_out
        .fallback_reasons
        .contains(&FallbackReason::CrossVolumeBoundary));

    fs::write(lens_a.join("src/module.rs"), b"pub fn quote() -> i64 { 99 }\n").unwrap();
    assert_eq!(fs::read(lens_b.join("src/module.rs")).unwrap(), original);
    assert_eq!(fs::read(&src).unwrap(), original);
    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&lens_a), 0);
    assert_eq!(count_transient_files(&lens_b), 0);
}

#[test]
fn real_cross_volume_copy_when_second_device_is_available() {
    let tmp = tempfile::tempdir().unwrap();
    let primary = tmp.path().join("primary");
    fs::create_dir_all(&primary).unwrap();

    let Some(second_base) = [
        std::env::var_os("KET_TEST_SECOND_VOLUME_DIR").map(PathBuf::from),
        Some(PathBuf::from("/dev/shm")),
    ]
    .into_iter()
    .flatten()
    .find(|cand| {
        cand.is_dir()
            && OsVolumeDetector.detect_volume_relationship(&primary, cand)
                == VolumeRelationship::CrossVolume
    }) else {
        return;
    };

    let Ok(second_tmp) = tempfile::tempdir_in(&second_base) else {
        return;
    };

    let src = primary.join("cross.txt");
    let data = b"real-cross-volume-payload";
    fs::write(&src, data).unwrap();

    let materializer = FilesystemMaterializer::default();
    let report = materializer.probe(&primary, second_tmp.path(), &ProbeOptions::default());
    assert_eq!(report.volume_relationship, VolumeRelationship::CrossVolume);

    let out = materializer
        .materialize_from_file(&FileMaterializeRequest::editable(
            &src,
            second_tmp.path(),
            "nested/cross.txt",
        ))
        .unwrap();
    assert_eq!(out.strategy, MaterializationStrategy::PrivateCopy);
    assert_eq!(fs::read(second_tmp.path().join("nested/cross.txt")).unwrap(), data);
    assert!(out
        .fallback_reasons
        .contains(&FallbackReason::CrossVolumeBoundary));
}

#[test]
fn two_lens_isolation_across_in_place_edit_replacement_chmod_and_deletion() {
    for policy in [MaterializerPolicy::PreferCopyOnWrite, MaterializerPolicy::ForceCopy] {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let lens_a = tmp.path().join("lens-a");
        let lens_b = tmp.path().join("lens-b");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&lens_a).unwrap();
        fs::create_dir_all(&lens_b).unwrap();

        let src_code = cache.join("pricing.ts");
        let src_script = cache.join("run.sh");
        let original_code = b"export function tax(x: number) { return x * 0.08; }\n";
        let original_script = b"#!/bin/sh\necho ok\n";
        fs::write(&src_code, original_code).unwrap();
        fs::write(&src_script, original_script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src_code, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(&src_script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let materializer = FilesystemMaterializer::with_backend(
            MaterializerConfig {
                policy,
                ..MaterializerConfig::default()
            },
            Arc::new(SimulatedCowBackend::new("sim-cow")),
        );

        let expected_strategy = match policy {
            MaterializerPolicy::PreferCopyOnWrite => MaterializationStrategy::NativeCopyOnWrite,
            MaterializerPolicy::ForceCopy => MaterializationStrategy::PrivateCopy,
        };

        for lens in [&lens_a, &lens_b] {
            let mut req_code = FileMaterializeRequest::editable(&src_code, lens, "src/pricing.ts");
            req_code.authorized_source_root = Some(&cache);
            let out_code = materializer.materialize_from_file(&req_code).unwrap();
            assert_eq!(out_code.strategy, expected_strategy);
            assert!(!out_code.executable);

            let mut req_script =
                FileMaterializeRequest::editable(&src_script, lens, "scripts/run.sh");
            req_script.authorized_source_root = Some(&cache);
            let out_script = materializer.materialize_from_file(&req_script).unwrap();
            assert_eq!(out_script.strategy, expected_strategy);
            #[cfg(unix)]
            assert!(out_script.executable);
        }

        let a_code = lens_a.join("src/pricing.ts");
        let b_code = lens_b.join("src/pricing.ts");
        let a_script = lens_a.join("scripts/run.sh");
        let b_script = lens_b.join("scripts/run.sh");

        let mut f = OpenOptions::new().read(true).write(true).open(&a_code).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"MUTATED_IN_PLACE_LENS_A").unwrap();
        f.flush().unwrap();
        drop(f);
        assert_eq!(fs::read(&b_code).unwrap(), original_code);
        assert_eq!(fs::read(&src_code).unwrap(), original_code);

        let replacement = b"export function tax(x: number) { return x * 0.15; }\n";
        materializer
            .materialize_bytes(
                &StreamMaterializeRequest::editable(&lens_a, "src/pricing.ts"),
                replacement,
            )
            .unwrap();
        assert_eq!(fs::read(&a_code).unwrap(), replacement);
        assert_eq!(fs::read(&b_code).unwrap(), original_code);
        assert_eq!(fs::read(&src_code).unwrap(), original_code);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&a_script, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                fs::metadata(&b_script).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&src_script).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        assert!(materializer
            .remove_materialized_file(&lens_a, "src/pricing.ts")
            .unwrap());
        assert!(!a_code.exists());
        assert_eq!(fs::read(&b_code).unwrap(), original_code);
        assert_eq!(fs::read(&src_code).unwrap(), original_code);

        assert!(materializer
            .remove_materialized_file(&lens_a, "scripts/run.sh")
            .unwrap());
        assert!(!a_script.exists());
        assert_eq!(fs::read(&b_script).unwrap(), original_script);
        assert_eq!(fs::read(&src_script).unwrap(), original_script);
    }
}

#[test]
fn per_file_failures_distinguish_unsupported_fallback_from_storage_permission_and_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let ok_src = cache.join("ok.txt");
    let fail_src = cache.join("trigger.txt");
    fs::write(&ok_src, b"healthy-bytes").unwrap();
    fs::write(&fail_src, b"trigger-bytes").unwrap();

    let existing_dest = lens.join("trigger.txt");
    fs::write(&existing_dest, b"pre-existing-content").unwrap();

    for (fault, expected_reason) in [
        (
            PerFileFault::Unsupported,
            FallbackReason::CloneUnsupportedByFilesystem,
        ),
        (PerFileFault::CrossVolume, FallbackReason::CrossVolumeBoundary),
    ] {
        let backend = Arc::new(FaultInjectingCowBackend {
            fail_on_file_name: "trigger.txt".to_string(),
            fault,
            write_partial_before_fail: true,
            calls: AtomicUsize::new(0),
        });
        let mat = FilesystemMaterializer::with_backend(MaterializerConfig::default(), backend);
        let ok_out = mat
            .materialize_from_file(&FileMaterializeRequest::editable(&ok_src, &lens, "ok.txt"))
            .unwrap();
        assert_eq!(ok_out.strategy, MaterializationStrategy::NativeCopyOnWrite);

        let fallback_out = mat
            .materialize_from_file(&FileMaterializeRequest::editable(
                &fail_src,
                &lens,
                "trigger.txt",
            ))
            .unwrap();
        assert_eq!(fallback_out.strategy, MaterializationStrategy::PrivateCopy);
        assert!(fallback_out
            .fallback_reasons
            .contains(&FallbackReason::PerFileCloneFallback));
        assert!(fallback_out.fallback_reasons.contains(&expected_reason));
        assert_eq!(fs::read(&existing_dest).unwrap(), b"trigger-bytes");
        assert_eq!(count_transient_files(&lens), 0);
    }

    for (fault, expected_kind) in [
        (
            PerFileFault::PermissionDenied,
            MaterializationErrorKind::PermissionDenied,
        ),
        (
            PerFileFault::StorageFull,
            MaterializationErrorKind::StorageFailure,
        ),
        (PerFileFault::Integrity, MaterializationErrorKind::Integrity),
    ] {
        fs::write(&existing_dest, b"must-stay-intact").unwrap();
        let backend = Arc::new(FaultInjectingCowBackend {
            fail_on_file_name: "trigger.txt".to_string(),
            fault,
            write_partial_before_fail: true,
            calls: AtomicUsize::new(0),
        });
        let mat = FilesystemMaterializer::with_backend(MaterializerConfig::default(), backend);
        let err = mat
            .materialize_from_file(&FileMaterializeRequest::editable(
                &fail_src,
                &lens,
                "trigger.txt",
            ))
            .unwrap_err();
        assert_eq!(err.kind, expected_kind);
        assert_eq!(
            fs::read(&existing_dest).unwrap(),
            b"must-stay-intact",
            "hard failure must never overwrite or corrupt pre-existing destination"
        );
        assert_eq!(
            count_transient_files(&lens),
            0,
            "partial staged file must be cleaned up on backend failure"
        );
    }

    let mat = FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        Arc::new(SimulatedCowBackend::new("sim-cow")),
    );
    fs::write(&existing_dest, b"verified-before").unwrap();
    let mut bad_hash_req = FileMaterializeRequest::editable(&fail_src, &lens, "trigger.txt");
    bad_hash_req.expected_sha512 = Some("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
    let err = mat.materialize_from_file(&bad_hash_req).unwrap_err();
    assert_eq!(err.kind, MaterializationErrorKind::Integrity);
    assert_eq!(fs::read(&existing_dest).unwrap(), b"verified-before");
    assert_eq!(count_transient_files(&lens), 0);

    let mut good_hash_req = FileMaterializeRequest::editable(&fail_src, &lens, "trigger.txt");
    let expected = sha512_hex(b"trigger-bytes");
    good_hash_req.expected_sha512 = Some(&expected);
    let ok = mat.materialize_from_file(&good_hash_req).unwrap();
    assert_eq!(ok.sha512.as_deref(), Some(expected.as_str()));
}

#[test]
fn never_hardlinks_mutable_or_same_user_readonly_or_disallowed_or_private_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let src = cache.join("dep.wasm");
    fs::write(&src, b"immutable-candidate-bytes").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let mat = FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        Arc::new(UnsupportedCloneBackend),
    );

    let mut mutable_req = FileMaterializeRequest::editable(&src, &lens, "deps/mutable.wasm");
    mutable_req.data_class = DataClass::ImmutableDependency;
    mutable_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    mutable_req.source_protection = SourceImmutabilityProof::Mutable;
    let out1 = mat.materialize_from_file(&mutable_req).unwrap();
    assert_eq!(out1.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out1
        .fallback_reasons
        .contains(&FallbackReason::SourceNotProtectedImmutable));

    let mut ro_bits_req = FileMaterializeRequest::editable(&src, &lens, "deps/ro_bits.wasm");
    ro_bits_req.data_class = DataClass::ImmutableDependency;
    ro_bits_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    ro_bits_req.source_protection = SourceImmutabilityProof::ReadOnlyBitsOnly;
    let out2 = mat.materialize_from_file(&ro_bits_req).unwrap();
    assert_eq!(out2.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out2
        .fallback_reasons
        .contains(&FallbackReason::SourceNotProtectedImmutable));

    let mut spoofed_owner_req =
        FileMaterializeRequest::editable(&src, &lens, "deps/same_user_claimed_distinct.wasm");
    spoofed_owner_req.data_class = DataClass::ImmutableDependency;
    spoofed_owner_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    spoofed_owner_req.source_protection = SourceImmutabilityProof::ProtectedImmutable {
        mechanism: ImmutabilityMechanism::DistinctOwnerReadOnly,
    };
    let out3 = mat.materialize_from_file(&spoofed_owner_req).unwrap();
    assert_eq!(out3.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out3
        .fallback_reasons
        .contains(&FallbackReason::SourceNotProtectedImmutable));

    let mut disallowed_req = FileMaterializeRequest::editable(&src, &lens, "deps/disallowed.wasm");
    disallowed_req.data_class = DataClass::ImmutableDependency;
    disallowed_req.link_semantics = ToolLinkSemantics::DisallowLinks;
    disallowed_req.source_protection = SourceImmutabilityProof::ProtectedImmutable {
        mechanism: ImmutabilityMechanism::ReadOnlyMount,
    };
    let out4 = mat.materialize_from_file(&disallowed_req).unwrap();
    assert_eq!(out4.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out4
        .fallback_reasons
        .contains(&FallbackReason::LinkDisallowedByToolSemantics));

    let mut private_req = FileMaterializeRequest::editable(&src, &lens, "deps/private.wasm");
    private_req.data_class = DataClass::ImmutableDependency;
    private_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    private_req.permissions = PermissionPolicy::private();
    private_req.source_protection = SourceImmutabilityProof::ProtectedImmutable {
        mechanism: ImmutabilityMechanism::ReadOnlyMount,
    };
    let out5 = mat.materialize_from_file(&private_req).unwrap();
    assert_eq!(out5.strategy, MaterializationStrategy::PrivateCopy);
    assert!(out5
        .fallback_reasons
        .contains(&FallbackReason::ConfidentialityRequiresPrivateCopy));

    let mut editable_req = FileMaterializeRequest::editable(&src, &lens, "src/editable.wasm");
    editable_req.data_class = DataClass::EditableSource;
    editable_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    editable_req.source_protection = SourceImmutabilityProof::ProtectedImmutable {
        mechanism: ImmutabilityMechanism::ReadOnlyMount,
    };
    let out6 = mat.materialize_from_file(&editable_req).unwrap();
    assert_eq!(out6.strategy, MaterializationStrategy::PrivateCopy);

    let default_mat = FilesystemMaterializer::default();
    let mut default_dep_req = FileMaterializeRequest::editable(&src, &lens, "deps/default_ro_bits.wasm");
    default_dep_req.data_class = DataClass::ImmutableDependency;
    default_dep_req.link_semantics = ToolLinkSemantics::AllowImmutableLinks;
    default_dep_req.source_protection = SourceImmutabilityProof::ReadOnlyBitsOnly;
    let default_out = default_mat.materialize_from_file(&default_dep_req).unwrap();
    assert_ne!(
        default_out.strategy,
        MaterializationStrategy::ProtectedImmutableHardlink
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(fs::symlink_metadata(&src).unwrap().nlink(), 1);
        fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn preserves_executable_bits_strips_special_bits_and_enforces_confidentiality() {
    assert_eq!(
        compute_target_unix_mode(Some(0o106_755), PermissionPolicy::standard()),
        (0o755, true)
    );
    assert_eq!(
        compute_target_unix_mode(Some(0o100_555), PermissionPolicy::standard()),
        (0o755, true)
    );
    assert_eq!(
        compute_target_unix_mode(Some(0o100_444), PermissionPolicy::standard()),
        (0o644, false)
    );
    assert_eq!(
        compute_target_unix_mode(Some(0o106_755), PermissionPolicy::private()),
        (0o700, true)
    );
    assert_eq!(
        compute_target_unix_mode(Some(0o100_644), PermissionPolicy::private()),
        (0o600, false)
    );

    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let world_readable_secret = cache.join("world.env");
    let owner_only_secret = cache.join("private.env");
    let readonly_exec = cache.join("tool.sh");
    fs::write(&world_readable_secret, b"API_KEY=secret123\n").unwrap();
    fs::write(&owner_only_secret, b"PRIVATE_KEY=secret456\n").unwrap();
    fs::write(&readonly_exec, b"#!/bin/sh\nexit 0\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&world_readable_secret, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&owner_only_secret, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&readonly_exec, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let mat = FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        Arc::new(SimulatedCowBackend::new("sim-cow")),
    );

    let mut priv_from_world =
        FileMaterializeRequest::editable(&world_readable_secret, &lens, "secrets/world.env");
    priv_from_world.permissions = PermissionPolicy::private();
    let out_world = mat.materialize_from_file(&priv_from_world).unwrap();
    assert_eq!(out_world.strategy, MaterializationStrategy::PrivateCopy);
    assert_eq!(out_world.confidentiality, FileConfidentiality::Private);
    assert!(out_world
        .fallback_reasons
        .contains(&FallbackReason::ConfidentialityRequiresPrivateCopy));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out_world.destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let mut priv_from_private =
        FileMaterializeRequest::editable(&owner_only_secret, &lens, "secrets/private.env");
    priv_from_private.permissions = PermissionPolicy::private();
    let out_priv = mat.materialize_from_file(&priv_from_private).unwrap();
    assert_eq!(out_priv.confidentiality, FileConfidentiality::Private);
    assert_eq!(
        fs::read(&out_priv.destination).unwrap(),
        b"PRIVATE_KEY=secret456\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(out_priv.strategy, MaterializationStrategy::NativeCopyOnWrite);
        assert_eq!(
            fs::metadata(&out_priv.destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let out_exec = mat
        .materialize_from_file(&FileMaterializeRequest::editable(
            &readonly_exec,
            &lens,
            "bin/tool.sh",
        ))
        .unwrap();
    assert_eq!(
        fs::read(&out_exec.destination).unwrap(),
        b"#!/bin/sh\nexit 0\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(out_exec.executable);
        assert_eq!(
            fs::metadata(&out_exec.destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        fs::set_permissions(&readonly_exec, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut no_clobber = StreamMaterializeRequest::editable(&lens, "bin/tool.sh");
    no_clobber.overwrite = false;
    let err = mat.materialize_bytes(&no_clobber, b"overwrite-attempt").unwrap_err();
    assert_eq!(err.kind, MaterializationErrorKind::AlreadyExists);
    assert_eq!(fs::read(lens.join("bin/tool.sh")).unwrap(), b"#!/bin/sh\nexit 0\n");
}

#[test]
fn rejects_platform_path_bypasses_and_symlink_escapes_without_touching_outside_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let src = cache.join("good.ts");
    fs::write(&src, b"export const ok = true;\n").unwrap();

    let outside_file = outside.join("victim.txt");
    fs::write(&outside_file, b"DO-NOT-TOUCH").unwrap();

    let mat = FilesystemMaterializer::default();

    for bad_path in [
        "",
        "..",
        "../outside/victim.txt",
        ".ket/config.json",
        ".ket./config.json",
        ".git /hooks/post-checkout",
        ".ket-lens/manifest.json",
        "KET~1/state.json",
        "GIT~1/config",
        "CON",
        "NUL.txt",
        "COM1",
        "LPT9.rs",
        "foo::$DATA",
        "src\\lib.ts",
        "src/bad\0file.ts",
        "src/bad\nfile.ts",
        "src/trailing.",
        "src/trailing ",
    ] {
        let err = mat
            .materialize_bytes(
                &StreamMaterializeRequest::editable(&lens, bad_path),
                b"payload",
            )
            .unwrap_err();
        assert_eq!(
            err.kind,
            MaterializationErrorKind::InvalidPath,
            "expected InvalidPath for '{bad_path}', got {err:?}"
        );
    }

    let outside_src_err = mat
        .materialize_from_file(&FileMaterializeRequest {
            authorized_source_root: Some(&cache),
            ..FileMaterializeRequest::editable(&outside_file, &lens, "src/escape.txt")
        })
        .unwrap_err();
    assert_eq!(
        outside_src_err.kind,
        MaterializationErrorKind::ContainmentViolation
    );

    let safe_out = mat
        .materialize_from_file(&FileMaterializeRequest {
            authorized_source_root: Some(&cache),
            ..FileMaterializeRequest::editable(&src, &lens, "src/good.ts")
        })
        .unwrap();
    assert_eq!(
        fs::read(&safe_out.destination).unwrap(),
        b"export const ok = true;\n"
    );

    #[cfg(windows)]
    {
        let junction_dir = lens.join("escaped_junction");
        junction::create(&outside, &junction_dir).unwrap();
        let err = mat
            .materialize_from_file(&FileMaterializeRequest::editable(
                &src,
                &lens,
                "escaped_junction/victim.txt",
            ))
            .unwrap_err();
        assert_eq!(err.kind, MaterializationErrorKind::ContainmentViolation);
        assert_eq!(fs::read(&outside_file).unwrap(), b"DO-NOT-TOUCH");
        let _ = junction::delete(&junction_dir);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_dir = lens.join("escaped_dir");
        symlink(&outside, &link_dir).unwrap();
        let err = mat
            .materialize_from_file(&FileMaterializeRequest::editable(
                &src,
                &lens,
                "escaped_dir/victim.txt",
            ))
            .unwrap_err();
        assert_eq!(err.kind, MaterializationErrorKind::ContainmentViolation);
        assert_eq!(fs::read(&outside_file).unwrap(), b"DO-NOT-TOUCH");

        let link_leaf = lens.join("leaf_link.txt");
        symlink(&outside_file, &link_leaf).unwrap();
        let err = mat
            .materialize_bytes(
                &StreamMaterializeRequest::editable(&lens, "leaf_link.txt"),
                b"OVERWRITTEN",
            )
            .unwrap_err();
        assert_eq!(err.kind, MaterializationErrorKind::ContainmentViolation);
        assert_eq!(fs::read(&outside_file).unwrap(), b"DO-NOT-TOUCH");

        let rm_err = mat
            .remove_materialized_file(&lens, "leaf_link.txt")
            .unwrap_err();
        assert_eq!(rm_err.kind, MaterializationErrorKind::ContainmentViolation);
        assert_eq!(fs::read(&outside_file).unwrap(), b"DO-NOT-TOUCH");

        let link_root = tmp.path().join("lens-symlink-root");
        symlink(&lens, &link_root).unwrap();
        let root_err = mat
            .materialize_bytes(
                &StreamMaterializeRequest::editable(&link_root, "src/a.ts"),
                b"x",
            )
            .unwrap_err();
        assert_eq!(root_err.kind, MaterializationErrorKind::ContainmentViolation);

        let probe_sym_root =
            probe_filesystem_capabilities(&cache, &link_root, &ProbeOptions::default());
        assert_eq!(
            probe_sym_root.destination_access,
            PathAccessStatus::UnsafeLink
        );

        let link_src = cache.join("sym_src.ts");
        symlink(&outside_file, &link_src).unwrap();
        let src_err = mat
            .materialize_from_file(&FileMaterializeRequest::editable(
                &link_src,
                &lens,
                "src/from_sym.ts",
            ))
            .unwrap_err();
        assert_eq!(src_err.kind, MaterializationErrorKind::ContainmentViolation);
    }
}

#[test]
fn cleans_interrupted_copies_atomically_and_sweeps_orphaned_staging_without_following_links() {
    let tmp = tempfile::tempdir().unwrap();
    let lens = tmp.path().join("lens");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(lens.join("nested")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let mat = FilesystemMaterializer::default();
    let existing = lens.join("nested/state.json");
    fs::write(&existing, b"{\"stable\":true}").unwrap();

    let interrupted = mat
        .materialize_reader(
            &StreamMaterializeRequest::editable(&lens, "nested/state.json"),
            FailingReader {
                prefix: b"{\"partial\":".to_vec(),
                offset: 0,
                err_kind: io::ErrorKind::Interrupted,
            },
        )
        .unwrap_err();
    assert_eq!(interrupted.kind, MaterializationErrorKind::Interrupted);
    assert_eq!(fs::read(&existing).unwrap(), b"{\"stable\":true}");
    assert_eq!(count_transient_files(&lens), 0);

    let storage_full = mat
        .materialize_reader(
            &StreamMaterializeRequest::editable(&lens, "nested/new_file.bin"),
            FailingReader {
                prefix: vec![0xAA; 4096],
                offset: 0,
                err_kind: io::ErrorKind::StorageFull,
            },
        )
        .unwrap_err();
    assert_eq!(storage_full.kind, MaterializationErrorKind::StorageFailure);
    assert!(!lens.join("nested/new_file.bin").exists());
    assert_eq!(count_transient_files(&lens), 0);

    let orphan_stage = lens.join(format!("{STAGING_FILE_PREFIX}999-1-deadbeef.tmp"));
    let orphan_probe = lens.join(format!("nested/{PROBE_FILE_PREFIX}access-999-2-cafe.tmp"));
    let normal_user_file = lens.join("nested/keep.txt");
    let outside_victim = outside.join(format!("{STAGING_FILE_PREFIX}outside.tmp"));
    fs::write(&orphan_stage, b"abandoned-stage").unwrap();
    fs::write(&orphan_probe, b"abandoned-probe").unwrap();
    fs::write(&normal_user_file, b"user-data").unwrap();
    fs::write(&outside_victim, b"outside-must-stay").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            &outside_victim,
            lens.join(format!("{STAGING_FILE_PREFIX}symlink.tmp")),
        )
        .unwrap();
        symlink(&outside, lens.join("nested/outside_dir_link")).unwrap();
    }

    let sweep = sweep_interrupted_staging(&lens).unwrap();
    assert_eq!(sweep.removed_files, 2);
    assert!(sweep.failed_paths.is_empty());
    assert!(!orphan_stage.exists());
    assert!(!orphan_probe.exists());
    assert_eq!(fs::read(&normal_user_file).unwrap(), b"user-data");
    assert_eq!(fs::read(&outside_victim).unwrap(), b"outside-must-stay");
    #[cfg(unix)]
    assert_eq!(sweep.skipped_symlinks, 2);
}

#[cfg(unix)]
#[test]
fn readonly_cache_with_sample_probes_safely_and_unwritable_dest_reports_permission_denied() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("ro-cache");
    let lens = tmp.path().join("rw-lens");
    let ro_lens = tmp.path().join("ro-lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();
    fs::create_dir_all(&ro_lens).unwrap();

    let sample = cache.join("sample.bin");
    let sample_bytes = vec![0x5Au8; 8192];
    fs::write(&sample, &sample_bytes).unwrap();
    fs::set_permissions(&sample, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_lens, fs::Permissions::from_mode(0o555)).unwrap();

    let can_still_write_ro = fs::write(ro_lens.join("root-check"), b"x").is_ok();
    if can_still_write_ro {
        let _ = fs::remove_file(ro_lens.join("root-check"));
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&sample, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&ro_lens, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let report_no_sample = probe_filesystem_capabilities(&cache, &lens, &ProbeOptions::default());
    assert_eq!(
        report_no_sample.cache_access,
        PathAccessStatus::PermissionDenied
    );
    assert_eq!(report_no_sample.clone_capability.status, CapabilityStatus::Untested);
    assert_eq!(
        report_no_sample.clone_capability.reason,
        Some(FallbackReason::CacheDirectoryNotWritable)
    );

    let backend = SimulatedCowBackend::new("sim-cow");
    let opts_with_sample = ProbeOptions {
        readonly_sample_source: Some(sample.clone()),
        ..ProbeOptions::default()
    };
    let report_with_sample = probe_filesystem_capabilities_with(
        &cache,
        &lens,
        &opts_with_sample,
        &backend,
        &OsVolumeDetector,
    );
    assert_eq!(
        report_with_sample.clone_capability.status,
        CapabilityStatus::Verified
    );
    assert_eq!(fs::read(&sample).unwrap(), sample_bytes);
    assert_eq!(count_transient_files(&lens), 0);

    let ro_dest_report = probe_filesystem_capabilities(&lens, &ro_lens, &ProbeOptions::default());
    assert_eq!(
        ro_dest_report.destination_access,
        PathAccessStatus::PermissionDenied
    );
    assert_eq!(
        ro_dest_report.clone_capability.status,
        CapabilityStatus::Untested
    );

    let mat = FilesystemMaterializer::default();
    let err = mat
        .materialize_bytes(&StreamMaterializeRequest::editable(&ro_lens, "a.txt"), b"x")
        .unwrap_err();
    assert_eq!(err.kind, MaterializationErrorKind::PermissionDenied);

    let mut redaction = RedactionRegistry::new();
    redaction.register_opaque_identifier("ro-lens");
    let redacted_err = err.redacted(&redaction);
    assert!(!redacted_err.to_string().contains("ro-lens"));

    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&sample, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&ro_lens, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn classify_io_error_distinguishes_unsupported_permission_storage_and_interrupted() {
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::Unsupported, "unsupported")),
        MaterializationErrorKind::Unsupported
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::CrossesDevices, "exdev")),
        MaterializationErrorKind::Unsupported
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
        MaterializationErrorKind::PermissionDenied
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::StorageFull, "enospc")),
        MaterializationErrorKind::StorageFailure
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "erofs")),
        MaterializationErrorKind::StorageFailure
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::Interrupted, "eintr")),
        MaterializationErrorKind::Interrupted
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::NotFound, "enoent")),
        MaterializationErrorKind::NotFound
    );
    assert_eq!(
        classify_io_error(&io::Error::new(io::ErrorKind::AlreadyExists, "eexist")),
        MaterializationErrorKind::AlreadyExists
    );
    assert_eq!(
        CloneFailure::from_io(&io::Error::new(io::ErrorKind::CrossesDevices, "exdev")).kind,
        CloneFailureKind::CrossVolume
    );
    assert_eq!(
        CloneFailure::from_io(&io::Error::new(io::ErrorKind::StorageFull, "enospc")).kind,
        CloneFailureKind::StorageFailure
    );
    assert_eq!(
        CloneFailure::from_io(&io::Error::new(io::ErrorKind::PermissionDenied, "eacces")).kind,
        CloneFailureKind::PermissionDenied
    );
    assert_eq!(
        CloneFailure::from_io(&io::Error::new(io::ErrorKind::Unsupported, "enotsup")).kind,
        CloneFailureKind::Unsupported
    );
}

#[test]
#[ignore = "manual/nightly multi-thread stress test"]
fn stress_concurrent_multi_lens_materialization_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&cache).unwrap();

    let mut sources = Vec::new();
    for idx in 0..32usize {
        let path = cache.join(format!("file_{idx:02}.dat"));
        let payload: Vec<u8> = (0..16_384).map(|b| ((b + idx) & 0xff) as u8).collect();
        fs::write(&path, &payload).unwrap();
        sources.push((path, format!("src/file_{idx:02}.dat"), payload));
    }

    let materializer = Arc::new(FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        Arc::new(SimulatedCowBackend::new("stress-cow")),
    ));
    let sources = Arc::new(sources);

    std::thread::scope(|scope| {
        for lens_idx in 0..8usize {
            let lens_root = tmp.path().join(format!("lens_{lens_idx}"));
            fs::create_dir_all(&lens_root).unwrap();
            let mat = Arc::clone(&materializer);
            let srcs = Arc::clone(&sources);
            scope.spawn(move || {
                for (src_path, rel, expected) in srcs.iter() {
                    let out = mat
                        .materialize_from_file(&FileMaterializeRequest::editable(
                            src_path, &lens_root, rel,
                        ))
                        .unwrap();
                    assert_eq!(fs::read(&out.destination).unwrap(), *expected);
                    fs::write(&out.destination, format!("mutated-by-{lens_idx}")).unwrap();
                }
                assert_eq!(count_transient_files(&lens_root), 0);
            });
        }
    });

    for (src_path, _, expected) in sources.iter() {
        assert_eq!(fs::read(src_path).unwrap(), *expected);
    }
}

fn native_test_tempdir() -> tempfile::TempDir {
    if let Some(dir) = std::env::var_os("KET_TEST_NATIVE_CLONE_DIR") {
        let base = PathBuf::from(dir);
        fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(&base).unwrap()
    } else {
        tempfile::tempdir().unwrap()
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

fn create_sparse_test_file(path: &Path) -> Vec<u8> {
    const TOTAL_LEN: usize = 256 * 1024;
    const HOLE_END: usize = 256 * 1024 - 17;
    let head = b"KET-SPARSE-HEADER";
    let tail = b"KET-SPARSE-FOOTER";

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(head).unwrap();
    file.seek(SeekFrom::Start(HOLE_END as u64)).unwrap();
    file.write_all(tail).unwrap();
    file.flush().unwrap();
    drop(file);

    let mut expected = vec![0u8; TOTAL_LEN];
    expected[..head.len()].copy_from_slice(head);
    expected[HOLE_END..HOLE_END + tail.len()].copy_from_slice(tail);
    assert_eq!(fs::read(path).unwrap(), expected);
    expected
}

#[test]
fn native_backend_error_classification_covers_apfs_linux_and_windows_codes() {
    assert_eq!(ApfsCloneBackend.id(), APFS_BACKEND_ID);
    assert_eq!(LinuxFicloneBackend.id(), LINUX_FICLONE_BACKEND_ID);
    assert_eq!(WindowsRefsCloneBackend.id(), WINDOWS_REFS_BACKEND_ID);
    assert_eq!(
        ApfsCloneBackend.is_available_on_platform(),
        cfg!(target_os = "macos")
    );
    assert_eq!(
        LinuxFicloneBackend.is_available_on_platform(),
        cfg!(target_os = "linux")
    );
    assert_eq!(
        WindowsRefsCloneBackend.is_available_on_platform(),
        cfg!(target_os = "windows")
    );

    assert_eq!(
        classify_apfs_errno(18, "EXDEV").kind,
        CloneFailureKind::CrossVolume
    );
    for code in [22, 31, 45, 78, 102] {
        let f = classify_apfs_errno(code, "unsupported");
        assert_eq!(f.kind, CloneFailureKind::Unsupported);
        assert_eq!(f.reason, FallbackReason::CloneUnsupportedByFilesystem);
        assert!(f.is_fallback_eligible());
    }
    for code in [1, 13] {
        let f = classify_apfs_errno(code, "denied");
        assert_eq!(f.kind, CloneFailureKind::PermissionDenied);
        assert!(!f.is_fallback_eligible());
    }
    for code in [5, 28, 30, 69] {
        let f = classify_apfs_errno(code, "storage");
        assert_eq!(f.kind, CloneFailureKind::StorageFailure);
        assert!(!f.is_fallback_eligible());
    }

    assert_eq!(
        classify_linux_ficlone_errno(18, "EXDEV").kind,
        CloneFailureKind::CrossVolume
    );
    for code in [21, 22, 25, 26, 38, 95] {
        let f = classify_linux_ficlone_errno(code, "unsupported");
        assert_eq!(f.kind, CloneFailureKind::Unsupported);
        assert_eq!(f.reason, FallbackReason::CloneUnsupportedByFilesystem);
        assert!(f.is_fallback_eligible());
    }
    for code in [1, 13] {
        let f = classify_linux_ficlone_errno(code, "denied");
        assert_eq!(f.kind, CloneFailureKind::PermissionDenied);
        assert!(!f.is_fallback_eligible());
    }
    for code in [5, 28, 30, 122] {
        let f = classify_linux_ficlone_errno(code, "storage");
        assert_eq!(f.kind, CloneFailureKind::StorageFailure);
        assert!(!f.is_fallback_eligible());
    }

    assert_eq!(
        classify_windows_refs_error(io::ErrorKind::CrossesDevices, None, "exdev").kind,
        CloneFailureKind::CrossVolume
    );
    assert_eq!(
        classify_windows_refs_error(io::ErrorKind::Other, Some(17), "ERROR_NOT_SAME_DEVICE").kind,
        CloneFailureKind::CrossVolume
    );
    assert_eq!(
        classify_windows_refs_error(io::ErrorKind::Unsupported, None, "ntfs").kind,
        CloneFailureKind::Unsupported
    );
    for code in [1, 50, 87, 344, 665] {
        let f = classify_windows_refs_error(io::ErrorKind::Other, Some(code), "unsupported");
        assert_eq!(f.kind, CloneFailureKind::Unsupported);
        assert_eq!(f.reason, FallbackReason::CloneUnsupportedByFilesystem);
        assert!(f.is_fallback_eligible());
    }
    assert_eq!(
        classify_windows_refs_error(
            io::ErrorKind::Other,
            None,
            "Cluster size of source must either be 4K or 64K (restricted by ReFS)"
        )
        .kind,
        CloneFailureKind::Unsupported
    );
    for code in [5, 1314] {
        let f = classify_windows_refs_error(io::ErrorKind::Other, Some(code), "denied");
        assert_eq!(f.kind, CloneFailureKind::PermissionDenied);
        assert!(!f.is_fallback_eligible());
    }
    for code in [19, 39, 112] {
        let f = classify_windows_refs_error(io::ErrorKind::Other, Some(code), "storage");
        assert_eq!(f.kind, CloneFailureKind::StorageFailure);
        assert!(!f.is_fallback_eligible());
    }

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src.bin");
    fs::write(&src, b"cross-os-check").unwrap();
    #[cfg(not(target_os = "macos"))]
    {
        let err = ApfsCloneBackend
            .clone_file(&src, &tmp.path().join("apfs.out"))
            .unwrap_err();
        assert_eq!(err.reason, FallbackReason::NoNativeCloneBackend);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let err = LinuxFicloneBackend
            .clone_file(&src, &tmp.path().join("linux.out"))
            .unwrap_err();
        assert_eq!(err.reason, FallbackReason::NoNativeCloneBackend);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let err = WindowsRefsCloneBackend
            .clone_file(&src, &tmp.path().join("refs.out"))
            .unwrap_err();
        assert_eq!(err.reason, FallbackReason::NoNativeCloneBackend);
    }
}

#[test]
fn native_clone_preserves_an_existing_destination_on_failure() {
    let tmp = native_test_tempdir();
    let src = tmp.path().join("source");
    let dst = tmp.path().join("existing");
    fs::write(&src, b"source bytes").unwrap();
    fs::write(&dst, b"keep these bytes").unwrap();

    assert!(native_clone_backend().clone_file(&src, &dst).is_err());
    assert_eq!(fs::read(&dst).unwrap(), b"keep these bytes");
    assert_eq!(fs::read(&src).unwrap(), b"source bytes");
}

#[test]
fn native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations() {
    let tmp = native_test_tempdir();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let expected_backend_id = if cfg!(target_os = "macos") {
        APFS_BACKEND_ID
    } else if cfg!(target_os = "linux") {
        LINUX_FICLONE_BACKEND_ID
    } else if cfg!(target_os = "windows") {
        WINDOWS_REFS_BACKEND_ID
    } else {
        "none"
    };

    let recorder = Arc::new(RecordingCloneBackend::new(native_clone_backend()));
    let materializer = FilesystemMaterializer::with_backend(
        MaterializerConfig::default(),
        recorder.clone(),
    );

    let report = materializer.probe(&cache, &lens, &ProbeOptions::default());
    assert_eq!(report.volume_relationship, VolumeRelationship::SameVolume);
    assert_eq!(
        report.clone_capability.backend_id.as_deref(),
        Some(expected_backend_id)
    );

    let native_verified = report.clone_capability.status == CapabilityStatus::Verified;
    let require_native = env_flag_enabled("KET_TEST_REQUIRE_NATIVE_CLONE")
        || (cfg!(target_os = "macos") && !env_flag_enabled("KET_TEST_ALLOW_NON_APFS"));
    if require_native {
        assert!(
            native_verified,
            "native copy-on-write was required on this volume, but fallback occurred: {report:?}"
        );
    }

    let empty_src = cache.join("empty.dat");
    fs::write(&empty_src, b"").unwrap();

    let tiny_bytes = vec![0x42u8];
    let tiny_src = cache.join("tiny_1b.dat");
    fs::write(&tiny_src, &tiny_bytes).unwrap();

    let small_tail_bytes: Vec<u8> = (0..4097usize).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
    let small_tail_src = cache.join("unaligned_4097.dat");
    fs::write(&small_tail_src, &small_tail_bytes).unwrap();

    let large_tail_bytes: Vec<u8> = (0..65_549usize)
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let large_tail_src = cache.join("unaligned_65549.dat");
    fs::write(&large_tail_src, &large_tail_bytes).unwrap();

    let sparse_src = cache.join("sparse_256k.dat");
    let sparse_bytes = create_sparse_test_file(&sparse_src);

    let exec_src = cache.join("tool.sh");
    let exec_bytes = b"#!/bin/sh\necho ok\n".to_vec();
    fs::write(&exec_src, &exec_bytes).unwrap();

    let ro_src = cache.join("readonly.txt");
    let ro_bytes = b"immutable-source-bytes-kept-intact".to_vec();
    fs::write(&ro_src, &ro_bytes).unwrap();
    let original_permissions = fs::metadata(&ro_src).unwrap().permissions();

    let private_src = cache.join("private_owner_only.env");
    let private_bytes = b"SECRET_KEY=owner-only\n".to_vec();
    fs::write(&private_src, &private_bytes).unwrap();

    let world_secret_src = cache.join("world_secret.env");
    let world_secret_bytes = b"SECRET_KEY=world-readable\n".to_vec();
    fs::write(&world_secret_src, &world_secret_bytes).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exec_src, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ro_src, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&private_src, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&world_secret_src, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        let mut perms = original_permissions.clone();
        perms.set_readonly(true);
        fs::set_permissions(&ro_src, perms).unwrap();
    }

    let fixtures: Vec<(&Path, &str, &[u8], PermissionPolicy, bool)> = vec![
        (&empty_src, "shapes/empty.dat", b"", PermissionPolicy::standard(), true),
        (&tiny_src, "shapes/tiny_1b.dat", &tiny_bytes, PermissionPolicy::standard(), true),
        (
            &small_tail_src,
            "shapes/unaligned_4097.dat",
            &small_tail_bytes,
            PermissionPolicy::standard(),
            true,
        ),
        (
            &large_tail_src,
            "shapes/unaligned_65549.dat",
            &large_tail_bytes,
            PermissionPolicy::standard(),
            true,
        ),
        (
            &sparse_src,
            "shapes/sparse_256k.dat",
            &sparse_bytes,
            PermissionPolicy::standard(),
            true,
        ),
        (
            &exec_src,
            "bin/tool.sh",
            &exec_bytes,
            PermissionPolicy::standard(),
            true,
        ),
        (
            &ro_src,
            "docs/readonly.txt",
            &ro_bytes,
            PermissionPolicy::standard(),
            true,
        ),
        (
            &private_src,
            "secrets/private_owner_only.env",
            &private_bytes,
            PermissionPolicy::private(),
            cfg!(unix),
        ),
        (
            &world_secret_src,
            "secrets/world_secret.env",
            &world_secret_bytes,
            PermissionPolicy::private(),
            false,
        ),
    ];

    for (src_path, rel_path, expected_bytes, perms, native_eligible) in &fixtures {
        let digest = sha512_hex(expected_bytes);
        let mut req = FileMaterializeRequest::editable(src_path, &lens, rel_path);
        req.authorized_source_root = Some(&cache);
        req.expected_sha512 = Some(&digest);
        req.permissions = *perms;

        let outcome = materializer.materialize_from_file(&req).unwrap();
        assert_eq!(outcome.bytes_written, expected_bytes.len() as u64);
        assert_eq!(outcome.sha512.as_deref(), Some(digest.as_str()));
        assert_eq!(fs::read(&outcome.destination).unwrap(), *expected_bytes);

        if native_verified && *native_eligible {
            assert_eq!(
                outcome.strategy,
                MaterializationStrategy::NativeCopyOnWrite,
                "expected native CoW for {rel_path}"
            );
            assert_eq!(outcome.backend_id.as_deref(), Some(expected_backend_id));
            assert!(outcome.fallback_reasons.is_empty());
        } else {
            assert_eq!(
                outcome.strategy,
                MaterializationStrategy::PrivateCopy,
                "expected PrivateCopy fallback for {rel_path}"
            );
            assert_eq!(outcome.backend_id, None);
            if *native_eligible {
                assert!(outcome
                    .fallback_reasons
                    .contains(&FallbackReason::CloneUnsupportedByFilesystem));
            } else {
                assert!(outcome
                    .fallback_reasons
                    .contains(&FallbackReason::ConfidentialityRequiresPrivateCopy));
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let src_meta = fs::symlink_metadata(src_path).unwrap();
            let dst_meta = fs::symlink_metadata(&outcome.destination).unwrap();
            assert_ne!(
                (src_meta.dev(), src_meta.ino()),
                (dst_meta.dev(), dst_meta.ino()),
                "materialized file {rel_path} must have an isolated inode"
            );
            assert_eq!(dst_meta.nlink(), 1);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(lens.join("bin/tool.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(lens.join("docs/readonly.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(lens.join("secrets/private_owner_only.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(lens.join("secrets/world_secret.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let records = recorder.records();
    if native_verified {
        let expected_min_native = if cfg!(unix) { 9 } else { 8 };
        assert!(
            recorder.native_success_count() >= expected_min_native,
            "expected at least {expected_min_native} native clone successes, got {}: {records:?}",
            recorder.native_success_count()
        );
        assert!(records
            .iter()
            .any(|r| r.backend_id == expected_backend_id
                && matches!(r.result, CloneAttemptResult::NativeSucceeded { .. })));
    } else {
        assert_eq!(
            recorder.native_success_count(),
            0,
            "fallback volume must record zero native clone successes"
        );
        assert!(
            recorder.fallback_eligible_count() >= 1,
            "expected real native backend attempt returning fallback-eligible error: {records:?}"
        );
        assert!(records.iter().any(|r| r.backend_id == expected_backend_id
            && matches!(
                r.result,
                CloneAttemptResult::FallbackEligible {
                    kind: CloneFailureKind::Unsupported,
                    reason: FallbackReason::CloneUnsupportedByFilesystem,
                    ..
                }
            )));
    }

    let mut sparse_edit = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lens.join("shapes/sparse_256k.dat"))
        .unwrap();
    sparse_edit.seek(SeekFrom::Start(65_536)).unwrap();
    sparse_edit.write_all(b"MUTATED-IN-HOLE").unwrap();
    sparse_edit.flush().unwrap();
    drop(sparse_edit);

    fs::write(lens.join("shapes/empty.dat"), b"now-non-empty").unwrap();
    fs::write(lens.join("shapes/unaligned_65549.dat"), b"mutated-tail").unwrap();
    fs::write(lens.join("docs/readonly.txt"), b"edited-copy").unwrap();

    assert_eq!(fs::read(&empty_src).unwrap(), b"");
    assert_eq!(fs::read(&large_tail_src).unwrap(), large_tail_bytes);
    assert_eq!(fs::read(&sparse_src).unwrap(), sparse_bytes);
    assert_eq!(fs::read(&ro_src).unwrap(), ro_bytes);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&ro_src).unwrap().permissions().mode() & 0o777, 0o444);
    }
    #[cfg(windows)]
    {
        assert!(fs::metadata(&ro_src).unwrap().permissions().readonly());
    }
    fs::set_permissions(&ro_src, original_permissions).unwrap();

    assert_eq!(count_transient_files(&cache), 0);
    assert_eq!(count_transient_files(&lens), 0);
}

#[test]
fn native_clone_failure_cleanup_cross_volume_and_symlink_rejection() {
    let tmp = native_test_tempdir();
    let backend = native_clone_backend();

    let src = tmp.path().join("source.bin");
    fs::write(&src, b"source-payload-bytes").unwrap();

    let existing_dst = tmp.path().join("already-exists.bin");
    fs::write(&existing_dst, b"preserve-existing").unwrap();
    let existing_err = backend.clone_file(&src, &existing_dst).unwrap_err();
    assert_eq!(
        fs::read(&existing_dst).unwrap(),
        b"preserve-existing",
        "existing destination must never be overwritten or corrupted on clone error: {existing_err}"
    );

    let missing_dst = tmp.path().join("from-missing.bin");
    assert!(backend
        .clone_file(&tmp.path().join("does-not-exist.bin"), &missing_dst)
        .is_err());
    assert!(
        !missing_dst.exists(),
        "failed clone from missing source must leave no partial destination file"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_src = tmp.path().join("sym-source.bin");
        symlink(&src, &sym_src).unwrap();
        let sym_dst = tmp.path().join("from-symlink.bin");
        assert!(backend.clone_file(&sym_src, &sym_dst).is_err());
        assert!(
            !sym_dst.exists(),
            "refused symlink clone must leave no destination file"
        );
    }

    let second_base = [
        std::env::var_os("KET_TEST_SECOND_VOLUME_DIR").map(PathBuf::from),
        Some(PathBuf::from("/dev/shm")),
    ]
    .into_iter()
    .flatten()
    .find(|cand| {
        cand.is_dir()
            && OsVolumeDetector.detect_volume_relationship(tmp.path(), cand)
                == VolumeRelationship::CrossVolume
    });

    if let Some(second_dir) = second_base {
        if let Ok(other_vol) = tempfile::tempdir_in(&second_dir) {
            let cross_dst = other_vol.path().join("cross-vol.bin");
            let err = backend.clone_file(&src, &cross_dst).unwrap_err();
            assert!(
                matches!(
                    err.kind,
                    CloneFailureKind::CrossVolume | CloneFailureKind::Unsupported
                ),
                "unexpected cross-volume native backend error: {err:?}"
            );
            assert!(
                !cross_dst.exists(),
                "failed cross-volume native clone must leave no partial file"
            );
        }
    }
}

#[test]
fn forced_copy_policy_overrides_native_backend_with_zero_native_calls() {
    let tmp = native_test_tempdir();
    let cache = tmp.path().join("cache");
    let lens = tmp.path().join("lens");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&lens).unwrap();

    let src = cache.join("payload.bin");
    let payload: Vec<u8> = (0..12_345usize).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
    fs::write(&src, &payload).unwrap();

    let recorder = Arc::new(RecordingCloneBackend::new(native_clone_backend()));
    let forced = FilesystemMaterializer::with_backend(
        MaterializerConfig {
            policy: MaterializerPolicy::ForceCopy,
            ..MaterializerConfig::default()
        },
        recorder.clone(),
    );

    let report = forced.probe(&cache, &lens, &ProbeOptions::default());
    assert_eq!(report.clone_capability.status, CapabilityStatus::Restricted);
    assert_eq!(
        report.clone_capability.reason,
        Some(FallbackReason::ForcedCopyPolicy)
    );
    assert_eq!(
        report.strategies.source.strategy,
        MaterializationStrategy::PrivateCopy
    );

    let outcome = forced
        .materialize_from_file(&FileMaterializeRequest::editable(
            &src,
            &lens,
            "out/payload.bin",
        ))
        .unwrap();
    assert_eq!(outcome.strategy, MaterializationStrategy::PrivateCopy);
    assert_eq!(outcome.backend_id, None);
    assert!(outcome
        .fallback_reasons
        .contains(&FallbackReason::ForcedCopyPolicy));
    assert_eq!(fs::read(&outcome.destination).unwrap(), payload);
    assert!(
        recorder.records().is_empty(),
        "ForceCopy policy must never invoke the underlying native clone backend"
    );
}

#[test]
fn generated_transient_matcher_preserves_user_lookalikes_and_protects_live_and_unscoped_files() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::SystemTime;

    struct BlockingReader {
        started_tx: Option<mpsc::Sender<()>>,
        release_rx: mpsc::Receiver<()>,
        payload: Vec<u8>,
        offset: usize,
    }

    impl Read for BlockingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(tx) = self.started_tx.take() {
                let _ = tx.send(());
                let _ = self.release_rx.recv();
            }
            if self.offset >= self.payload.len() {
                return Ok(0);
            }
            let n = (self.payload.len() - self.offset).min(buf.len());
            buf[..n].copy_from_slice(&self.payload[self.offset..self.offset + n]);
            self.offset += n;
            Ok(n)
        }
    }

    assert!(is_generated_transient_ket_fs_file(
        ".ket-fs-stage-12345-1-0123456789abcdef.tmp"
    ));
    assert!(is_generated_transient_ket_fs_file(
        ".ket-fs-probe-access-12345-2-0123456789ab.tmp"
    ));
    assert!(is_generated_transient_ket_fs_file(
        ".ket-fs-probe-sym-target-12345-3-0123456789ab.tmp"
    ));
    assert_eq!(
        parse_transient_ket_fs_file(".ket-fs-stage-42-7-deadbeef01020304.tmp").map(|a| (
            a.kind, a.pid, a.seq
        )),
        Some((TransientKetFsKind::Staging, 42, 7))
    );
    assert_eq!(
        parse_transient_ket_fs_file(".ket-fs-probe-clone-42-9-abcdef012345.tmp").map(|a| (
            a.kind, a.pid, a.seq
        )),
        Some((TransientKetFsKind::Probe, 42, 9))
    );

    for lookalike in [
        ".ket-fs-stage-notes.tmp",
        ".ket-fs-probe-notes.tmp",
        ".ket-fs-stage-backup-2027.tmp",
        ".ket-fs-probe-custom-42-1-deadbeef.tmp",
        ".ket-fs-stage-0-1-deadbeef.tmp",
        ".ket-fs-stage-42-1-short.tmp",
        ".ket-fs-stage-42-1-DEADBEEF.tmp",
        ".ket-fs-stage-42-1-deadbeef.TMP",
        ".ket-fs-stage-42-1-deadbeef-extra.tmp",
    ] {
        assert!(
            !is_generated_transient_ket_fs_file(lookalike),
            "user lookalike '{lookalike}' must never match generated transient grammar"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("lens");
    let tracked_sub = root.join("src");
    let private_sub = root.join("private_untracked");
    fs::create_dir_all(&tracked_sub).unwrap();
    fs::create_dir_all(&private_sub).unwrap();

    let backdate = |path: &Path, age: Duration| {
        let f = OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - age).unwrap();
    };

    let lookalike_stage = root.join(".ket-fs-stage-notes.tmp");
    let lookalike_probe = tracked_sub.join(".ket-fs-probe-report.tmp");
    fs::write(&lookalike_stage, b"user-stage-notes").unwrap();
    fs::write(&lookalike_probe, b"user-probe-report").unwrap();
    backdate(&lookalike_stage, Duration::from_hours(2));
    backdate(&lookalike_probe, Duration::from_hours(2));

    let my_pid = std::process::id();
    let fresh_own_stage = root.join(format!(
        "{STAGING_FILE_PREFIX}{my_pid}-1-0123456789abcdef.tmp"
    ));
    let twenty_min_own_probe = root.join(format!(
        "{PROBE_FILE_PREFIX}access-{my_pid}-2-0123456789ab.tmp"
    ));
    fs::write(&fresh_own_stage, b"live-own-stage").unwrap();
    fs::write(&twenty_min_own_probe, b"live-own-probe").unwrap();
    backdate(&twenty_min_own_probe, Duration::from_mins(20));

    let dead_pid = {
        #[cfg(unix)]
        {
            (2_097_000u32..2_097_150u32)
                .find(|&p| {
                    matches!(
                        nix::sys::signal::kill(nix::unistd::Pid::from_raw(p as i32), None),
                        Err(nix::errno::Errno::ESRCH)
                    )
                })
                .unwrap_or(2_097_143)
        }
        #[cfg(not(unix))]
        {
            2_097_143u32
        }
    };

    let fresh_dead_stage = tracked_sub.join(format!(
        "{STAGING_FILE_PREFIX}{dead_pid}-3-deadbeefcafebabe.tmp"
    ));
    fs::write(&fresh_dead_stage, b"too-recent-to-sweep").unwrap();

    let stale_dead_stage = tracked_sub.join(format!(
        "{STAGING_FILE_PREFIX}{dead_pid}-4-deadbeefcafebabe.tmp"
    ));
    let stale_dead_probe = root.join(format!(
        "{PROBE_FILE_PREFIX}clone-{dead_pid}-5-cafebabe1234.tmp"
    ));
    let unscoped_stale_stage = private_sub.join(format!(
        "{STAGING_FILE_PREFIX}{dead_pid}-6-deadbeefcafebabe.tmp"
    ));
    fs::write(&stale_dead_stage, b"genuine-stale-stage").unwrap();
    fs::write(&stale_dead_probe, b"genuine-stale-probe").unwrap();
    fs::write(&unscoped_stale_stage, b"unscoped-private-subtree").unwrap();
    backdate(&stale_dead_stage, Duration::from_mins(20));
    backdate(&stale_dead_probe, Duration::from_mins(20));
    backdate(&unscoped_stale_stage, Duration::from_mins(20));

    #[cfg(unix)]
    let live_parent_stale = {
        let ppid = std::os::unix::process::parent_id();
        let p = root.join(format!(
            "{STAGING_FILE_PREFIX}{ppid}-7-0123456789abcdef.tmp"
        ));
        fs::write(&p, b"live-parent-process-file").unwrap();
        backdate(&p, Duration::from_mins(20));
        p
    };

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mat_thread = FilesystemMaterializer::default();
    let root_thread = root.clone();
    let worker = thread::spawn(move || {
        mat_thread
            .materialize_reader(
                &StreamMaterializeRequest::editable(&root_thread, "src/live_out.txt"),
                BlockingReader {
                    started_tx: Some(started_tx),
                    release_rx,
                    payload: b"live-materialized-content".to_vec(),
                    offset: 0,
                },
            )
            .unwrap()
    });

    started_rx.recv().unwrap();

    let scoped = sweep_stale_interrupted_staging_in_dirs(
        &root,
        &[root.clone(), tracked_sub],
        DEFAULT_TRANSIENT_STALE_AFTER,
    )
    .unwrap();
    assert_eq!(
        scoped.removed_files, 2,
        "scoped stale sweep must remove only the 2 genuine stale dead-PID files: {scoped:?}"
    );
    assert!(!stale_dead_stage.exists());
    assert!(!stale_dead_probe.exists());

    assert_eq!(fs::read(&lookalike_stage).unwrap(), b"user-stage-notes");
    assert_eq!(fs::read(&lookalike_probe).unwrap(), b"user-probe-report");
    assert!(fresh_own_stage.exists());
    assert!(twenty_min_own_probe.exists());
    assert!(fresh_dead_stage.exists());
    assert!(unscoped_stale_stage.exists());
    #[cfg(unix)]
    assert!(live_parent_stale.exists());

    let explicit_while_live = sweep_interrupted_staging(&root).unwrap();
    assert!(explicit_while_live.removed_files >= 1);
    assert_eq!(fs::read(&lookalike_stage).unwrap(), b"user-stage-notes");
    assert_eq!(fs::read(&lookalike_probe).unwrap(), b"user-probe-report");

    let _ = release_tx.send(());
    let outcome = worker.join().unwrap();
    assert_eq!(
        fs::read(&outcome.destination).unwrap(),
        b"live-materialized-content"
    );

    let scanned = ket_lang::project_files(&root).unwrap();
    assert!(
        scanned.iter().any(|p| p.ends_with(".ket-fs-stage-notes.tmp")),
        "project_files must keep user lookalike .ket-fs-stage-notes.tmp visible: {scanned:?}"
    );
    assert!(
        scanned
            .iter()
            .any(|p| p.ends_with(".ket-fs-probe-report.tmp")),
        "project_files must keep user lookalike .ket-fs-probe-report.tmp visible: {scanned:?}"
    );
}
