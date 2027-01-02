//! Shared Ket filesystem capability probing and safe atomic lens materialization API.
//!
//! Coordinates clear extension points across the independent agent lens roadmap:
//! - `#352`: Disposable capability probing, valid-only caching, safe atomic staging,
//!   containment/symlink/reparse validation, private writable copies, permission and
//!   confidentiality preservation, and structured fallback/error reporting.
//! - `#353`: Native copy-on-write backends (APFS, Linux reflink, Windows `ReFS`) via
//!   [`CloneBackend`], [`CloneBackendChain`], and [`default_clone_backend`].
//! - `#354`: `ket doctor --filesystem` diagnostics via [`probe_filesystem_capabilities`],
//!   [`FilesystemCapabilityReport`], and [`redact_path_for_logs`].
//! - `#355`: Agent lens spawn/open/refresh materialization via [`FilesystemMaterializer`],
//!   [`FileMaterializeRequest`], [`StreamMaterializeRequest`], and [`sweep_interrupted_staging`].

pub mod backend;
pub mod containment;
pub mod materialize;
pub mod native;
pub mod probe;
pub mod types;

pub use backend::{
    default_clone_backend, force_copy_env_enabled, native_clone_backend, CloneAttemptRecord,
    CloneAttemptResult, CloneBackend, CloneBackendChain, CloneFailure, CloneFailureKind,
    CloneOutcome, ForcedFallbackCloneBackend, RecordingCloneBackend, UnsupportedCloneBackend,
};
pub use native::{
    classify_apfs_errno, classify_linux_ficlone_errno, classify_windows_refs_error,
    ApfsCloneBackend, LinuxFicloneBackend, WindowsRefsCloneBackend, APFS_BACKEND_ID,
    LINUX_FICLONE_BACKEND_ID, WINDOWS_REFS_BACKEND_ID,
};
pub use containment::{
    apply_staged_file_permissions, apply_staged_path_permissions, canonicalize_safe_root,
    capture_dir_identity, compute_target_unix_mode, is_meta_link_or_reparse, is_same_file,
    is_symlink_or_reparse_point, open_regular_file_nonblocking_nofollow,
    open_regular_file_rw_nonblocking_nofollow, open_source_nofollow, probe_filesystem_space,
    reverify_destination_before_publish, validate_and_prepare_destination, validate_source_file,
    verify_source_protected_immutable, DirIdentity, FilesystemSpaceInfo, OsVolumeDetector,
    ValidatedDestination, ValidatedSource, VolumeDetector,
};
pub use materialize::{
    sweep_interrupted_staging, sweep_stale_interrupted_staging_in_dirs, FilesystemMaterializer,
    MaterializerConfig,
};
pub use probe::{
    probe_filesystem_capabilities, probe_filesystem_capabilities_with, CapabilityCache,
    SharedCapabilityCache,
};
pub use types::{
    classify_io_error, is_generated_transient_ket_fs_file, parse_transient_ket_fs_file,
    redact_path_for_logs, CapabilityAssessment, CapabilityCacheConfig, CapabilityStatus, DataClass,
    EffectiveStrategies, FallbackReason, FileConfidentiality, FileMaterializeRequest,
    FilesystemCapabilityReport, ImmutabilityMechanism, MaterializationError,
    MaterializationErrorKind, MaterializationOutcome, MaterializationStrategy, MaterializerPolicy,
    PathAccessStatus, PermissionPolicy, ProbeOptions, SourceImmutabilityProof, StrategyDecision,
    StreamMaterializeRequest, SweepReport, ToolLinkSemantics, TransientKetFsArtifact,
    TransientKetFsKind, VolumeRelationship, DEFAULT_TRANSIENT_STALE_AFTER,
    FILESYSTEM_REPORT_SCHEMA_VERSION, FORCE_COPY_ENV, PROBE_FILE_PREFIX, STAGING_FILE_PREFIX,
};
