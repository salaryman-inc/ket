//! Core types, policies, error classification, and machine-readable reports for
//! Ket's shared lens filesystem API.

use ket_core::RedactionRegistry;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Stable schema version for [`FilesystemCapabilityReport`] JSON output
/// consumed by `ket doctor --filesystem` and `KetHub` provisioning.
pub const FILESYSTEM_REPORT_SCHEMA_VERSION: u32 = 1;

/// Environment variable that forces private copies instead of native copy-on-write cloning.
pub const FORCE_COPY_ENV: &str = "KET_LENS_FS_FORCE_COPY";

/// Prefix for atomic staging files created in destination parent directories.
pub const STAGING_FILE_PREFIX: &str = ".ket-fs-stage-";

/// Prefix for disposable probe files created during filesystem capability probing.
pub const PROBE_FILE_PREFIX: &str = ".ket-fs-probe-";

/// Result status of a filesystem capability assessment.
///
/// Explicitly distinguishes verified support from unsupported filesystems,
/// restricted policies/permissions, and untested paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    /// Demonstrated on disposable files at the actual source and destination paths.
    Verified,
    /// Not supported by the underlying filesystem, OS, backend, or volume boundary.
    Unsupported,
    /// Blocked by permissions, policy (such as forced fallback), or failed isolation checks.
    Restricted,
    /// Probe did not execute for this capability (for example, missing directory or skipped probe).
    Untested,
}

impl CapabilityStatus {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unsupported => "unsupported",
            Self::Restricted => "restricted",
            Self::Untested => "untested",
        }
    }
}

impl fmt::Display for CapabilityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detected relationship between the cache/source path and the lens destination path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeRelationship {
    /// Source and destination reside on the same filesystem volume/mount.
    SameVolume,
    /// Source and destination cross a filesystem volume or mount boundary.
    CrossVolume,
    /// Volume relationship could not be determined (for example, missing or unreadable path).
    Indeterminate,
}

impl VolumeRelationship {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameVolume => "same_volume",
            Self::CrossVolume => "cross_volume",
            Self::Indeterminate => "indeterminate",
        }
    }
}

impl fmt::Display for VolumeRelationship {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Access and containment state observed on a probed cache or destination directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccessStatus {
    /// Directory exists, is not a symlink or reparse point, and accepts disposable writes.
    Writable,
    /// Directory exists and is readable, but sits on a read-only mount or rejects writes as read-only.
    ReadOnly,
    /// Access or probe write was denied by OS permissions or ACLs.
    PermissionDenied,
    /// Path does not exist.
    Missing,
    /// Path exists but is not a directory.
    NotADirectory,
    /// Path is a symlink or Windows reparse point and was refused.
    UnsafeLink,
    /// Unexpected I/O error while inspecting the path.
    Error,
}

impl PathAccessStatus {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Writable => "writable",
            Self::ReadOnly => "read_only",
            Self::PermissionDenied => "permission_denied",
            Self::Missing => "missing",
            Self::NotADirectory => "not_a_directory",
            Self::UnsafeLink => "unsafe_link",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for PathAccessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable reason explaining why a materialization or probe fell back or was restricted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// Caller or environment explicitly forced private copies.
    ForcedCopyPolicy,
    /// No native copy-on-write clone backend is registered for this platform.
    NoNativeCloneBackend,
    /// The underlying filesystem or OS does not support copy-on-write cloning here.
    CloneUnsupportedByFilesystem,
    /// Source/cache and destination reside on different volumes or mount boundaries.
    CrossVolumeBoundary,
    /// Native clone operation was denied by permissions, policy, or container restrictions.
    ClonePermissionDenied,
    /// Clone probe detected shared writes or shared inode state; refused for safety.
    CloneSharedWriteDetected,
    /// Native clone backend encountered an unexpected runtime error during probing.
    CloneBackendRuntimeFailure,
    /// Cached clone capability failed as unsupported on an individual file and fell back to copy.
    PerFileCloneFallback,
    /// Source file is mutable or only uses same-user read-only mode bits, which is insufficient for safe linking.
    SourceNotProtectedImmutable,
    /// Tool semantics require isolated inodes and disallow hardlinks.
    LinkDisallowedByToolSemantics,
    /// Filesystem does not support hardlinks between the cache and destination paths.
    HardlinkUnsupported,
    /// Hardlink operation was denied by OS permissions or policy.
    HardlinkPermissionDenied,
    /// Symlink creation was denied by OS permissions (for example, Windows without Developer Mode).
    SymlinkPermissionDenied,
    /// Filesystem does not support symlinks.
    SymlinkUnsupported,
    /// Confidential file materialization requires a private copy with restricted creation mode/ACL.
    ConfidentialityRequiresPrivateCopy,
    /// Cache directory is not writable for disposable probing and no read-only probe sample was supplied.
    CacheDirectoryNotWritable,
    /// Destination directory is not writable.
    DestinationNotWritable,
    /// Source or cache path is missing, unreadable, or an unsafe link.
    SourceUnavailable,
    /// Probe step was skipped by configuration.
    ProbeSkipped,
}

impl FallbackReason {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForcedCopyPolicy => "forced_copy_policy",
            Self::NoNativeCloneBackend => "no_native_clone_backend",
            Self::CloneUnsupportedByFilesystem => "clone_unsupported_by_filesystem",
            Self::CrossVolumeBoundary => "cross_volume_boundary",
            Self::ClonePermissionDenied => "clone_permission_denied",
            Self::CloneSharedWriteDetected => "clone_shared_write_detected",
            Self::CloneBackendRuntimeFailure => "clone_backend_runtime_failure",
            Self::PerFileCloneFallback => "per_file_clone_fallback",
            Self::SourceNotProtectedImmutable => "source_not_protected_immutable",
            Self::LinkDisallowedByToolSemantics => "link_disallowed_by_tool_semantics",
            Self::HardlinkUnsupported => "hardlink_unsupported",
            Self::HardlinkPermissionDenied => "hardlink_permission_denied",
            Self::SymlinkPermissionDenied => "symlink_permission_denied",
            Self::SymlinkUnsupported => "symlink_unsupported",
            Self::ConfidentialityRequiresPrivateCopy => "confidentiality_requires_private_copy",
            Self::CacheDirectoryNotWritable => "cache_directory_not_writable",
            Self::DestinationNotWritable => "destination_not_writable",
            Self::SourceUnavailable => "source_unavailable",
            Self::ProbeSkipped => "probe_skipped",
        }
    }
}

impl fmt::Display for FallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strategy selected or executed when materializing a file into a lens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterializationStrategy {
    /// Native filesystem copy-on-write clone with verified write isolation.
    NativeCopyOnWrite,
    /// Private writable copy staged atomically in the destination directory.
    PrivateCopy,
    /// Hardlink to demonstrably protected immutable data where tool semantics allow links.
    ProtectedImmutableHardlink,
}

impl MaterializationStrategy {
    /// Stable lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeCopyOnWrite => "native_copy_on_write",
            Self::PrivateCopy => "private_copy",
            Self::ProtectedImmutableHardlink => "protected_immutable_hardlink",
        }
    }
}

impl fmt::Display for MaterializationStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of the projected payload, determining whether links are ever permissible.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    /// Editable source code or lens-owned asset: never hardlinked.
    #[default]
    EditableSource,
    /// Immutable dependency artifact: may hardlink only if protected-immutability and tool semantics allow.
    ImmutableDependency,
    /// Build output or intermediate artifact: never hardlinked to a mutable cache.
    BuildOutput,
}

/// Mechanism asserted to protect an immutable backing file against same-user mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImmutabilityMechanism {
    /// File resides on a verified read-only filesystem mount (`ST_RDONLY`).
    ReadOnlyMount,
    /// File and its parent directory are owned by a distinct principal and non-writable by the current user.
    DistinctOwnerReadOnly,
    /// File carries a system-enforced immutable flag that the current unprivileged user cannot clear.
    OsSystemImmutableFlag,
}

/// Caller assertion about the mutability and protection level of a backing source file.
///
/// Read-only mode bits alone (`ReadOnlyBitsOnly`) are explicitly insufficient for same-user
/// isolation and will never authorize hardlinking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceImmutabilityProof {
    /// Source lives in a normal mutable cache or workspace.
    #[default]
    Mutable,
    /// Source merely has read-only mode bits (for example, `0o444`) under the same user; never linkable.
    ReadOnlyBitsOnly,
    /// Source is asserted to be protected by an OS/mount/owner boundary verified on disk before linking.
    ProtectedImmutable {
        mechanism: ImmutabilityMechanism,
    },
}

/// Whether downstream tooling semantics allow shared read-only hardlinks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolLinkSemantics {
    /// Tool may edit in place, `chmod`, or expect private inodes; links are forbidden.
    #[default]
    DisallowLinks,
    /// Tool treats entries as strictly read-only immutable artifacts and tolerates shared inodes.
    AllowImmutableLinks,
}

/// Confidentiality class controlling file creation permissions and cloning eligibility.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileConfidentiality {
    /// Standard project file: preserves executable bits, strips special bits, ensures owner write access.
    #[default]
    Standard,
    /// Confidential/private file: enforces owner-only permissions (`0o600`/`0o700` on Unix, owner ACL on Windows)
    /// from creation and never shares hardlinks or clones from non-private sources.
    Private,
}

/// Permission and confidentiality policy for a materialized destination file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionPolicy {
    /// Preserve the source file's executable bit when materializing from a file.
    pub preserve_executable: bool,
    /// Optional explicit executable bit override (useful when materializing from bytes or a stream).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_executable: Option<bool>,
    /// Confidentiality tier controlling Unix modes / Windows ACLs.
    pub confidentiality: FileConfidentiality,
}

impl Default for PermissionPolicy {
    fn default() -> Self {
        Self {
            preserve_executable: true,
            explicit_executable: None,
            confidentiality: FileConfidentiality::Standard,
        }
    }
}

impl PermissionPolicy {
    /// Standard editable file policy preserving executable bits.
    pub const fn standard() -> Self {
        Self {
            preserve_executable: true,
            explicit_executable: None,
            confidentiality: FileConfidentiality::Standard,
        }
    }

    /// Private/confidential file policy enforcing owner-only access (`0o600`/`0o700`).
    pub const fn private() -> Self {
        Self {
            preserve_executable: true,
            explicit_executable: None,
            confidentiality: FileConfidentiality::Private,
        }
    }
}

/// High-level policy governing copy-on-write vs forced-copy behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterializerPolicy {
    /// Prefer verified native copy-on-write, falling back safely to private copies.
    #[default]
    PreferCopyOnWrite,
    /// Force private copies even when a native copy-on-write backend is available.
    ForceCopy,
}

/// Assessment of a single filesystem primitive (clone, hardlink, or symlink).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityAssessment {
    pub status: CapabilityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FallbackReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CapabilityAssessment {
    /// Create a verified capability assessment.
    pub const fn verified(backend_id: Option<String>, detail: Option<String>) -> Self {
        Self {
            status: CapabilityStatus::Verified,
            backend_id,
            reason: None,
            detail,
        }
    }

    /// Create an unsupported capability assessment.
    pub fn unsupported(
        backend_id: Option<String>,
        reason: FallbackReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status: CapabilityStatus::Unsupported,
            backend_id,
            reason: Some(reason),
            detail: Some(detail.into()),
        }
    }

    /// Create a restricted capability assessment.
    pub fn restricted(
        backend_id: Option<String>,
        reason: FallbackReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status: CapabilityStatus::Restricted,
            backend_id,
            reason: Some(reason),
            detail: Some(detail.into()),
        }
    }

    /// Create an untested capability assessment.
    pub fn untested(reason: FallbackReason, detail: impl Into<String>) -> Self {
        Self {
            status: CapabilityStatus::Untested,
            backend_id: None,
            reason: Some(reason),
            detail: Some(detail.into()),
        }
    }

    /// Return a copy with sensitive tokens, opaque identifiers, and host paths redacted via `registry`.
    pub fn redacted(&self, registry: &RedactionRegistry) -> Self {
        Self {
            status: self.status,
            backend_id: self.backend_id.clone(),
            reason: self.reason,
            detail: self
                .detail
                .as_deref()
                .map(|d| ket_core::redact_diagnostic_string(registry, d)),
        }
    }
}

/// Effective materialization decision for a single projection category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StrategyDecision {
    pub data_class: DataClass,
    pub strategy: MaterializationStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_reasons: Vec<FallbackReason>,
}

/// Effective strategies synthesized for source, dependency, and build-output projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveStrategies {
    pub source: StrategyDecision,
    pub dependency: StrategyDecision,
    pub build_output: StrategyDecision,
}

/// Full capability probe report for a `(cache_dir, destination_dir)` pair.
///
/// Designed as a stable machine-readable payload for `ket doctor --filesystem` (#354)
/// and cached runtime capability selection in lens projection (#355).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemCapabilityReport {
    pub schema_version: u32,
    pub os: String,
    pub cache_dir: String,
    pub destination_dir: String,
    pub policy: MaterializerPolicy,
    pub volume_relationship: VolumeRelationship,
    pub cache_access: PathAccessStatus,
    pub destination_access: PathAccessStatus,
    pub clone_capability: CapabilityAssessment,
    pub hardlink_capability: CapabilityAssessment,
    pub symlink_capability: CapabilityAssessment,
    pub strategies: EffectiveStrategies,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_reasons: Vec<FallbackReason>,
    pub probed_at_unix_secs: u64,
}

impl FilesystemCapabilityReport {
    /// Return a log-safe copy with paths and detail strings scrubbed through `registry`.
    pub fn redacted(&self, registry: &RedactionRegistry) -> Self {
        Self {
            schema_version: self.schema_version,
            os: self.os.clone(),
            cache_dir: redact_path_for_logs(Path::new(&self.cache_dir), registry),
            destination_dir: redact_path_for_logs(Path::new(&self.destination_dir), registry),
            policy: self.policy,
            volume_relationship: self.volume_relationship,
            cache_access: self.cache_access,
            destination_access: self.destination_access,
            clone_capability: self.clone_capability.redacted(registry),
            hardlink_capability: self.hardlink_capability.redacted(registry),
            symlink_capability: self.symlink_capability.redacted(registry),
            strategies: self.strategies.clone(),
            fallback_reasons: self.fallback_reasons.clone(),
            probed_at_unix_secs: self.probed_at_unix_secs,
        }
    }
}

/// Redact a filesystem path for shared logs and diagnostics using `registry`.
///
/// Scrubs registered secrets, credential token patterns, opaque scope identifiers,
/// and absolute host filesystem paths.
pub fn redact_path_for_logs(path: &Path, registry: &RedactionRegistry) -> String {
    ket_core::redact_diagnostic_string(registry, &path.display().to_string())
}

/// Structured category for every error returned by the filesystem API.
///
/// Explicitly separates unsupported operations from integrity, permission,
/// containment, and storage failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterializationErrorKind {
    /// Filesystem or backend does not support the requested operation.
    Unsupported,
    /// Relative path failed cross-platform or Windows NTFS safety validation.
    InvalidPath,
    /// Symlink, reparse point, or canonical path escaped an authorized root.
    ContainmentViolation,
    /// Digest mismatch, short copy, mid-copy source mutation, or unsafe shared-write clone.
    Integrity,
    /// OS permission or ACL denial.
    PermissionDenied,
    /// Disk full, quota exceeded, read-only filesystem, or underlying I/O device failure.
    StorageFailure,
    /// Required source file or root directory does not exist.
    NotFound,
    /// Destination already exists and `overwrite` is `false`.
    AlreadyExists,
    /// Copy or staging operation was interrupted and cleaned up.
    Interrupted,
    /// Other unexpected OS I/O error.
    Io,
}

impl MaterializationErrorKind {
    /// Stable lowercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::InvalidPath => "invalid_path",
            Self::ContainmentViolation => "containment_violation",
            Self::Integrity => "integrity",
            Self::PermissionDenied => "permission_denied",
            Self::StorageFailure => "storage_failure",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::Interrupted => "interrupted",
            Self::Io => "io",
        }
    }
}

impl fmt::Display for MaterializationErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed error returned by capability probing, containment validation, and materialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaterializationError {
    pub kind: MaterializationErrorKind,
    pub operation: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_os_error: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<FallbackReason>,
}

impl MaterializationError {
    /// Construct a typed materialization error.
    pub fn new(
        kind: MaterializationErrorKind,
        operation: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            operation: operation.into(),
            message: message.into(),
            path: None,
            raw_os_error: None,
            fallback_reason: None,
        }
    }

    /// Attach a path context to this error.
    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Attach a raw OS error code to this error.
    pub const fn with_raw_os_error(mut self, code: Option<i32>) -> Self {
        self.raw_os_error = code;
        self
    }

    /// Attach a fallback reason explaining why an operation was unsupported or restricted.
    pub const fn with_fallback_reason(mut self, reason: FallbackReason) -> Self {
        self.fallback_reason = Some(reason);
        self
    }

    /// Construct a classified error from a [`std::io::Error`].
    pub fn from_io(operation: impl Into<String>, path: Option<&Path>, err: &io::Error) -> Self {
        let kind = classify_io_error(err);
        let mut out = Self::new(kind, operation, err.to_string())
            .with_raw_os_error(err.raw_os_error());
        if let Some(p) = path {
            out = out.with_path(p);
        }
        out
    }

    /// Return a copy with paths and messages redacted through `registry`.
    pub fn redacted(&self, registry: &RedactionRegistry) -> Self {
        Self {
            kind: self.kind,
            operation: self.operation.clone(),
            message: ket_core::redact_diagnostic_string(registry, &self.message),
            path: self
                .path
                .as_deref()
                .map(|p| PathBuf::from(redact_path_for_logs(p, registry))),
            raw_os_error: self.raw_os_error,
            fallback_reason: self.fallback_reason,
        }
    }
}

impl fmt::Display for MaterializationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Some(path) => write!(
                f,
                "[{}] {} ({}): {}",
                self.kind,
                self.operation,
                path.display(),
                self.message
            ),
            None => write!(f, "[{}] {}: {}", self.kind, self.operation, self.message),
        }
    }
}

impl std::error::Error for MaterializationError {}

/// Classify a [`std::io::Error`] into a [`MaterializationErrorKind`], distinguishing
/// unsupported operations from permission, storage, and interruption failures.
pub fn classify_io_error(err: &io::Error) -> MaterializationErrorKind {
    match err.kind() {
        io::ErrorKind::PermissionDenied => return MaterializationErrorKind::PermissionDenied,
        io::ErrorKind::NotFound => return MaterializationErrorKind::NotFound,
        io::ErrorKind::AlreadyExists => return MaterializationErrorKind::AlreadyExists,
        io::ErrorKind::Interrupted => return MaterializationErrorKind::Interrupted,
        io::ErrorKind::Unsupported | io::ErrorKind::CrossesDevices => {
            return MaterializationErrorKind::Unsupported;
        }
        io::ErrorKind::StorageFull | io::ErrorKind::ReadOnlyFilesystem => {
            return MaterializationErrorKind::StorageFailure;
        }
        _ => {}
    }

    if let Some(code) = err.raw_os_error() {
        #[cfg(unix)]
        {
            use nix::libc;
            if code == libc::ENOSPC || code == libc::EDQUOT || code == libc::EROFS || code == libc::EIO {
                return MaterializationErrorKind::StorageFailure;
            }
            if code == libc::EACCES || code == libc::EPERM {
                return MaterializationErrorKind::PermissionDenied;
            }
            if code == libc::EXDEV || code == libc::EOPNOTSUPP || code == libc::ENOTSUP || code == libc::ENOSYS {
                return MaterializationErrorKind::Unsupported;
            }
            if code == libc::ELOOP {
                return MaterializationErrorKind::ContainmentViolation;
            }
        }
        #[cfg(windows)]
        {
            const ERROR_ACCESS_DENIED: i32 = 5;
            const ERROR_NOT_SAME_DEVICE: i32 = 17;
            const ERROR_WRITE_PROTECT: i32 = 19;
            const ERROR_HANDLE_DISK_FULL: i32 = 39;
            const ERROR_NOT_SUPPORTED: i32 = 50;
            const ERROR_DISK_FULL: i32 = 112;
            const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

            if matches!(code, ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL | ERROR_WRITE_PROTECT) {
                return MaterializationErrorKind::StorageFailure;
            }
            if matches!(code, ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD) {
                return MaterializationErrorKind::PermissionDenied;
            }
            if matches!(code, ERROR_NOT_SAME_DEVICE | ERROR_NOT_SUPPORTED) {
                return MaterializationErrorKind::Unsupported;
            }
        }
        #[cfg(not(any(unix, windows)))]
        let _ = code;
    }

    MaterializationErrorKind::Io
}

/// Configuration for [`crate::filesystem::CapabilityCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityCacheConfig {
    /// Maximum age of a cached capability report before re-probing.
    pub ttl: Duration,
    /// Maximum number of `(cache_dir, destination_dir)` entries retained in memory.
    pub max_entries: usize,
}

impl Default for CapabilityCacheConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(60),
            max_entries: 128,
        }
    }
}

/// Options controlling disposable capability probing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOptions {
    /// Copy-on-write vs forced-copy policy to evaluate.
    pub policy: MaterializerPolicy,
    /// Optional read-only sample file inside `cache_dir` used when `cache_dir` itself is read-only.
    /// The sample is never modified; it is only cloned/linked to disposable paths inside `destination_dir`.
    pub readonly_sample_source: Option<PathBuf>,
    /// Whether to probe symlink creation inside `destination_dir` for diagnostic reporting.
    pub probe_symlinks: bool,
    /// Optional assumed tool semantics for dependency strategy reporting.
    pub dependency_link_semantics: ToolLinkSemantics,
    /// Optional assumed source immutability proof for dependency strategy reporting.
    pub dependency_source_protection: SourceImmutabilityProof,
}

impl ProbeOptions {
    /// Default options with symlink diagnostic probing enabled (recommended for `ket doctor`).
    pub fn for_doctor() -> Self {
        Self {
            probe_symlinks: true,
            ..Self::default()
        }
    }
}

/// Request describing a file-backed materialization into an authorized destination tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMaterializeRequest<'a> {
    /// Backing source file to materialize from.
    pub source_path: &'a Path,
    /// Optional authorized root directory containing `source_path`. When provided, `source_path`
    /// is verified to stay strictly within this root without traversing any symlink or reparse point.
    pub authorized_source_root: Option<&'a Path>,
    /// Authorized destination root directory (for example, a lens workspace root).
    pub destination_root: &'a Path,
    /// Canonical forward-slash relative path inside `destination_root`.
    pub relative_path: &'a str,
    /// Optional expected lowercase hex `SHA-512` digest verified before atomic publication.
    pub expected_sha512: Option<&'a str>,
    /// Data classification (editable source, immutable dependency, or build output).
    pub data_class: DataClass,
    /// Immutability protection proof for `source_path`.
    pub source_protection: SourceImmutabilityProof,
    /// Downstream tool semantics regarding hardlinks.
    pub link_semantics: ToolLinkSemantics,
    /// Permission and confidentiality policy.
    pub permissions: PermissionPolicy,
    /// Whether an existing regular file at the destination may be atomically replaced.
    pub overwrite: bool,
}

impl<'a> FileMaterializeRequest<'a> {
    /// Construct a default editable-source materialization request.
    pub const fn editable(
        source_path: &'a Path,
        destination_root: &'a Path,
        relative_path: &'a str,
    ) -> Self {
        Self {
            source_path,
            authorized_source_root: None,
            destination_root,
            relative_path,
            expected_sha512: None,
            data_class: DataClass::EditableSource,
            source_protection: SourceImmutabilityProof::Mutable,
            link_semantics: ToolLinkSemantics::DisallowLinks,
            permissions: PermissionPolicy::standard(),
            overwrite: true,
        }
    }
}

/// Request describing a bytes- or stream-backed materialization into an authorized destination tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMaterializeRequest<'a> {
    /// Authorized destination root directory (for example, a lens workspace root).
    pub destination_root: &'a Path,
    /// Canonical forward-slash relative path inside `destination_root`.
    pub relative_path: &'a str,
    /// Optional expected lowercase hex `SHA-512` digest verified before atomic publication.
    pub expected_sha512: Option<&'a str>,
    /// Permission and confidentiality policy.
    pub permissions: PermissionPolicy,
    /// Whether an existing regular file at the destination may be atomically replaced.
    pub overwrite: bool,
}

impl<'a> StreamMaterializeRequest<'a> {
    /// Construct a default editable stream/bytes materialization request.
    pub const fn editable(destination_root: &'a Path, relative_path: &'a str) -> Self {
        Self {
            destination_root,
            relative_path,
            expected_sha512: None,
            permissions: PermissionPolicy::standard(),
            overwrite: true,
        }
    }
}

/// Structured telemetry and result produced by a successful materialization operation.
///
/// Records which strategy and native backend actually ran (so tests for #353 and diagnostics
/// for #354/#355 never confuse fallback copies with native clones).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaterializationOutcome {
    pub destination: PathBuf,
    pub strategy: MaterializationStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_id: Option<String>,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
    pub executable: bool,
    pub confidentiality: FileConfidentiality,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_reasons: Vec<FallbackReason>,
}

/// Summary returned by [`crate::filesystem::sweep_interrupted_staging`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepReport {
    pub removed_files: usize,
    pub skipped_symlinks: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_paths: Vec<PathBuf>,
}
