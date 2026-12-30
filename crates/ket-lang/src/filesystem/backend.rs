//! Pluggable copy-on-write clone backend trait and default dispatchers.
//!
//! Issue #353 implements native OS backends (APFS `clonefile`, Linux `FICLONE`,
//! and Windows `ReFS` block cloning) against [`CloneBackend`] without changing
//! the capability probing, containment, or atomic materialization contract.

use super::types::{classify_io_error, FallbackReason, MaterializationErrorKind, FORCE_COPY_ENV};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

/// Outcome returned when a [`CloneBackend`] successfully stages a native copy-on-write clone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneOutcome {
    pub backend_id: String,
    pub bytes_cloned: u64,
    pub preserved_permissions: bool,
}

/// Classification of a [`CloneBackend::clone_file`] failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneFailureKind {
    /// Operation is unsupported on this OS, filesystem, mount, or file layout (eligible for fallback).
    Unsupported,
    /// Source and destination cross a volume or mount boundary (eligible for fallback).
    CrossVolume,
    /// OS permission, ACL, or sandbox policy denied the clone operation.
    PermissionDenied,
    /// Storage error such as disk full, quota exceeded, read-only filesystem, or I/O error.
    StorageFailure,
    /// Data integrity or isolation verification failed.
    Integrity,
    /// Other unexpected I/O failure.
    Io,
}

/// Structured error returned by [`CloneBackend::clone_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneFailure {
    pub kind: CloneFailureKind,
    pub reason: FallbackReason,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_os_error: Option<i32>,
}

impl CloneFailure {
    /// Construct an unsupported-operation failure eligible for fallback.
    pub fn unsupported(reason: FallbackReason, detail: impl Into<String>) -> Self {
        Self {
            kind: CloneFailureKind::Unsupported,
            reason,
            detail: detail.into(),
            raw_os_error: None,
        }
    }

    /// Construct a cross-volume failure eligible for fallback.
    pub fn cross_volume(detail: impl Into<String>) -> Self {
        Self {
            kind: CloneFailureKind::CrossVolume,
            reason: FallbackReason::CrossVolumeBoundary,
            detail: detail.into(),
            raw_os_error: None,
        }
    }

    /// Construct a permission-denied failure.
    pub fn permission_denied(detail: impl Into<String>, raw_os_error: Option<i32>) -> Self {
        Self {
            kind: CloneFailureKind::PermissionDenied,
            reason: FallbackReason::ClonePermissionDenied,
            detail: detail.into(),
            raw_os_error,
        }
    }

    /// Construct a storage failure (for example, `ENOSPC`, `EDQUOT`, `EROFS`, or `EIO`).
    pub fn storage_failure(detail: impl Into<String>, raw_os_error: Option<i32>) -> Self {
        Self {
            kind: CloneFailureKind::StorageFailure,
            reason: FallbackReason::CloneBackendRuntimeFailure,
            detail: detail.into(),
            raw_os_error,
        }
    }

    /// Construct an integrity failure.
    pub fn integrity(detail: impl Into<String>) -> Self {
        Self {
            kind: CloneFailureKind::Integrity,
            reason: FallbackReason::CloneBackendRuntimeFailure,
            detail: detail.into(),
            raw_os_error: None,
        }
    }

    /// Classify a [`std::io::Error`] returned by a native clone syscall.
    pub fn from_io(err: &io::Error) -> Self {
        if err.kind() == io::ErrorKind::CrossesDevices {
            return Self {
                kind: CloneFailureKind::CrossVolume,
                reason: FallbackReason::CrossVolumeBoundary,
                detail: err.to_string(),
                raw_os_error: err.raw_os_error(),
            };
        }
        #[cfg(unix)]
        if err.raw_os_error() == Some(nix::libc::EXDEV) {
            return Self {
                kind: CloneFailureKind::CrossVolume,
                reason: FallbackReason::CrossVolumeBoundary,
                detail: err.to_string(),
                raw_os_error: err.raw_os_error(),
            };
        }
        #[cfg(windows)]
        if err.raw_os_error() == Some(17) {
            return Self {
                kind: CloneFailureKind::CrossVolume,
                reason: FallbackReason::CrossVolumeBoundary,
                detail: err.to_string(),
                raw_os_error: err.raw_os_error(),
            };
        }
        match classify_io_error(err) {
            MaterializationErrorKind::Unsupported => Self {
                kind: CloneFailureKind::Unsupported,
                reason: FallbackReason::CloneUnsupportedByFilesystem,
                detail: err.to_string(),
                raw_os_error: err.raw_os_error(),
            },
            MaterializationErrorKind::PermissionDenied => {
                Self::permission_denied(err.to_string(), err.raw_os_error())
            }
            MaterializationErrorKind::StorageFailure => {
                Self::storage_failure(err.to_string(), err.raw_os_error())
            }
            MaterializationErrorKind::Integrity => Self::integrity(err.to_string()),
            _ => Self {
                kind: CloneFailureKind::Io,
                reason: FallbackReason::CloneBackendRuntimeFailure,
                detail: err.to_string(),
                raw_os_error: err.raw_os_error(),
            },
        }
    }

    /// Returns `true` when this failure represents an unsupported filesystem or volume boundary
    /// that may safely fall back to a private copy.
    pub const fn is_fallback_eligible(&self) -> bool {
        matches!(
            self.kind,
            CloneFailureKind::Unsupported | CloneFailureKind::CrossVolume
        )
    }
}

impl fmt::Display for CloneFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.reason, self.detail, match self.kind {
            CloneFailureKind::Unsupported => "unsupported",
            CloneFailureKind::CrossVolume => "cross_volume",
            CloneFailureKind::PermissionDenied => "permission_denied",
            CloneFailureKind::StorageFailure => "storage_failure",
            CloneFailureKind::Integrity => "integrity",
            CloneFailureKind::Io => "io",
        })
    }
}

impl std::error::Error for CloneFailure {}

/// Extension point for native copy-on-write file cloning backends (#353).
///
/// # Implementation contract
/// - `dst` is a fresh unique staging path that does not exist yet.
/// - Implementations must perform true copy-on-write cloning where subsequent edits to `dst`
///   never mutate `src`, and must never create a hardlink or symlink.
/// - Implementations must NOT silently fall back to a byte-for-byte copy; instead return
///   [`CloneFailureKind::Unsupported`] or [`CloneFailureKind::CrossVolume`] so the materializer
///   owns fallback execution and accurate telemetry reporting.
/// - On failure, implementations should remove any partial file created at `dst`.
pub trait CloneBackend: Send + Sync + fmt::Debug {
    /// Stable machine-readable identifier for this backend (for example, `apfs-clonefile`,
    /// `linux-ficlone`, or `windows-refs-block-clone`).
    fn id(&self) -> &'static str;

    /// Returns `true` if this backend can attempt native cloning on the current platform.
    fn is_available_on_platform(&self) -> bool;

    /// Clone a regular file `src` to a non-existent staging path `dst` using native copy-on-write.
    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure>;
}

/// Default placeholder backend used when no native copy-on-write backend is registered.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedCloneBackend;

impl CloneBackend for UnsupportedCloneBackend {
    fn id(&self) -> &'static str {
        "none"
    }

    fn is_available_on_platform(&self) -> bool {
        false
    }

    fn clone_file(&self, _src: &Path, _dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        Err(CloneFailure::unsupported(
            FallbackReason::NoNativeCloneBackend,
            "no native copy-on-write backend registered for this platform",
        ))
    }
}

/// Backend wrapper that always refuses native cloning with [`FallbackReason::ForcedCopyPolicy`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ForcedFallbackCloneBackend;

impl CloneBackend for ForcedFallbackCloneBackend {
    fn id(&self) -> &'static str {
        "forced-copy"
    }

    fn is_available_on_platform(&self) -> bool {
        false
    }

    fn clone_file(&self, _src: &Path, _dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        Err(CloneFailure::unsupported(
            FallbackReason::ForcedCopyPolicy,
            "native copy-on-write cloning disabled by forced-copy policy",
        ))
    }
}

/// Composite backend that tries multiple [`CloneBackend`] implementations in priority order.
///
/// Stops on the first successful clone or the first non-unsupported hard failure
/// (permissions, storage, or integrity).
#[derive(Debug, Clone)]
pub struct CloneBackendChain {
    backends: Vec<Arc<dyn CloneBackend>>,
}

impl CloneBackendChain {
    /// Create a prioritized chain of native clone backends.
    pub fn new(backends: Vec<Arc<dyn CloneBackend>>) -> Self {
        Self { backends }
    }

    /// Return the configured backend chain.
    pub fn backends(&self) -> &[Arc<dyn CloneBackend>] {
        &self.backends
    }
}

impl CloneBackend for CloneBackendChain {
    fn id(&self) -> &'static str {
        self.backends
            .iter()
            .find(|b| b.is_available_on_platform())
            .map_or("none", |b| b.id())
    }

    fn is_available_on_platform(&self) -> bool {
        self.backends.iter().any(|b| b.is_available_on_platform())
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        let mut last_err = CloneFailure::unsupported(
            FallbackReason::NoNativeCloneBackend,
            "no native copy-on-write backend available in chain",
        );
        for backend in &self.backends {
            if !backend.is_available_on_platform() {
                continue;
            }
            match backend.clone_file(src, dst) {
                Ok(outcome) => return Ok(outcome),
                Err(err) if err.is_fallback_eligible() => {
                    last_err = err;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }
}

/// Returns `true` if [`FORCE_COPY_ENV`] is enabled in the process environment.
pub fn force_copy_env_enabled() -> bool {
    std::env::var_os(FORCE_COPY_ENV).is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

/// Return the default platform [`CloneBackend`].
///
/// Issue #353 replaces this placeholder return with native APFS, Linux reflink,
/// and Windows `ReFS` backends while preserving the exact trait and probing pipeline.
pub fn default_clone_backend() -> Arc<dyn CloneBackend> {
    if force_copy_env_enabled() {
        return Arc::new(ForcedFallbackCloneBackend);
    }
    Arc::new(UnsupportedCloneBackend)
}
