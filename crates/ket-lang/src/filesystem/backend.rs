//! Pluggable copy-on-write clone backend trait and default dispatchers.
//!
//! Issue #353 implements native OS backends (APFS `clonefile`, Linux `FICLONE`,
//! and Windows `ReFS` block cloning) against [`CloneBackend`] without changing
//! the capability probing, containment, or atomic materialization contract.

#[cfg(target_os = "macos")]
use super::native::ApfsCloneBackend;
#[cfg(target_os = "linux")]
use super::native::LinuxFicloneBackend;
#[cfg(target_os = "windows")]
use super::native::WindowsRefsCloneBackend;
use super::types::{classify_io_error, FallbackReason, MaterializationErrorKind, FORCE_COPY_ENV};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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

/// Recorded outcome of a single native [`CloneBackend::clone_file`] invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CloneAttemptResult {
    /// Native copy-on-write clone succeeded without fallback.
    NativeSucceeded { bytes_cloned: u64 },
    /// Native backend returned a fallback-eligible unsupported or cross-volume error.
    FallbackEligible {
        kind: CloneFailureKind,
        reason: FallbackReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_os_error: Option<i32>,
    },
    /// Native backend returned a non-fallback hard error (permissions, storage, integrity, or I/O).
    HardFailure {
        kind: CloneFailureKind,
        reason: FallbackReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_os_error: Option<i32>,
    },
}

/// Audit record capturing a single [`CloneBackend::clone_file`] call made through
/// [`RecordingCloneBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloneAttemptRecord {
    pub backend_id: String,
    pub src: PathBuf,
    pub dst: PathBuf,
    pub result: CloneAttemptResult,
}

/// Transparent wrapper around any [`CloneBackend`] that records every clone attempt.
///
/// Captures each invocation and its exact outcome so integration tests and diagnostics
/// distinguish verified native copy-on-write runs from fallback copies.
#[derive(Debug)]
pub struct RecordingCloneBackend {
    inner: Arc<dyn CloneBackend>,
    records: Mutex<Vec<CloneAttemptRecord>>,
}

impl RecordingCloneBackend {
    /// Wrap `inner` with invocation recording.
    pub fn new(inner: Arc<dyn CloneBackend>) -> Self {
        Self {
            inner,
            records: Mutex::new(Vec::new()),
        }
    }

    /// Return a snapshot of all recorded clone invocations in chronological order.
    pub fn records(&self) -> Vec<CloneAttemptRecord> {
        self.records
            .lock()
            .map_or_default(|guard| guard.clone())
    }

    /// Return the number of invocations where the wrapped backend succeeded natively.
    pub fn native_success_count(&self) -> usize {
        self.records.lock().map_or(0, |guard| {
            guard
                .iter()
                .filter(|r| matches!(r.result, CloneAttemptResult::NativeSucceeded { .. }))
                .count()
        })
    }

    /// Return the number of invocations that returned a fallback-eligible error.
    pub fn fallback_eligible_count(&self) -> usize {
        self.records.lock().map_or(0, |guard| {
            guard
                .iter()
                .filter(|r| matches!(r.result, CloneAttemptResult::FallbackEligible { .. }))
                .count()
        })
    }

    /// Clear all recorded invocations.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.records.lock() {
            guard.clear();
        }
    }
}

impl CloneBackend for RecordingCloneBackend {
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    fn is_available_on_platform(&self) -> bool {
        self.inner.is_available_on_platform()
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        let outcome = self.inner.clone_file(src, dst);
        let result = match &outcome {
            Ok(ok) => CloneAttemptResult::NativeSucceeded {
                bytes_cloned: ok.bytes_cloned,
            },
            Err(err) if err.is_fallback_eligible() => CloneAttemptResult::FallbackEligible {
                kind: err.kind,
                reason: err.reason,
                raw_os_error: err.raw_os_error,
            },
            Err(err) => CloneAttemptResult::HardFailure {
                kind: err.kind,
                reason: err.reason,
                raw_os_error: err.raw_os_error,
            },
        };
        if let Ok(mut guard) = self.records.lock() {
            guard.push(CloneAttemptRecord {
                backend_id: self.inner.id().to_string(),
                src: src.to_path_buf(),
                dst: dst.to_path_buf(),
                result,
            });
        }
        outcome
    }
}

/// Returns `true` if [`FORCE_COPY_ENV`] is enabled in the process environment.
pub fn force_copy_env_enabled() -> bool {
    std::env::var_os(FORCE_COPY_ENV).is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

/// Return the platform's native copy-on-write [`CloneBackend`] without applying
/// [`FORCE_COPY_ENV`] overrides.
pub fn native_clone_backend() -> Arc<dyn CloneBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(ApfsCloneBackend)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxFicloneBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsRefsCloneBackend)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Arc::new(UnsupportedCloneBackend)
    }
}

/// Return the default platform [`CloneBackend`], honoring [`FORCE_COPY_ENV`].
///
/// Dispatches to [`ApfsCloneBackend`] on macOS, [`LinuxFicloneBackend`] on Linux,
/// and [`WindowsRefsCloneBackend`] on Windows. Actual copy-on-write selection still
/// depends on demonstrated capability on the target `(cache_dir, destination_dir)` pair.
pub fn default_clone_backend() -> Arc<dyn CloneBackend> {
    if force_copy_env_enabled() {
        return Arc::new(ForcedFallbackCloneBackend);
    }
    native_clone_backend()
}
