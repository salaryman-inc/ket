//! Workspace-scoped filesystem capability probing and native copy-on-write file
//! materialization shared identically between embedded [`KetWorkspaceServer`] execution
//! (`#399`) and the optional per-user service (`#411`).

use super::KetWorkspaceServer;
use ket_lang::filesystem::capture_dir_identity;
use ket_lang::{
    default_clone_backend, force_copy_env_enabled, CloneBackend, FileMaterializeRequest,
    FilesystemCapabilityReport, FilesystemMaterializer, MaterializationError,
    MaterializationErrorKind, MaterializationOutcome, MaterializerConfig, MaterializerPolicy,
    PermissionPolicy, ProbeOptions,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const fn default_overwrite_true() -> bool {
    true
}

/// Request payload for probing native copy-on-write and fallback filesystem capabilities
/// between a workspace's backing source directory and a target lens destination directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceFilesystemProbeRequest {
    pub destination_dir: PathBuf,
    #[serde(default)]
    pub policy: MaterializerPolicy,
    #[serde(default)]
    pub probe_symlinks: bool,
}

/// Request payload for safely materializing an authorized workspace source file.
///
/// Materializes the file into a separate destination directory using verified native
/// copy-on-write cloning with automatic private-copy fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceFilesystemMaterializeRequest {
    pub source_relative_path: String,
    pub destination_root: PathBuf,
    pub destination_relative_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha512: Option<String>,
    #[serde(default)]
    pub policy: MaterializerPolicy,
    #[serde(default)]
    pub permissions: PermissionPolicy,
    #[serde(default = "default_overwrite_true")]
    pub overwrite: bool,
}

fn effective_policy(requested: MaterializerPolicy) -> MaterializerPolicy {
    if requested == MaterializerPolicy::ForceCopy || force_copy_env_enabled() {
        MaterializerPolicy::ForceCopy
    } else {
        MaterializerPolicy::PreferCopyOnWrite
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Verify that `destination_root` is a real directory owned by the same user as `source_dir`
/// (on Unix) and does not overlap `source_dir` or `store_root`.
pub fn validate_workspace_destination_ownership(
    source_dir: &Path,
    store_root: &Path,
    destination_root: &Path,
) -> Result<(PathBuf, PathBuf), MaterializationError> {
    let source_id = capture_dir_identity(source_dir)?;
    let store_id = capture_dir_identity(store_root)?;
    let dest_id = capture_dir_identity(destination_root)?;

    if paths_overlap(&dest_id.canon_path, &source_id.canon_path) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "validate_workspace_destination_ownership",
            "destination directory must be isolated from workspace source directory",
        )
        .with_path(destination_root));
    }
    if paths_overlap(&dest_id.canon_path, &store_id.canon_path) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "validate_workspace_destination_ownership",
            "destination directory must be isolated from workspace .ket store root",
        )
        .with_path(destination_root));
    }

    #[cfg(unix)]
    if dest_id.uid != source_id.uid {
        return Err(MaterializationError::new(
            MaterializationErrorKind::PermissionDenied,
            "validate_workspace_destination_ownership",
            format!(
                "destination directory owner uid {} does not match workspace owner uid {}",
                dest_id.uid, source_id.uid
            ),
        )
        .with_path(destination_root));
    }

    Ok((source_id.canon_path, dest_id.canon_path))
}

/// Probe filesystem capabilities for `(source_dir, req.destination_dir)` using `backend`.
pub fn probe_workspace_filesystem_paths_with_backend(
    source_dir: &Path,
    store_root: &Path,
    req: &WorkspaceFilesystemProbeRequest,
    backend: Arc<dyn CloneBackend>,
) -> Result<FilesystemCapabilityReport, MaterializationError> {
    let (canon_source, canon_dest) =
        validate_workspace_destination_ownership(source_dir, store_root, &req.destination_dir)?;
    let policy = effective_policy(req.policy);
    let materializer = FilesystemMaterializer::with_backend(
        MaterializerConfig {
            policy,
            ..MaterializerConfig::default()
        },
        backend,
    );
    let options = ProbeOptions {
        policy,
        probe_symlinks: req.probe_symlinks,
        ..ProbeOptions::default()
    };
    Ok(materializer.probe(&canon_source, &canon_dest, &options))
}

/// Probe filesystem capabilities for `(source_dir, req.destination_dir)` using the default
/// platform clone backend.
pub fn probe_workspace_filesystem_paths(
    source_dir: &Path,
    store_root: &Path,
    req: &WorkspaceFilesystemProbeRequest,
) -> Result<FilesystemCapabilityReport, MaterializationError> {
    probe_workspace_filesystem_paths_with_backend(
        source_dir,
        store_root,
        req,
        default_clone_backend(),
    )
}

/// Materialize a single authorized workspace source file into `req.destination_root` using
/// `backend`, enforcing path ownership, source isolation, and safe fallback parity.
pub fn materialize_workspace_file_paths_with_backend(
    source_dir: &Path,
    store_root: &Path,
    req: &WorkspaceFilesystemMaterializeRequest,
    backend: Arc<dyn CloneBackend>,
) -> Result<MaterializationOutcome, MaterializationError> {
    ket_core::validate_relative_path(&req.source_relative_path).map_err(|reason| {
        MaterializationError::new(
            MaterializationErrorKind::InvalidPath,
            "validate_workspace_source_path",
            reason,
        )
        .with_path(Path::new(&req.source_relative_path))
    })?;

    let (canon_source, canon_dest) =
        validate_workspace_destination_ownership(source_dir, store_root, &req.destination_root)?;
    let source_path = canon_source.join(&req.source_relative_path);

    let policy = effective_policy(req.policy);
    let materializer = FilesystemMaterializer::with_backend(
        MaterializerConfig {
            policy,
            ..MaterializerConfig::default()
        },
        backend,
    );
    let mut file_req = FileMaterializeRequest::editable(
        &source_path,
        &canon_dest,
        &req.destination_relative_path,
    );
    file_req.authorized_source_root = Some(&canon_source);
    file_req.expected_sha512 = req.expected_sha512.as_deref();
    file_req.permissions = req.permissions;
    file_req.overwrite = req.overwrite;

    materializer.materialize_from_file(&file_req)
}

/// Materialize a single authorized workspace source file into `req.destination_root` using the
/// default platform clone backend.
pub fn materialize_workspace_file_paths(
    source_dir: &Path,
    store_root: &Path,
    req: &WorkspaceFilesystemMaterializeRequest,
) -> Result<MaterializationOutcome, MaterializationError> {
    materialize_workspace_file_paths_with_backend(
        source_dir,
        store_root,
        req,
        default_clone_backend(),
    )
}

impl KetWorkspaceServer {
    /// Probe copy-on-write and fallback capabilities between this workspace's source tree
    /// and `req.destination_dir` in embedded mode (without starting any service).
    pub fn probe_workspace_filesystem(
        &self,
        req: &WorkspaceFilesystemProbeRequest,
    ) -> Result<FilesystemCapabilityReport, MaterializationError> {
        probe_workspace_filesystem_paths(&self.source_dir, &self.store_root, req)
    }

    /// Probe copy-on-write and fallback capabilities using an explicit [`CloneBackend`].
    pub fn probe_workspace_filesystem_with_backend(
        &self,
        req: &WorkspaceFilesystemProbeRequest,
        backend: Arc<dyn CloneBackend>,
    ) -> Result<FilesystemCapabilityReport, MaterializationError> {
        probe_workspace_filesystem_paths_with_backend(
            &self.source_dir,
            &self.store_root,
            req,
            backend,
        )
    }

    /// Materialize an authorized file from this workspace's source tree into an isolated
    /// destination tree in embedded mode (without starting any service).
    pub fn materialize_workspace_file(
        &self,
        req: &WorkspaceFilesystemMaterializeRequest,
    ) -> Result<MaterializationOutcome, MaterializationError> {
        materialize_workspace_file_paths(&self.source_dir, &self.store_root, req)
    }

    /// Materialize an authorized workspace file using an explicit [`CloneBackend`].
    pub fn materialize_workspace_file_with_backend(
        &self,
        req: &WorkspaceFilesystemMaterializeRequest,
        backend: Arc<dyn CloneBackend>,
    ) -> Result<MaterializationOutcome, MaterializationError> {
        materialize_workspace_file_paths_with_backend(
            &self.source_dir,
            &self.store_root,
            req,
            backend,
        )
    }
}
