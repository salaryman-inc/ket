//! Typed error surface for multi-repository workspace hosting and registry operations.

use ket_workspace::WorkspaceError;
use std::path::PathBuf;
use thiserror::Error;

/// Structured errors returned by [`crate::WorkspaceHost`], discovery, and registry APIs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostError {
    /// Target store path, mounted volume, or backing repository is missing or inaccessible.
    #[error("store unavailable at {target}: {reason}")]
    StoreUnavailable { target: String, reason: String },

    /// Supplied path is not inside any `.ket/` store or `.ket-lens/manifest.json` lens.
    #[error("no Ket repository found enclosing {}", path.display())]
    NotARepository { path: PathBuf },

    /// Store identifier or hosted `<org>/<repo>` coordinates failed validation.
    #[error("invalid store identity: {0}")]
    InvalidStoreIdentity(String),

    /// Single-flight activation/open of a repository failed cleanly; the slot remains cold.
    #[error("failed to activate store {store_key}: {message}")]
    ActivationFailed { store_key: String, message: String },

    /// Host or target store slot is shutting down and rejects new activations or leases.
    #[error("workspace host is shutting down")]
    ShuttingDown,

    /// Eviction or unload was blocked by active leases, writes, sessions, or pending persistence.
    #[error("cannot unload store {store_key} while protected: {}", reasons.join(", "))]
    EvictionBlocked {
        store_key: String,
        reasons: Vec<String>,
    },

    /// Backing directory was replaced with a different repository while leases were active.
    #[error(
        "store identity replaced at {store_key}: expected workspace {expected_workspace_id:?}, observed {observed_workspace_id:?}"
    )]
    IdentityReplaced {
        store_key: String,
        expected_workspace_id: Option<String>,
        observed_workspace_id: Option<String>,
    },

    /// Multiple independent local stores share the same genesis `workspace_id`.
    #[error(
        "ambiguous workspace identity {workspace_id}: matched multiple stores ({})",
        candidates.join(", ")
    )]
    AmbiguousWorkspaceId {
        workspace_id: String,
        candidates: Vec<String>,
    },

    /// Disposable registry persistence encountered an I/O error.
    #[error("disposable registry I/O failed at {}: {message}", path.display())]
    RegistryIo { path: PathBuf, message: String },

    /// Internal host coordination error.
    #[error("workspace host internal error: {0}")]
    Internal(String),
}

impl HostError {
    /// Convert this hosting error into a structured [`WorkspaceError`] for IPC/CLI callers.
    pub fn into_workspace_error(self) -> WorkspaceError {
        match self {
            Self::StoreUnavailable { .. } | Self::NotARepository { .. } => {
                WorkspaceError::missing_dependency(self.to_string())
            }
            Self::InvalidStoreIdentity(_) | Self::AmbiguousWorkspaceId { .. } => {
                WorkspaceError::invalid_invocation(self.to_string())
            }
            Self::ShuttingDown => WorkspaceError::service_unavailable(self.to_string()),
            Self::EvictionBlocked { .. } => WorkspaceError::resource_limit(self.to_string()),
            Self::IdentityReplaced { .. } => WorkspaceError::integrity_error(self.to_string()),
            Self::ActivationFailed { message, .. } => WorkspaceError::from_legacy_message(message),
            Self::RegistryIo { .. } | Self::Internal(_) => {
                WorkspaceError::general(self.to_string())
            }
        }
    }
}
