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

    /// Bounded service, workspace, or actor work queue is full (backpressure).
    #[error("service {scope} work queue is full ({depth}/{limit})")]
    QueueFull {
        scope: String,
        depth: usize,
        limit: usize,
    },

    /// Queued operation waited longer than the configured bounded wait deadline.
    #[error("queued operation '{operation}' timed out after {waited_ms} ms waiting for capacity")]
    QueueTimeout { operation: String, waited_ms: u64 },

    /// Operation was cancelled while waiting in the bounded queue or before execution.
    #[error("operation '{operation}' was cancelled")]
    Cancelled { operation: String },

    /// Requested operation memory exceeds the aggregate service memory ceiling.
    #[error(
        "aggregate service memory limit exceeded: requested {requested_bytes} bytes with {committed_bytes} committed against ceiling {ceiling_bytes} bytes"
    )]
    MemoryLimitExceeded {
        requested_bytes: u64,
        committed_bytes: u64,
        ceiling_bytes: u64,
    },

    /// Caller authority was revoked while the operation was queued or active.
    #[error("caller '{actor_id}' authority revoked for store {store_key}")]
    Revoked { store_key: String, actor_id: String },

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
            Self::EvictionBlocked { .. }
            | Self::QueueFull { .. }
            | Self::QueueTimeout { .. }
            | Self::MemoryLimitExceeded { .. } => WorkspaceError::resource_limit(self.to_string()),
            Self::Cancelled { .. } => WorkspaceError::service_unavailable(self.to_string())
                .with_details(serde_json::json!({ "kind": "cancelled" })),
            Self::Revoked { .. } => WorkspaceError::permission_denied(self.to_string()),
            Self::IdentityReplaced { .. } => WorkspaceError::integrity_error(self.to_string()),
            Self::ActivationFailed { message, .. } => WorkspaceError::from_legacy_message(message),
            Self::RegistryIo { .. } | Self::Internal(_) => {
                WorkspaceError::general(self.to_string())
            }
        }
    }
}
