//! Transport-independent typed error contract for `ket-workspace`, `ket-daemon`, and `ket-cli`.
//!
//! Aligned with `docs/cli-contract.md`: every operational failure maps to a stable
//! uppercase [`WorkspaceErrorCode`] (`E_*`) and semantic [`WorkspaceErrorCategory`]
//! with deterministic exit codes (`1..=10`), serializable across local IPC and JSON-RPC
//! without depending on human error message wording.

use crate::workspace::{
    LensCheckEditReport, LensCheckReport, LensLandReport, LensLandStatus,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_crypto::{AuthDecision, CertDecision};
use ket_lang::suites::SuiteReportError;
use ket_lang::{MaterializationError, MaterializationErrorKind, SandboxSpawnError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::io::ErrorKind;

/// HTTP response header carrying the canonical uppercase `E_*` error code.
pub const IPC_ERROR_CODE_HEADER: &str = "x-ket-error-code";

/// HTTP response header carrying the canonical `snake_case` error category.
pub const IPC_ERROR_CATEGORY_HEADER: &str = "x-ket-error-category";

/// HTTP response header carrying a bounded base64-encoded JSON [`WorkspaceError`] payload.
pub const IPC_ERROR_PAYLOAD_HEADER: &str = "x-ket-error-b64";

const MAX_IPC_ERROR_HEADER_BYTES: usize = 8 * 1024;

/// Stable semantic error categories aligned with `docs/cli-contract.md` exit codes `1..=10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceErrorCategory {
    GeneralError,
    InvalidInvocation,
    VerificationFailed,
    Conflict,
    StaleState,
    PermissionDenied,
    ServiceUnavailable,
    MissingDependency,
    IntegrityError,
    ResourceLimit,
}

impl WorkspaceErrorCategory {
    /// Stable process exit code (`1..=10`) for this error category.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::GeneralError => 1,
            Self::InvalidInvocation => 2,
            Self::VerificationFailed => 3,
            Self::Conflict => 4,
            Self::StaleState => 5,
            Self::PermissionDenied => 6,
            Self::ServiceUnavailable => 7,
            Self::MissingDependency => 8,
            Self::IntegrityError => 9,
            Self::ResourceLimit => 10,
        }
    }

    /// Machine-readable `snake_case` category identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeneralError => "general_error",
            Self::InvalidInvocation => "invalid_invocation",
            Self::VerificationFailed => "verification_failed",
            Self::Conflict => "conflict",
            Self::StaleState => "stale_state",
            Self::PermissionDenied => "permission_denied",
            Self::ServiceUnavailable => "service_unavailable",
            Self::MissingDependency => "missing_dependency",
            Self::IntegrityError => "integrity_error",
            Self::ResourceLimit => "resource_limit",
        }
    }

    /// Parse a canonical `snake_case` category string.
    pub fn from_category_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "general_error" => Some(Self::GeneralError),
            "invalid_invocation" => Some(Self::InvalidInvocation),
            "verification_failed" => Some(Self::VerificationFailed),
            "conflict" => Some(Self::Conflict),
            "stale_state" => Some(Self::StaleState),
            "permission_denied" => Some(Self::PermissionDenied),
            "service_unavailable" => Some(Self::ServiceUnavailable),
            "missing_dependency" => Some(Self::MissingDependency),
            "integrity_error" => Some(Self::IntegrityError),
            "resource_limit" => Some(Self::ResourceLimit),
            _ => None,
        }
    }
}

impl fmt::Display for WorkspaceErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable machine-readable error identifiers (`E_*`) aligned with `docs/cli-contract.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkspaceErrorCode {
    #[serde(rename = "E_GENERAL")]
    General,
    #[serde(rename = "E_INVALID_INVOCATION")]
    InvalidInvocation,
    #[serde(rename = "E_INTERACTIVE_REQUIRED")]
    InteractiveRequired,
    #[serde(rename = "E_CONFIRMATION_REQUIRED")]
    ConfirmationRequired,
    #[serde(rename = "E_VERIFICATION_FAILED")]
    VerificationFailed,
    #[serde(rename = "E_CONFLICT")]
    Conflict,
    #[serde(rename = "E_STALE_STATE")]
    StaleState,
    #[serde(rename = "E_STALE_PLAN")]
    StalePlan,
    #[serde(rename = "E_PERMISSION_DENIED")]
    PermissionDenied,
    #[serde(rename = "E_SERVICE_UNAVAILABLE")]
    ServiceUnavailable,
    #[serde(rename = "E_MISSING_DEPENDENCY")]
    MissingDependency,
    #[serde(rename = "E_INTEGRITY_ERROR")]
    IntegrityError,
    #[serde(rename = "E_RESOURCE_LIMIT")]
    ResourceLimit,
}

impl WorkspaceErrorCode {
    /// Canonical uppercase error identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => "E_GENERAL",
            Self::InvalidInvocation => "E_INVALID_INVOCATION",
            Self::InteractiveRequired => "E_INTERACTIVE_REQUIRED",
            Self::ConfirmationRequired => "E_CONFIRMATION_REQUIRED",
            Self::VerificationFailed => "E_VERIFICATION_FAILED",
            Self::Conflict => "E_CONFLICT",
            Self::StaleState => "E_STALE_STATE",
            Self::StalePlan => "E_STALE_PLAN",
            Self::PermissionDenied => "E_PERMISSION_DENIED",
            Self::ServiceUnavailable => "E_SERVICE_UNAVAILABLE",
            Self::MissingDependency => "E_MISSING_DEPENDENCY",
            Self::IntegrityError => "E_INTEGRITY_ERROR",
            Self::ResourceLimit => "E_RESOURCE_LIMIT",
        }
    }

    /// Parse a canonical uppercase `E_*` error identifier string.
    pub fn from_code_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "E_GENERAL" => Some(Self::General),
            "E_INVALID_INVOCATION" => Some(Self::InvalidInvocation),
            "E_INTERACTIVE_REQUIRED" => Some(Self::InteractiveRequired),
            "E_CONFIRMATION_REQUIRED" => Some(Self::ConfirmationRequired),
            "E_VERIFICATION_FAILED" => Some(Self::VerificationFailed),
            "E_CONFLICT" => Some(Self::Conflict),
            "E_STALE_STATE" => Some(Self::StaleState),
            "E_STALE_PLAN" => Some(Self::StalePlan),
            "E_PERMISSION_DENIED" => Some(Self::PermissionDenied),
            "E_SERVICE_UNAVAILABLE" => Some(Self::ServiceUnavailable),
            "E_MISSING_DEPENDENCY" => Some(Self::MissingDependency),
            "E_INTEGRITY_ERROR" => Some(Self::IntegrityError),
            "E_RESOURCE_LIMIT" => Some(Self::ResourceLimit),
            _ => None,
        }
    }

    /// Semantic error category bound to this error code.
    pub const fn category(self) -> WorkspaceErrorCategory {
        match self {
            Self::General => WorkspaceErrorCategory::GeneralError,
            Self::InvalidInvocation | Self::InteractiveRequired | Self::ConfirmationRequired => {
                WorkspaceErrorCategory::InvalidInvocation
            }
            Self::VerificationFailed => WorkspaceErrorCategory::VerificationFailed,
            Self::Conflict => WorkspaceErrorCategory::Conflict,
            Self::StaleState | Self::StalePlan => WorkspaceErrorCategory::StaleState,
            Self::PermissionDenied => WorkspaceErrorCategory::PermissionDenied,
            Self::ServiceUnavailable => WorkspaceErrorCategory::ServiceUnavailable,
            Self::MissingDependency => WorkspaceErrorCategory::MissingDependency,
            Self::IntegrityError => WorkspaceErrorCategory::IntegrityError,
            Self::ResourceLimit => WorkspaceErrorCategory::ResourceLimit,
        }
    }

    /// Process exit code (`1..=10`) bound to this error code.
    pub const fn exit_code(self) -> i32 {
        self.category().exit_code()
    }
}

impl fmt::Display for WorkspaceErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceErrorWire {
    code: WorkspaceErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category: Option<WorkspaceErrorCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    next_steps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    details: Option<Value>,
}

/// Structured, transport-independent error returned by workspace, storage, verification,
/// policy, and local IPC operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "WorkspaceErrorWire", into = "WorkspaceErrorWire")]
pub struct WorkspaceError {
    pub code: WorkspaceErrorCode,
    pub message: String,
    pub next_steps: Vec<String>,
    pub details: Option<Value>,
}

impl From<WorkspaceErrorWire> for WorkspaceError {
    fn from(wire: WorkspaceErrorWire) -> Self {
        Self {
            code: wire.code,
            message: wire.message,
            next_steps: wire.next_steps,
            details: wire.details,
        }
    }
}

impl From<WorkspaceError> for WorkspaceErrorWire {
    fn from(err: WorkspaceError) -> Self {
        let category = err.code.category();
        Self {
            code: err.code,
            category: Some(category),
            exit_code: Some(category.exit_code()),
            message: err.message,
            next_steps: err.next_steps,
            details: err.details,
        }
    }
}

/// Convenient `Result` alias using [`WorkspaceError`].
pub type WorkspaceResult<T> = Result<T, WorkspaceError>;

impl WorkspaceError {
    /// Construct a new typed [`WorkspaceError`].
    pub fn new(code: WorkspaceErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            next_steps: Vec::new(),
            details: None,
        }
    }

    pub fn general(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::General, message)
    }

    pub fn invalid_invocation(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::InvalidInvocation, message)
    }

    pub fn interactive_required(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::InteractiveRequired, message)
    }

    pub fn confirmation_required(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::ConfirmationRequired, message)
    }

    pub fn verification_failed(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::VerificationFailed, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::Conflict, message)
    }

    pub fn stale_state(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::StaleState, message)
    }

    pub fn stale_plan(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::StalePlan, message)
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::PermissionDenied, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::ServiceUnavailable, message)
    }

    pub fn missing_dependency(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::MissingDependency, message)
    }

    pub fn integrity_error(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::IntegrityError, message)
    }

    pub fn resource_limit(message: impl Into<String>) -> Self {
        Self::new(WorkspaceErrorCode::ResourceLimit, message)
    }

    /// Semantic error category for this error.
    pub const fn category(&self) -> WorkspaceErrorCategory {
        self.code.category()
    }

    /// Process exit code (`1..=10`) for this error.
    pub const fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    /// Return the human-readable error message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Consume this error and return its human-readable message string.
    pub fn into_message(self) -> String {
        self.message
    }

    /// Attach an actionable next step to this error without duplicates.
    pub fn with_next_step(mut self, step: impl Into<String>) -> Self {
        let step = step.into();
        if !step.trim().is_empty() && !self.next_steps.iter().any(|existing| existing == &step) {
            self.next_steps.push(step);
        }
        self
    }

    /// Attach structured JSON details to this error.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Replace the error message with a contextualized version while preserving the typed code,
    /// next steps, and structured details.
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    /// Map an OS I/O error directly to a typed [`WorkspaceError`] by `ErrorKind`.
    pub fn from_io_error(context: impl fmt::Display, err: &std::io::Error) -> Self {
        let code = match err.kind() {
            ErrorKind::NotFound => WorkspaceErrorCode::MissingDependency,
            ErrorKind::PermissionDenied => WorkspaceErrorCode::PermissionDenied,
            ErrorKind::AlreadyExists => WorkspaceErrorCode::Conflict,
            ErrorKind::WouldBlock | ErrorKind::StorageFull => WorkspaceErrorCode::ResourceLimit,
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::AddrInUse
            | ErrorKind::AddrNotAvailable => WorkspaceErrorCode::ServiceUnavailable,
            ErrorKind::InvalidInput | ErrorKind::InvalidData => {
                WorkspaceErrorCode::InvalidInvocation
            }
            _ => WorkspaceErrorCode::General,
        };
        Self::new(code, format!("{context}: {err}"))
    }

    /// Map an HTTP status code directly to a typed [`WorkspaceError`].
    pub fn from_http_status(status: u16, message: impl Into<String>) -> Self {
        let code = match status {
            401 | 403 => WorkspaceErrorCode::PermissionDenied,
            404 | 410 => WorkspaceErrorCode::MissingDependency,
            409 => WorkspaceErrorCode::Conflict,
            412 => WorkspaceErrorCode::StaleState,
            413 | 429 | 507 => WorkspaceErrorCode::ResourceLimit,
            400 | 422 => WorkspaceErrorCode::InvalidInvocation,
            500..=599 => WorkspaceErrorCode::ServiceUnavailable,
            _ => WorkspaceErrorCode::General,
        };
        Self::new(code, message)
    }

    /// Map a denied [`AuthDecision`] directly to [`WorkspaceErrorCode::PermissionDenied`].
    pub fn from_auth_decision(decision: &AuthDecision, message: impl Into<String>) -> Option<Self> {
        match decision {
            AuthDecision::Allowed => None,
            AuthDecision::DeniedOutOfScope { .. }
            | AuthDecision::DeniedEscalation { .. }
            | AuthDecision::DeniedProtectedWitness { .. } => {
                Some(Self::permission_denied(message).with_details(json!({
                    "authDecision": decision,
                })))
            }
        }
    }

    /// Map a denied [`CertDecision`] directly to [`WorkspaceErrorCode::PermissionDenied`].
    pub fn from_cert_decision(decision: &CertDecision, message: impl Into<String>) -> Option<Self> {
        match decision {
            CertDecision::Valid => None,
            CertDecision::DeniedUntrustedIssuer { .. }
            | CertDecision::DeniedInvalidSignature
            | CertDecision::DeniedRevoked { .. }
            | CertDecision::DeniedNotYetValid { .. }
            | CertDecision::DeniedExpired { .. }
            | CertDecision::DeniedStaleCrl { .. } => {
                Some(Self::permission_denied(message).with_details(json!({
                    "certDecision": decision,
                })))
            }
        }
    }

    /// Map a [`SandboxSpawnError`] directly without string matching.
    pub fn from_sandbox_spawn_error(err: &SandboxSpawnError) -> Self {
        match err {
            SandboxSpawnError::Unavailable { message, .. } => {
                Self::missing_dependency(message.clone())
            }
            SandboxSpawnError::Io(io_err) => Self::from_io_error("Sandbox spawn failed", io_err),
        }
    }

    /// Map a [`MaterializationError`] directly by [`MaterializationErrorKind`].
    pub fn from_materialization_error(err: &MaterializationError) -> Self {
        let code = match err.kind {
            MaterializationErrorKind::Unsupported | MaterializationErrorKind::NotFound => {
                WorkspaceErrorCode::MissingDependency
            }
            MaterializationErrorKind::InvalidPath => WorkspaceErrorCode::InvalidInvocation,
            MaterializationErrorKind::ContainmentViolation
            | MaterializationErrorKind::Integrity => WorkspaceErrorCode::IntegrityError,
            MaterializationErrorKind::PermissionDenied => WorkspaceErrorCode::PermissionDenied,
            MaterializationErrorKind::StorageFailure => WorkspaceErrorCode::ResourceLimit,
            MaterializationErrorKind::AlreadyExists => WorkspaceErrorCode::Conflict,
            MaterializationErrorKind::Interrupted | MaterializationErrorKind::Io => {
                WorkspaceErrorCode::General
            }
        };
        Self::new(code, err.to_string())
    }

    /// Map a [`SuiteReportError`] directly without string matching.
    pub fn from_suite_report_error(err: &SuiteReportError) -> Self {
        let code = match err {
            SuiteReportError::MissingReport(_)
            | SuiteReportError::InvalidReport(_)
            | SuiteReportError::TimedOut(_)
            | SuiteReportError::CollectionFailure(_) => WorkspaceErrorCode::VerificationFailed,
            SuiteReportError::RunnerError(_) => WorkspaceErrorCode::MissingDependency,
        };
        Self::new(code, err.to_string())
    }

    /// Extract a typed [`WorkspaceError`] from a failed JSON tool response (`ok == false`).
    ///
    /// Checks embedded `ketError`, explicit `errorCode` (`E_*`), and structured `status`
    /// fields before falling back to `None`.
    pub fn from_tool_payload(value: &Value) -> Option<Self> {
        if value.get("ok").and_then(Value::as_bool) == Some(true) {
            return None;
        }
        if let Some(ket_err) = value.get("ketError") {
            if let Ok(parsed) = serde_json::from_value::<Self>(ket_err.clone()) {
                return Some(parsed);
            }
        }
        let message = value
            .get("reason")
            .or_else(|| value.get("error"))
            .or_else(|| value.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("Workspace operation rejected")
            .to_owned();
        if let Some(code_str) = value.get("errorCode").and_then(Value::as_str) {
            if let Some(code) = WorkspaceErrorCode::from_code_str(code_str) {
                return Some(Self::new(code, message));
            }
        }
        let status = value.get("status").and_then(Value::as_str)?;
        let code = match status {
            "security_rejected" | "approval_required" | "permission_denied" => {
                WorkspaceErrorCode::PermissionDenied
            }
            "deps_changed" | "missing_dependency" => WorkspaceErrorCode::MissingDependency,
            "superposition" | "causal_conflict" | "structural_conflict" | "conflict" => {
                WorkspaceErrorCode::Conflict
            }
            "checks_failed" | "verification_failed" => WorkspaceErrorCode::VerificationFailed,
            "contention" | "stale_state" => WorkspaceErrorCode::StaleState,
            "resource_limit" => WorkspaceErrorCode::ResourceLimit,
            "integrity_error" => WorkspaceErrorCode::IntegrityError,
            _ => return None,
        };
        Some(Self::new(code, message))
    }

    /// Encode this error as a bounded base64 JSON payload suitable for HTTP IPC headers.
    pub fn encode_header_payload(&self) -> Option<String> {
        let raw = serde_json::to_vec(self).ok()?;
        let encoded = B64.encode(raw);
        (encoded.len() <= MAX_IPC_ERROR_HEADER_BYTES).then_some(encoded)
    }

    /// Decode a base64 JSON [`WorkspaceError`] payload from an HTTP IPC header.
    pub fn decode_header_payload(encoded: &str) -> Option<Self> {
        if encoded.len() > MAX_IPC_ERROR_HEADER_BYTES {
            return None;
        }
        let bytes = B64.decode(encoded.trim()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Serialize this error into a JSON-RPC 2.0 `error` object preserving `code` and `message`
    /// for legacy peers while attaching typed `data.ketError`.
    pub fn to_json_rpc_error(&self, rpc_code: i64) -> Value {
        json!({
            "code": rpc_code,
            "message": self.message,
            "data": {
                "ketError": self,
            }
        })
    }

    /// Extract a typed [`WorkspaceError`] from a JSON-RPC 2.0 `error` object if `data.ketError`
    /// or `data.errorCode` is present.
    pub fn from_json_rpc_error(err: &Value) -> Option<Self> {
        let data = err.get("data")?;
        if let Some(ket_err) = data.get("ketError") {
            if let Ok(parsed) = serde_json::from_value::<Self>(ket_err.clone()) {
                return Some(parsed);
            }
        }
        let code_str = data.get("errorCode").and_then(Value::as_str)?;
        let code = WorkspaceErrorCode::from_code_str(code_str)?;
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Daemon RPC error")
            .to_owned();
        Some(Self::new(code, message))
    }

    /// Construct a [`WorkspaceError`] from a legacy unstructured error string using the
    /// deterministic fallback classifier.
    pub fn from_legacy_message(message: impl Into<String>) -> Self {
        let message = message.into();
        let code = classify_legacy_message(&message);
        Self::new(code, message)
    }
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkspaceError {}

/// Legacy-compatible IPC error payload accepting both structured [`WorkspaceError`] objects
/// and plain error strings from older daemons or clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IpcErrorPayload {
    Typed(WorkspaceError),
    Legacy(String),
}

impl IpcErrorPayload {
    /// Convert into a typed [`WorkspaceError`], using an optional header-provided error code
    /// before falling back to legacy message classification.
    pub fn into_workspace_error(
        self,
        header_error: Option<WorkspaceError>,
        header_code: Option<WorkspaceErrorCode>,
    ) -> WorkspaceError {
        match self {
            Self::Typed(err) => err,
            Self::Legacy(msg) => {
                if let Some(err) = header_error {
                    err
                } else if let Some(code) = header_code {
                    WorkspaceError::new(code, msg)
                } else {
                    WorkspaceError::from_legacy_message(msg)
                }
            }
        }
    }
}

/// Wire-compatible `Result<T, IpcErrorPayload>` envelope for local IPC endpoints.
pub type IpcResultEnvelope<T> = Result<T, IpcErrorPayload>;

impl LensLandStatus {
    /// Direct typed error code for a non-landed [`LensLandStatus`].
    pub const fn error_code(self) -> Option<WorkspaceErrorCode> {
        match self {
            Self::Landed => None,
            Self::Superposition | Self::CausalConflict | Self::StructuralConflict => {
                Some(WorkspaceErrorCode::Conflict)
            }
            Self::Contention => Some(WorkspaceErrorCode::StaleState),
            Self::VerificationFailed => Some(WorkspaceErrorCode::VerificationFailed),
            Self::DepsChanged => Some(WorkspaceErrorCode::MissingDependency),
        }
    }
}

impl LensLandReport {
    /// Direct typed error code for a failed [`LensLandReport`].
    pub const fn error_code(&self) -> Option<WorkspaceErrorCode> {
        if self.ok {
            None
        } else {
            match self.status.error_code() {
                Some(code) => Some(code),
                None => Some(WorkspaceErrorCode::General),
            }
        }
    }
}

impl LensCheckReport {
    /// Direct typed error code for a failed [`LensCheckReport`].
    pub fn error_code(&self) -> Option<WorkspaceErrorCode> {
        if self.ok {
            return None;
        }
        if self.policy_denial.is_some()
            || self.auth_decision.as_ref().is_some_and(|d| !matches!(d, AuthDecision::Allowed))
            || self.status.as_deref() == Some("security_rejected")
        {
            return Some(WorkspaceErrorCode::PermissionDenied);
        }
        if self.status.as_deref() == Some("deps_changed") {
            return Some(WorkspaceErrorCode::MissingDependency);
        }
        if self.has_conflicts() {
            return Some(WorkspaceErrorCode::Conflict);
        }
        if self
            .verification
            .type_errors
            .iter()
            .any(|e| e.to_ascii_lowercase().contains("max_bytes"))
        {
            return Some(WorkspaceErrorCode::ResourceLimit);
        }
        Some(WorkspaceErrorCode::VerificationFailed)
    }
}

impl LensCheckEditReport {
    /// Direct typed error code when a [`LensCheckEditReport`] reports conflicts or warnings.
    pub const fn error_code(&self) -> Option<WorkspaceErrorCode> {
        if self.ok && !self.has_warnings() {
            None
        } else {
            Some(WorkspaceErrorCode::Conflict)
        }
    }
}

/// Deterministic fallback classifier for unstructured legacy `Result<_, String>` errors.
///
/// Uses numeric-token matching for HTTP `401`/`403` status codes so loopback ports such as
/// `45401` or `40312` in daemon URLs are never misclassified as authentication failures.
pub fn classify_legacy_message(raw: &str) -> WorkspaceErrorCode {
    let lower = raw.to_ascii_lowercase();
    let auth_status = lower
        .split(|c: char| !c.is_ascii_digit())
        .any(|token| matches!(token, "401" | "403"));

    if contains_any(
        &lower,
        &[
            "schemaversion",
            "audit verification failed",
            "signature",
            "merkle",
            "hash mismatch",
            "tamper",
            "corrupt",
            "forged",
            "unsafe output path",
            "unsafe lens path",
            "unsafe identity",
            "unsafe agent key",
            "symlink",
            "attestation",
            "fsck",
            "ca public key mismatch",
            "ca certificate key",
            "does not match keyfile",
            "prepared patch does not match",
            "prepared content differs",
            "missing audit boundary",
            "cannot identify audit entries",
            "cannot replay",
            "pack",
            "finality",
            "digest mismatch",
            "checksum",
            "integrity",
            "torn",
        ],
    ) && !auth_status
        && !contains_any(
            &lower,
            &["no active superposition", "approval", "revoked", "expired"],
        )
    {
        return WorkspaceErrorCode::IntegrityError;
    }

    if contains_any(
        &lower,
        &[
            "byte budget",
            "max_bytes",
            "max_blob_bytes",
            "oversized",
            "quota",
            "no space left",
            "disk full",
            "out of leaves",
            "no leaves remaining",
            "leaves exhausted",
            "too many open files",
            "lock busy",
            "wouldblock",
            "resource limit",
            "memory limit",
            "exceeds maximum",
            "exceeded",
        ],
    ) {
        return WorkspaceErrorCode::ResourceLimit;
    }

    if contains_any(
        &lower,
        &[
            "stale plan",
            "plan digest",
            "plan mismatch",
            "expectedrevision",
            "expected revision",
            "revision mismatch",
            "stale",
            "the conflict changed",
            "workspace advanced during sync",
            "changed since",
            "predates excision",
            "concurrent frontier updates",
        ],
    ) {
        return if lower.contains("plan") {
            WorkspaceErrorCode::StalePlan
        } else {
            WorkspaceErrorCode::StaleState
        };
    }

    if auth_status
        || contains_any(
            &lower,
            &[
                "unauthorized",
                "forbidden",
                "permission denied",
                "security_rejected",
                "security policy rejected",
                "certificate rejected",
                "lacks local lens landing capability",
                "lacks read access",
                "lacks confidentiality scope",
                "lacks secret scope",
                "unknown actor",
                "information-flow violation",
                "approval_required",
                "requires approval",
                "requires independent approval",
                "cannot self-approve",
                "cannot excise self",
                "revoked",
                "expired",
                "unsafe identity permissions",
                "protected content",
                "authentication required",
                "not allowed",
                "missing capability",
                "capability denied",
                "access denied",
                "cannot delete protected track",
                "protected track",
                "refusing self-referential trust-root",
                "refusing to register a private",
                "belongs to",
                "outside allowed",
                "scope violation",
                "device authorization denied",
            ],
        )
    {
        return WorkspaceErrorCode::PermissionDenied;
    }

    if contains_any(
        &lower,
        &[
            "daemon startup failed",
            "timed out waiting for daemon",
            "daemon shutdown timed out",
            "daemon already running",
            "daemon unavailable",
            "daemon shutting down",
            "daemon is shutting down",
            "daemon is starting up",
            "is unavailable or transitioning",
            "read active daemon.json",
            "invalid local daemon",
            "invalid daemon.json",
            "connection refused",
            "connection reset",
            "broken pipe",
            "timed out",
            "timeout",
            "sse connect failed",
            "sse read error",
            "sse stream ended",
            "oidc discovery failed",
            "oidc request failed",
            "ca issue request failed",
            "authentication request failed (http 5",
            "http 500",
            "http 502",
            "http 503",
            "http 504",
            "service unavailable",
            "runner verification unavailable",
            "dns",
            "failed to connect",
            "unreachable",
            "network",
        ],
    ) {
        return WorkspaceErrorCode::ServiceUnavailable;
    }

    if contains_any(
        &lower,
        &[
            "superposition",
            "causal conflict",
            "structural conflict",
            "unlanded edit",
            "overlapping changes",
            "already initialized",
            "already exists",
            "already contains an active ket lens",
            "resolve pending patches",
            "break an assumption",
            "cannot revert",
            "choose a new output directory",
            "file exists",
            "conflicting key already exists",
            "conflict",
        ],
    ) {
        return WorkspaceErrorCode::Conflict;
    }

    if contains_any(
        &lower,
        &[
            "verification failed",
            "failed verification",
            "witness",
            "type error",
            "typecheck",
            "checks_failed",
            "offline scan failed",
            "derived",
            "resolution rejected",
            "legacy tentative",
            "behavioral probe",
            "verification cancelled",
        ],
    ) {
        return WorkspaceErrorCode::VerificationFailed;
    }

    if contains_any(
        &lower,
        &[
            "no .ket workspace",
            "no ket workspace",
            "not initialized",
            "run 'ket init'",
            "run ket init",
            "no .ket-lens",
            "no .ket workspace bound",
            "required plugin",
            "plugins available",
            "review ket.plugins",
            "missing identity or session",
            "no refresh token",
            "set visual or editor",
            "no such file or directory",
            "cannot find",
            "not found",
            "does not exist",
            "unknown frontier",
            "unknown patch",
            "unknown goal",
            "unknown remote",
            "unknown track",
            "no patches by",
            "missing preimage",
            "missing <script>",
            "deps_changed",
            "no adapter",
            "unsupported language",
            "set ket_home",
            "cannot locate",
        ],
    ) {
        return WorkspaceErrorCode::MissingDependency;
    }

    if contains_any(
        &lower,
        &[
            "invalid",
            "expected ",
            "cannot be used with",
            "requires ",
            "supply --",
            "provide --",
            "specify ",
            "duplicate --",
            "ambiguous",
            "use --",
            "refusing to close",
            "refusing to spawn",
            "refusing to remove",
            "not a ket lens directory",
            "cannot --revoke",
            "resolution cancelled",
        ],
    ) {
        return WorkspaceErrorCode::InvalidInvocation;
    }

    WorkspaceErrorCode::General
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_and_categories_roundtrip_and_match_contract() {
        let cases = [
            (
                WorkspaceErrorCode::General,
                "E_GENERAL",
                WorkspaceErrorCategory::GeneralError,
                "general_error",
                1,
            ),
            (
                WorkspaceErrorCode::InvalidInvocation,
                "E_INVALID_INVOCATION",
                WorkspaceErrorCategory::InvalidInvocation,
                "invalid_invocation",
                2,
            ),
            (
                WorkspaceErrorCode::InteractiveRequired,
                "E_INTERACTIVE_REQUIRED",
                WorkspaceErrorCategory::InvalidInvocation,
                "invalid_invocation",
                2,
            ),
            (
                WorkspaceErrorCode::ConfirmationRequired,
                "E_CONFIRMATION_REQUIRED",
                WorkspaceErrorCategory::InvalidInvocation,
                "invalid_invocation",
                2,
            ),
            (
                WorkspaceErrorCode::VerificationFailed,
                "E_VERIFICATION_FAILED",
                WorkspaceErrorCategory::VerificationFailed,
                "verification_failed",
                3,
            ),
            (
                WorkspaceErrorCode::Conflict,
                "E_CONFLICT",
                WorkspaceErrorCategory::Conflict,
                "conflict",
                4,
            ),
            (
                WorkspaceErrorCode::StaleState,
                "E_STALE_STATE",
                WorkspaceErrorCategory::StaleState,
                "stale_state",
                5,
            ),
            (
                WorkspaceErrorCode::StalePlan,
                "E_STALE_PLAN",
                WorkspaceErrorCategory::StaleState,
                "stale_state",
                5,
            ),
            (
                WorkspaceErrorCode::PermissionDenied,
                "E_PERMISSION_DENIED",
                WorkspaceErrorCategory::PermissionDenied,
                "permission_denied",
                6,
            ),
            (
                WorkspaceErrorCode::ServiceUnavailable,
                "E_SERVICE_UNAVAILABLE",
                WorkspaceErrorCategory::ServiceUnavailable,
                "service_unavailable",
                7,
            ),
            (
                WorkspaceErrorCode::MissingDependency,
                "E_MISSING_DEPENDENCY",
                WorkspaceErrorCategory::MissingDependency,
                "missing_dependency",
                8,
            ),
            (
                WorkspaceErrorCode::IntegrityError,
                "E_INTEGRITY_ERROR",
                WorkspaceErrorCategory::IntegrityError,
                "integrity_error",
                9,
            ),
            (
                WorkspaceErrorCode::ResourceLimit,
                "E_RESOURCE_LIMIT",
                WorkspaceErrorCategory::ResourceLimit,
                "resource_limit",
                10,
            ),
        ];

        for (code, code_str, category, cat_str, exit_code) in cases {
            assert_eq!(code.as_str(), code_str);
            assert_eq!(WorkspaceErrorCode::from_code_str(code_str), Some(code));
            assert_eq!(code.category(), category);
            assert_eq!(category.as_str(), cat_str);
            assert_eq!(
                WorkspaceErrorCategory::from_category_str(cat_str),
                Some(category)
            );
            assert_eq!(code.exit_code(), exit_code);
            assert_eq!(category.exit_code(), exit_code);

            let err = WorkspaceError::new(code, "example failure")
                .with_next_step("ket doctor")
                .with_details(json!({"key": "value"}));
            let serialized = serde_json::to_value(&err).unwrap();
            assert_eq!(serialized["code"], code_str);
            assert_eq!(serialized["category"], cat_str);
            assert_eq!(serialized["exitCode"], exit_code);
            assert_eq!(serialized["message"], "example failure");
            let roundtripped: WorkspaceError = serde_json::from_value(serialized).unwrap();
            assert_eq!(roundtripped, err);
        }
    }

    #[test]
    fn ipc_header_and_json_rpc_roundtrip_preserve_typed_errors() {
        let original = WorkspaceError::permission_denied("plain denial without keywords")
            .with_next_step("Inspect policy")
            .with_details(json!({"scope": "prod"}));

        let encoded = original.encode_header_payload().unwrap();
        let decoded = WorkspaceError::decode_header_payload(&encoded).unwrap();
        assert_eq!(decoded, original);

        let rpc_err = original.to_json_rpc_error(-32000);
        assert_eq!(rpc_err["code"], -32000);
        assert_eq!(rpc_err["message"], "plain denial without keywords");
        let from_rpc = WorkspaceError::from_json_rpc_error(&rpc_err).unwrap();
        assert_eq!(from_rpc, original);

        let legacy_rpc = json!({"code": -32000, "message": "plain legacy failure"});
        assert!(WorkspaceError::from_json_rpc_error(&legacy_rpc).is_none());
    }

    #[test]
    fn ipc_result_envelope_accepts_legacy_and_typed_payloads() {
        let legacy: IpcResultEnvelope<String> =
            serde_json::from_value(json!({"Err": "plain legacy error"})).unwrap();
        let header_err = WorkspaceError::integrity_error("plain legacy error");
        let mapped = legacy
            .unwrap_err()
            .into_workspace_error(Some(header_err.clone()), Some(header_err.code));
        assert_eq!(mapped, header_err);

        let typed_json = json!({
            "Err": WorkspaceError::resource_limit("quota hit")
        });
        let typed: IpcResultEnvelope<String> = serde_json::from_value(typed_json).unwrap();
        let mapped_typed = typed.unwrap_err().into_workspace_error(None, None);
        assert_eq!(mapped_typed.code, WorkspaceErrorCode::ResourceLimit);
        assert_eq!(mapped_typed.message, "quota hit");
    }

    #[test]
    fn typed_domain_mappers_avoid_string_matching() {
        let auth = WorkspaceError::from_auth_decision(
            &AuthDecision::DeniedOutOfScope {
                node_id: "fn_secret".into(),
            },
            "neutral message",
        )
        .unwrap();
        assert_eq!(auth.code, WorkspaceErrorCode::PermissionDenied);

        let cert =
            WorkspaceError::from_cert_decision(&CertDecision::DeniedInvalidSignature, "neutral")
                .unwrap();
        assert_eq!(cert.code, WorkspaceErrorCode::PermissionDenied);

        let mat = WorkspaceError::from_materialization_error(&MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "materialize",
            "neutral",
        ));
        assert_eq!(mat.code, WorkspaceErrorCode::IntegrityError);

        let suite = WorkspaceError::from_suite_report_error(&SuiteReportError::TimedOut(
            "neutral".into(),
        ));
        assert_eq!(suite.code, WorkspaceErrorCode::VerificationFailed);

        let tool_reject = WorkspaceError::from_tool_payload(&json!({
            "ok": false,
            "status": "security_rejected",
            "errorCode": "E_PERMISSION_DENIED",
            "reason": "neutral reason"
        }))
        .unwrap();
        assert_eq!(tool_reject.code, WorkspaceErrorCode::PermissionDenied);

        assert_eq!(
            LensLandStatus::Contention.error_code(),
            Some(WorkspaceErrorCode::StaleState)
        );
        assert_eq!(
            LensLandStatus::DepsChanged.error_code(),
            Some(WorkspaceErrorCode::MissingDependency)
        );
    }

    #[test]
    fn daemon_ports_45401_and_40312_are_not_misclassified_as_auth_errors() {
        for port in [45401, 40312] {
            let msg = format!(
                "Active workspace daemon at http://127.0.0.1:{port} is unavailable or transitioning"
            );
            assert_eq!(
                classify_legacy_message(&msg),
                WorkspaceErrorCode::ServiceUnavailable,
                "port {port} must not match HTTP 401/403"
            );
        }
        for status in [401, 403] {
            let msg = format!("Daemon unavailable (HTTP {status})");
            assert_eq!(
                classify_legacy_message(&msg),
                WorkspaceErrorCode::PermissionDenied
            );
        }
    }
}
