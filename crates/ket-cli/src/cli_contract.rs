//! Standardized non-interactive CLI contract: output modes, stable error identifiers,
//! deterministic exit categories, redaction, pipe decoration suppression, and
//! plan-bound authorization digests for destructive operations.

use ket_core::RedactionRegistry;
use ket_workspace::{
    classify_legacy_message, WorkspaceError, WorkspaceErrorCategory, WorkspaceErrorCode,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, IsTerminal, Write as _};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

/// Schema version for structured CLI error envelopes and plan previews.
pub(crate) const CLI_CONTRACT_SCHEMA_VERSION: u32 = 1;

const SENSITIVE_ENV_VARS: &[&str] = &[
    "KET_SERVER_ADMIN_TOKEN",
    "KET_REMOTE_TOKEN",
    "KET_OIDC_TOKEN",
    "KET_DAEMON_TOKEN",
    "KET_WEBHOOK_SECRET",
];

/// Output presentation mode selected via global CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OutputMode {
    #[default]
    Human,
    Quiet,
    Json,
    Jsonl,
}

static ACTIVE_OUTPUT_MODE: AtomicU8 = AtomicU8::new(0);
static ACTIVE_COLOR_PREF: AtomicU8 = AtomicU8::new(0);
static ACTIVE_VERBOSITY: AtomicU8 = AtomicU8::new(1);
static ACTIVE_DIAG_VERBOSITY: AtomicU8 = AtomicU8::new(0);
static ACTIVE_DIAG_EXPLAIN: AtomicBool = AtomicBool::new(false);
static DIAGNOSTIC_EMITTED: AtomicBool = AtomicBool::new(false);
static EXPLICIT_JSON_FLAG: AtomicBool = AtomicBool::new(false);
static CLI_CANCELLED: AtomicBool = AtomicBool::new(false);
static CANCEL_HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install the process-wide SIGINT/SIGTERM cancellation handler once per process.
pub(crate) fn install_cancel_handler() {
    if CANCEL_HANDLER_INSTALLED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let _ = ctrlc::set_handler(|| {
        CLI_CANCELLED.store(true, Ordering::SeqCst);
        ket_lang::request_cancel();
        ket_daemon::user_service::notify_all_services_cancelled();
    });
}

/// Returns `true` when this CLI process received a cancellation signal (SIGINT/SIGTERM).
pub(crate) fn is_cancelled() -> bool {
    CLI_CANCELLED.load(Ordering::SeqCst) || ket_lang::is_cancelled()
}

static RUNTIME_SECRETS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

/// Register a runtime secret (such as a CLI `--token`, `--token-file` value, or `--token-value`)
/// so all subsequent CLI error diagnostics redact it automatically.
pub(crate) fn register_runtime_secret(secret: &str) {
    let trimmed = secret.trim();
    if trimmed.len() < 4 {
        return;
    }
    let store = RUNTIME_SECRETS.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !guard.iter().any(|existing| existing == trimmed) {
        guard.push(trimmed.to_owned());
    }
}

/// Configured terminal color preference resolved from `output.color` and `NO_COLOR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ColorPreference {
    #[default]
    Auto,
    Always,
    Never,
}

impl ColorPreference {
    pub(crate) fn from_config_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "always" => Self::Always,
            "never" => Self::Never,
            _ => Self::Auto,
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Always => 1,
            Self::Never => 2,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Always,
            2 => Self::Never,
            _ => Self::Auto,
        }
    }
}

/// Configured human output verbosity resolved from `output.verbosity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OutputVerbosity {
    Compact,
    #[default]
    Normal,
    Verbose,
}

impl OutputVerbosity {
    pub(crate) fn from_config_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" => Self::Compact,
            "verbose" => Self::Verbose,
            _ => Self::Normal,
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Compact => 0,
            Self::Normal => 1,
            Self::Verbose => 2,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Compact,
            2 => Self::Verbose,
            _ => Self::Normal,
        }
    }
}

impl OutputMode {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Human => 0,
            Self::Quiet => 1,
            Self::Json => 2,
            Self::Jsonl => 3,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Quiet,
            2 => Self::Json,
            3 => Self::Jsonl,
            _ => Self::Human,
        }
    }
}

/// Set the active process-wide CLI output mode for the current invocation.
pub(crate) fn set_output_mode(mode: OutputMode) {
    ACTIVE_OUTPUT_MODE.store(mode.to_u8(), Ordering::SeqCst);
}

/// Record whether `--json` was explicitly passed on the command line.
pub(crate) fn set_explicit_json_flag(explicit: bool) {
    EXPLICIT_JSON_FLAG.store(explicit, Ordering::SeqCst);
}

/// Returns `true` when `--json` was explicitly passed as a CLI flag.
pub(crate) fn is_explicit_json() -> bool {
    EXPLICIT_JSON_FLAG.load(Ordering::SeqCst)
}

/// Set the active terminal color preference resolved from configuration.
pub(crate) fn set_color_preference(pref: ColorPreference) {
    ACTIVE_COLOR_PREF.store(pref.to_u8(), Ordering::SeqCst);
}

/// Return the active terminal color preference.
pub(crate) fn color_preference() -> ColorPreference {
    ColorPreference::from_u8(ACTIVE_COLOR_PREF.load(Ordering::SeqCst))
}

/// Set the active human verbosity resolved from configuration.
pub(crate) fn set_output_verbosity(verbosity: OutputVerbosity) {
    ACTIVE_VERBOSITY.store(verbosity.to_u8(), Ordering::SeqCst);
}

/// Return the active human output verbosity.
#[allow(dead_code)]
pub(crate) fn output_verbosity() -> OutputVerbosity {
    OutputVerbosity::from_u8(ACTIVE_VERBOSITY.load(Ordering::SeqCst))
}

/// Set the active process-wide opt-in diagnostic/explain options (`-v`, `-vv`, `--explain`).
pub(crate) fn set_diagnostic_options(opts: ket_core::DiagnosticOptions) {
    ACTIVE_DIAG_VERBOSITY.store(opts.verbosity, Ordering::SeqCst);
    ACTIVE_DIAG_EXPLAIN.store(opts.explain, Ordering::SeqCst);
    DIAGNOSTIC_EMITTED.store(false, Ordering::SeqCst);
}

/// Return the active process-wide opt-in diagnostic/explain options.
pub(crate) fn diagnostic_options() -> ket_core::DiagnosticOptions {
    ket_core::DiagnosticOptions::new(
        ACTIVE_DIAG_VERBOSITY.load(Ordering::SeqCst),
        ACTIVE_DIAG_EXPLAIN.load(Ordering::SeqCst),
    )
}

/// Mark that the active command already rendered command-specific diagnostics/explanation.
pub(crate) fn mark_diagnostic_emitted() {
    DIAGNOSTIC_EMITTED.store(true, Ordering::SeqCst);
}

/// Returns `true` when the active command already rendered its diagnostics/explanation.
pub(crate) fn was_diagnostic_emitted() -> bool {
    DIAGNOSTIC_EMITTED.load(Ordering::SeqCst)
}

/// Return the active CLI output mode.
pub(crate) fn output_mode() -> OutputMode {
    OutputMode::from_u8(ACTIVE_OUTPUT_MODE.load(Ordering::SeqCst))
}

/// Returns `true` when `--json` is active.
pub(crate) fn is_json() -> bool {
    output_mode() == OutputMode::Json
}

/// Returns `true` when `--jsonl` is active.
pub(crate) fn is_jsonl() -> bool {
    output_mode() == OutputMode::Jsonl
}

/// Returns `true` when `--quiet` (`-q`) is active.
pub(crate) fn is_quiet() -> bool {
    output_mode() == OutputMode::Quiet
}

/// Returns `true` when terminal decorations (colors, interactive tables) are permitted on stdout.
pub(crate) fn stdout_decorations_enabled() -> bool {
    if output_mode() != OutputMode::Human || !io::stdout().is_terminal() {
        return false;
    }
    match color_preference() {
        ColorPreference::Never => false,
        ColorPreference::Always => true,
        ColorPreference::Auto => !decorations_disabled_by_env(),
    }
}

/// Returns `true` when terminal decorations are permitted on stderr.
pub(crate) fn stderr_decorations_enabled() -> bool {
    if output_mode() != OutputMode::Human || !io::stderr().is_terminal() {
        return false;
    }
    match color_preference() {
        ColorPreference::Never => false,
        ColorPreference::Always => true,
        ColorPreference::Auto => !decorations_disabled_by_env(),
    }
}

fn decorations_disabled_by_env() -> bool {
    std::env::var_os("NO_COLOR").is_some()
        || std::env::var("CLICOLOR").ok().as_deref() == Some("0")
        || std::env::var("TERM").is_ok_and(|t| t.eq_ignore_ascii_case("dumb"))
}

/// Stable semantic exit categories and process exit codes (`0..=10`, `130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExitCategory {
    Success,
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
    Cancelled,
}

impl ExitCategory {
    /// Stable process exit code for this category.
    pub(crate) const fn exit_code(self) -> i32 {
        match self {
            Self::Success => 0,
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
            Self::Cancelled => 130,
        }
    }

    /// Machine-readable `snake_case` category identifier.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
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
            Self::Cancelled => "cancelled",
        }
    }
}

impl From<WorkspaceErrorCategory> for ExitCategory {
    fn from(category: WorkspaceErrorCategory) -> Self {
        match category {
            WorkspaceErrorCategory::GeneralError => Self::GeneralError,
            WorkspaceErrorCategory::InvalidInvocation => Self::InvalidInvocation,
            WorkspaceErrorCategory::VerificationFailed => Self::VerificationFailed,
            WorkspaceErrorCategory::Conflict => Self::Conflict,
            WorkspaceErrorCategory::StaleState => Self::StaleState,
            WorkspaceErrorCategory::PermissionDenied => Self::PermissionDenied,
            WorkspaceErrorCategory::ServiceUnavailable => Self::ServiceUnavailable,
            WorkspaceErrorCategory::MissingDependency => Self::MissingDependency,
            WorkspaceErrorCategory::IntegrityError => Self::IntegrityError,
            WorkspaceErrorCategory::ResourceLimit => Self::ResourceLimit,
        }
    }
}

/// Stable machine-readable CLI error identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) enum ErrorCode {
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
    #[serde(rename = "E_CANCELLED")]
    Cancelled,
}

impl ErrorCode {
    /// Canonical uppercase error identifier string.
    pub(crate) const fn as_str(self) -> &'static str {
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
            Self::Cancelled => "E_CANCELLED",
        }
    }

    /// Exit category bound to this stable error identifier.
    pub(crate) const fn category(self) -> ExitCategory {
        match self {
            Self::General => ExitCategory::GeneralError,
            Self::InvalidInvocation | Self::InteractiveRequired | Self::ConfirmationRequired => {
                ExitCategory::InvalidInvocation
            }
            Self::VerificationFailed => ExitCategory::VerificationFailed,
            Self::Conflict => ExitCategory::Conflict,
            Self::StaleState | Self::StalePlan => ExitCategory::StaleState,
            Self::PermissionDenied => ExitCategory::PermissionDenied,
            Self::ServiceUnavailable => ExitCategory::ServiceUnavailable,
            Self::MissingDependency => ExitCategory::MissingDependency,
            Self::IntegrityError => ExitCategory::IntegrityError,
            Self::ResourceLimit => ExitCategory::ResourceLimit,
            Self::Cancelled => ExitCategory::Cancelled,
        }
    }

    /// Exit code bound to this stable error identifier.
    pub(crate) const fn exit_code(self) -> i32 {
        self.category().exit_code()
    }
}

impl From<WorkspaceErrorCode> for ErrorCode {
    fn from(code: WorkspaceErrorCode) -> Self {
        match code {
            WorkspaceErrorCode::General => Self::General,
            WorkspaceErrorCode::InvalidInvocation => Self::InvalidInvocation,
            WorkspaceErrorCode::InteractiveRequired => Self::InteractiveRequired,
            WorkspaceErrorCode::ConfirmationRequired => Self::ConfirmationRequired,
            WorkspaceErrorCode::VerificationFailed => Self::VerificationFailed,
            WorkspaceErrorCode::Conflict => Self::Conflict,
            WorkspaceErrorCode::StaleState => Self::StaleState,
            WorkspaceErrorCode::StalePlan => Self::StalePlan,
            WorkspaceErrorCode::PermissionDenied => Self::PermissionDenied,
            WorkspaceErrorCode::ServiceUnavailable => Self::ServiceUnavailable,
            WorkspaceErrorCode::MissingDependency => Self::MissingDependency,
            WorkspaceErrorCode::IntegrityError => Self::IntegrityError,
            WorkspaceErrorCode::ResourceLimit => Self::ResourceLimit,
        }
    }
}

impl TryFrom<ErrorCode> for WorkspaceErrorCode {
    type Error = ErrorCode;

    fn try_from(code: ErrorCode) -> Result<Self, Self::Error> {
        Ok(match code {
            ErrorCode::Cancelled => return Err(code),
            ErrorCode::General => Self::General,
            ErrorCode::InvalidInvocation => Self::InvalidInvocation,
            ErrorCode::InteractiveRequired => Self::InteractiveRequired,
            ErrorCode::ConfirmationRequired => Self::ConfirmationRequired,
            ErrorCode::VerificationFailed => Self::VerificationFailed,
            ErrorCode::Conflict => Self::Conflict,
            ErrorCode::StaleState => Self::StaleState,
            ErrorCode::StalePlan => Self::StalePlan,
            ErrorCode::PermissionDenied => Self::PermissionDenied,
            ErrorCode::ServiceUnavailable => Self::ServiceUnavailable,
            ErrorCode::MissingDependency => Self::MissingDependency,
            ErrorCode::IntegrityError => Self::IntegrityError,
            ErrorCode::ResourceLimit => Self::ResourceLimit,
        })
    }
}

/// Structured CLI failure carrying a stable error code, exit category, redacted message,
/// actionable next steps, and optional structured payload details.
#[derive(Debug, Clone)]
pub(crate) struct CliError {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
    pub(crate) next_steps: Vec<String>,
    pub(crate) details: Option<Value>,
    pub(crate) already_emitted_stdout: bool,
    pub(crate) explanation: Option<Box<ket_core::DecisionExplanation>>,
    pub(crate) diagnostics: Option<Box<ket_core::VerboseDiagnostics>>,
}

impl CliError {
    /// Construct a new structured CLI error.
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            next_steps: Vec::new(),
            details: None,
            already_emitted_stdout: false,
            explanation: None,
            diagnostics: None,
        }
    }

    /// Attach a structured decision explanation to this CLI error (`--explain`).
    pub(crate) fn with_explanation(mut self, explanation: ket_core::DecisionExplanation) -> Self {
        self.explanation = Some(Box::new(explanation));
        self
    }

    /// Attach structured verbose diagnostics to this CLI error (`-v` / `-vv`).
    pub(crate) fn with_diagnostics(mut self, diagnostics: ket_core::VerboseDiagnostics) -> Self {
        self.diagnostics = Some(Box::new(diagnostics));
        self
    }

    /// Attach an actionable next step to this error.
    pub(crate) fn with_next_step(mut self, step: impl Into<String>) -> Self {
        let step = step.into();
        if !step.trim().is_empty() && !self.next_steps.iter().any(|existing| existing == &step) {
            self.next_steps.push(step);
        }
        self
    }

    /// Attach structured details (for `--json` / `--jsonl` error envelopes).
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Mark that a typed JSON domain failure report has already been emitted to stdout.
    pub(crate) const fn mark_stdout_emitted(mut self) -> Self {
        self.already_emitted_stdout = true;
        self
    }

    pub(crate) fn invalid_invocation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInvocation, message)
    }

    pub(crate) fn interactive_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InteractiveRequired, message)
    }

    pub(crate) fn confirmation_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ConfirmationRequired, message)
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }

    pub(crate) fn stale_plan(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StalePlan, message)
    }

    pub(crate) fn missing_dependency(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::MissingDependency, message)
    }

    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Cancelled, message)
    }

    pub(crate) fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, message)
    }

    pub(crate) fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ServiceUnavailable, message)
    }

    pub(crate) fn resource_limit(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceLimit, message)
    }

    /// Process exit code for this error.
    pub(crate) const fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    /// Map a transport-independent [`WorkspaceError`] directly into a [`CliError`]
    /// without inspecting error message wording.
    pub(crate) fn from_workspace_error(err: WorkspaceError) -> Self {
        let code = ErrorCode::from(err.code);
        let mut cli_err = Self::new(code, err.message);
        for step in err.next_steps {
            cli_err = cli_err.with_next_step(step);
        }
        if let Some(details) = err.details {
            cli_err = cli_err.with_details(details);
        }
        if cli_err.next_steps.is_empty() {
            for step in default_next_steps(code, &cli_err.message) {
                cli_err = cli_err.with_next_step(step);
            }
        }
        cli_err
    }

    /// Classify an unstructured `String` error from lower layers into a stable [`CliError`]
    /// with contextual next steps.
    pub(crate) fn from_message(message: String) -> Self {
        if let Some(typed) = decode_tagged_error(&message) {
            return typed;
        }
        let code = classify_message(&message);
        let mut err = Self::new(code, message);
        for step in default_next_steps(code, &err.message) {
            err = err.with_next_step(step);
        }
        err
    }

    /// Encode this structured error inside a `String` so existing `Result<_, String>` functions
    /// can propagate exact error codes, next steps, and details without breaking signatures.
    pub(crate) fn into_tagged_string(self) -> String {
        let payload = json!({
            "code": self.code.as_str(),
            "message": self.message,
            "nextSteps": self.next_steps,
            "details": self.details,
            "alreadyEmittedStdout": self.already_emitted_stdout,
            "explanation": self.explanation,
            "diagnostics": self.diagnostics,
        });
        format!("{TAGGED_ERROR_PREFIX}{payload}")
    }

    /// Render a redacted JSON error envelope for `--json` mode.
    pub(crate) fn to_json_envelope(&self) -> Value {
        let reg = build_cli_redaction_registry();
        let mut error_obj = json!({
            "code": self.code.as_str(),
            "category": self.code.category().as_str(),
            "exitCode": self.exit_code(),
            "message": redact_with_registry(&reg, &self.message),
            "nextSteps": self
                .next_steps
                .iter()
                .map(|s| redact_with_registry(&reg, s))
                .collect::<Vec<_>>(),
        });
        if let Some(ref details) = self.details {
            let mut redacted = details.clone();
            redact_json_with_registry(&reg, &mut redacted);
            error_obj["details"] = redacted;
        }
        let mut env = json!({
            "ok": false,
            "schemaVersion": CLI_CONTRACT_SCHEMA_VERSION,
            "error": error_obj,
        });
        if let Some(ref exp) = self.explanation {
            let mut clean = (**exp).clone();
            clean.redact(&reg);
            if let Ok(mut v) = serde_json::to_value(clean) {
                redact_json_with_registry(&reg, &mut v);
                env["explanation"] = v;
            }
        }
        if let Some(ref diag) = self.diagnostics {
            let mut clean = (**diag).clone();
            clean.redact(&reg);
            if let Ok(mut v) = serde_json::to_value(clean) {
                redact_json_with_registry(&reg, &mut v);
                env["diagnostics"] = v;
            }
        }
        env
    }

    /// Render a redacted single-line JSONL error event for `--jsonl` mode.
    pub(crate) fn to_jsonl_event(&self) -> Value {
        let mut env = self.to_json_envelope();
        if let Some(obj) = env.as_object_mut() {
            obj.insert("type".into(), json!("error"));
        }
        env
    }

    /// Emit this error to stderr according to the active [`OutputMode`].
    pub(crate) fn emit_stderr(&self) {
        if self.already_emitted_stdout {
            return;
        }
        let mode = output_mode();
        match mode {
            OutputMode::Json => {
                if let Ok(encoded) = serde_json::to_string_pretty(&self.to_json_envelope()) {
                    eprintln!("{encoded}");
                }
            }
            OutputMode::Jsonl => {
                if let Ok(encoded) = serde_json::to_string(&self.to_jsonl_event()) {
                    eprintln!("{encoded}");
                }
            }
            OutputMode::Quiet => {
                let msg = redact_cli_text(&self.message);
                eprintln!("ket error [{}]: {msg}", self.code.as_str());
                if let Some(ref exp) = self.explanation {
                    emit_human_explanation(exp, true);
                }
            }
            OutputMode::Human => {
                let reg = build_cli_redaction_registry();
                let msg = redact_with_registry(&reg, &self.message);
                eprintln!("ket error [{}]: {msg}", self.code.as_str());
                for step in &self.next_steps {
                    eprintln!("  next: {}", redact_with_registry(&reg, step));
                }
                if let Some(ref exp) = self.explanation {
                    emit_human_explanation(exp, true);
                }
                if let Some(ref diag) = self.diagnostics {
                    emit_human_diagnostics(diag);
                }
            }
        }
    }
}

/// Convert a typed [`WorkspaceError`] into a tagged CLI error string preserving its exact
/// error code, next steps, and structured details.
pub(crate) fn map_workspace_err(err: WorkspaceError) -> String {
    CliError::from_workspace_error(err).into_tagged_string()
}

const TAGGED_ERROR_PREFIX: &str = "\x1eKET_CLI_ERROR:";

fn decode_tagged_error(raw: &str) -> Option<CliError> {
    let body = raw.strip_prefix(TAGGED_ERROR_PREFIX)?;
    let parsed: Value = serde_json::from_str(body).ok()?;
    let code = match parsed.get("code")?.as_str()? {
        "E_GENERAL" => ErrorCode::General,
        "E_INVALID_INVOCATION" => ErrorCode::InvalidInvocation,
        "E_INTERACTIVE_REQUIRED" => ErrorCode::InteractiveRequired,
        "E_CONFIRMATION_REQUIRED" => ErrorCode::ConfirmationRequired,
        "E_VERIFICATION_FAILED" => ErrorCode::VerificationFailed,
        "E_CONFLICT" => ErrorCode::Conflict,
        "E_STALE_STATE" => ErrorCode::StaleState,
        "E_STALE_PLAN" => ErrorCode::StalePlan,
        "E_PERMISSION_DENIED" => ErrorCode::PermissionDenied,
        "E_SERVICE_UNAVAILABLE" => ErrorCode::ServiceUnavailable,
        "E_MISSING_DEPENDENCY" => ErrorCode::MissingDependency,
        "E_INTEGRITY_ERROR" => ErrorCode::IntegrityError,
        "E_RESOURCE_LIMIT" => ErrorCode::ResourceLimit,
        "E_CANCELLED" => ErrorCode::Cancelled,
        _ => return None,
    };
    let message = parsed
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let next_steps = parsed
        .get("nextSteps")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let details = parsed.get("details").filter(|v| !v.is_null()).cloned();
    let already_emitted_stdout = parsed
        .get("alreadyEmittedStdout")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explanation = parsed
        .get("explanation")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let diagnostics = parsed
        .get("diagnostics")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    Some(CliError {
        code,
        message,
        next_steps,
        details,
        already_emitted_stdout,
        explanation,
        diagnostics,
    })
}

/// Print a redacted human decision explanation to `stdout` (success / `-q --explain`) or `stderr` (error).
pub(crate) fn emit_human_explanation(exp: &ket_core::DecisionExplanation, to_stderr: bool) {
    let reg = build_cli_redaction_registry();
    let mut clean = exp.clone();
    clean.redact(&reg);
    let rendered = redact_with_registry(&reg, &ket_core::format_explanation_human(&clean));
    if to_stderr {
        eprintln!("{rendered}");
    } else {
        println!("{rendered}");
    }
    mark_diagnostic_emitted();
}

/// Print redacted human verbose (`-v`) or deep (`-vv`) diagnostics strictly to `stderr`.
pub(crate) fn emit_human_diagnostics(diag: &ket_core::VerboseDiagnostics) {
    let reg = build_cli_redaction_registry();
    let mut clean = diag.clone();
    clean.redact(&reg);
    let rendered = redact_with_registry(&reg, &ket_core::format_diagnostics_human(&clean));
    eprintln!("{rendered}");
    mark_diagnostic_emitted();
}

/// Emit a redacted JSONL explanation record (`{"type":"explanation",...}`) to `stdout`.
pub(crate) fn emit_jsonl_explanation(exp: &ket_core::DecisionExplanation) -> Result<(), String> {
    let reg = build_cli_redaction_registry();
    let mut clean = exp.clone();
    clean.redact(&reg);
    let mut val = json!({
        "type": "explanation",
        "explanation": clean,
    });
    redact_json_with_registry(&reg, &mut val);
    mark_diagnostic_emitted();
    emit_jsonl_value(&val)
}

/// Emit a redacted JSONL diagnostic record (`{"type":"diagnostic",...}`) to `stdout`.
pub(crate) fn emit_jsonl_diagnostics(diag: &ket_core::VerboseDiagnostics) -> Result<(), String> {
    let reg = build_cli_redaction_registry();
    let mut clean = diag.clone();
    clean.redact(&reg);
    let mut val = json!({
        "type": "diagnostic",
        "level": clean.level.clone(),
        "diagnostics": clean,
    });
    redact_json_with_registry(&reg, &mut val);
    mark_diagnostic_emitted();
    emit_jsonl_value(&val)
}

/// Attach optional redacted `explanation` and `diagnostics` fields additively to a `--json` object.
pub(crate) fn attach_json_diagnostics_and_explanation(
    target: &mut Value,
    explanation: Option<&ket_core::DecisionExplanation>,
    diagnostics: Option<&ket_core::VerboseDiagnostics>,
) {
    let Some(obj) = target.as_object_mut() else {
        return;
    };
    let reg = build_cli_redaction_registry();
    if let Some(exp) = explanation {
        let mut clean = exp.clone();
        clean.redact(&reg);
        if let Ok(mut v) = serde_json::to_value(clean) {
            redact_json_with_registry(&reg, &mut v);
            obj.insert("explanation".to_owned(), v);
            mark_diagnostic_emitted();
        }
    }
    if let Some(diag) = diagnostics {
        let mut clean = diag.clone();
        clean.redact(&reg);
        if let Ok(mut v) = serde_json::to_value(clean) {
            redact_json_with_registry(&reg, &mut v);
            obj.insert("diagnostics".to_owned(), v);
            mark_diagnostic_emitted();
        }
    }
}

/// Build redacted `explanation` and `diagnostics` for `ket status` from its structured JSON snapshot.
pub(crate) fn build_status_explanation_and_diagnostics(
    payload: &Value,
    execution_mode: &str,
    elapsed_ms: f64,
    service_diag: Option<Value>,
) -> (
    Option<ket_core::DecisionExplanation>,
    Option<ket_core::VerboseDiagnostics>,
) {
    let opts = diagnostic_options();
    if opts.is_disabled() {
        return (None, None);
    }
    let reg = build_cli_redaction_registry();
    let frontier = payload["frontier"].as_str().unwrap_or("F0");
    let working_base = payload["workingBase"].as_str().unwrap_or("F0");
    let clean = payload["clean"].as_bool().unwrap_or(false);
    let files = payload["files"].as_array().map_or(&[][..], Vec::as_slice);
    let semantic_ops = payload["semanticOps"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let superpositions = payload["superpositions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let causal_conflicts = payload["causalConflicts"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let pending = payload["pendingPatches"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let drifted = payload["drift"]["drifted"].as_bool().unwrap_or(false);

    let explanation = opts.wants_explain().then(|| {
        let outcome = if !superpositions.is_empty() || !causal_conflicts.is_empty() {
            ket_core::DecisionOutcome::BlockedConflict
        } else if clean {
            ket_core::DecisionOutcome::NoOp
        } else {
            ket_core::DecisionOutcome::Ran
        };
        let summary = if !superpositions.is_empty() || !causal_conflicts.is_empty() {
            format!(
                "Workspace at {frontier} has {} active superposition(s) and {} causal conflict(s).",
                superpositions.len(),
                causal_conflicts.len()
            )
        } else if clean && !drifted {
            format!("Working tree is clean at Frontier {frontier} (working base {working_base}).")
        } else {
            format!(
                "Working tree has {} modified file(s), {} semantic op(s), {} pending patch(es) against Frontier {frontier} (base {working_base}, drifted={drifted}).",
                files.len(),
                semantic_ops.len(),
                pending.len()
            )
        };
        let mut exp = ket_core::DecisionExplanation::new("status", outcome, summary);
        for op in semantic_ops.iter().take(ket_core::MAX_EXPLAIN_CHANGED_NODES) {
            if let Some(nid) = op["nodeId"].as_str() {
                let sym = op["symbol"].as_str().unwrap_or(nid);
                let module = sym.split("::").next().unwrap_or_default().to_owned();
                exp.changed_nodes.push(ket_core::ExplainedNode {
                    node_id: nid.to_owned(),
                    symbol: sym.to_owned(),
                    module,
                    file_path: None,
                    change_kind: op["kind"].as_str().unwrap_or("modified").to_owned(),
                });
            }
        }
        for sup in superpositions.iter().take(ket_core::MAX_EXPLAIN_CONFLICTS) {
            exp.conflict_scope.push(ket_core::ConflictScopeItem {
                kind: "superposition".to_owned(),
                node_id: sup["nodeId"].as_str().map(str::to_owned),
                symbol: sup["symbol"].as_str().map(str::to_owned),
                file_path: sup["filePath"].as_str().map(str::to_owned),
                reason: sup["mergeReason"]
                    .as_str()
                    .unwrap_or("Active competing variants require resolution")
                    .to_owned(),
                caused_by_patches: sup["variants"]
                    .as_array()
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(|v| v["patchId"].as_str().map(str::to_owned))
                            .collect()
                    }),
                variant_count: sup["variants"].as_array().map(Vec::len),
                resolution_owner: sup
                    .pointer("/resolution/ownerActorId")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                escalated: sup
                    .pointer("/resolution/escalated")
                    .and_then(Value::as_bool),
                assumption_source: None,
            });
        }
        for cc in causal_conflicts.iter().take(ket_core::MAX_EXPLAIN_CONFLICTS) {
            exp.conflict_scope.push(ket_core::ConflictScopeItem {
                kind: "causal_conflict".to_owned(),
                node_id: cc["nodeId"].as_str().map(str::to_owned),
                symbol: cc["symbol"].as_str().map(str::to_owned),
                file_path: None,
                reason: cc["reason"].as_str().unwrap_or("Causal conflict").to_owned(),
                caused_by_patches: cc["causedByPatchIds"]
                    .as_array()
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    }),
                variant_count: None,
                resolution_owner: None,
                escalated: None,
                assumption_source: cc["source"].as_str().map(str::to_owned),
            });
        }
        if payload["remoteFreshness"].is_null() {
            exp.push_uncertainty(ket_core::DecisionUncertainty {
                code: "remote_freshness_unknown".to_owned(),
                scope: "remote".to_owned(),
                reason: "No remote freshness observation is cached for this workspace.".to_owned(),
                impact: "Remote divergence cannot be determined without contacting a configured remote.".to_owned(),
            });
        }
        if !superpositions.is_empty() {
            exp.push_remediation("Run `ket diff` to inspect variants and `ket resolve <target> --from-lens` or `--take <N>`.");
        } else if !files.is_empty() {
            exp.push_remediation("Run `ket check` to verify edits before `ket land -m \"<summary>\"`.");
        } else if drifted {
            exp.push_remediation("Run `ket sync` to update working files to the active Frontier.");
        }
        exp.redact(&reg);
        exp
    });

    let diagnostics = opts.wants_verbose().then(|| {
        let mut diag = ket_core::VerboseDiagnostics::new("status", opts, execution_mode);
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes.push(format!(
            "frontier={frontier} workingBase={working_base} filesChanged={} clean={clean}",
            files.len()
        ));
        if let Some(ref mut deep) = diag.deep {
            deep.workspace_state = Some(ket_core::WorkspaceDiagnosticsState {
                frontier: Some(frontier.to_owned()),
                working_base: Some(working_base.to_owned()),
                clean: Some(clean),
                candidate_merkle_root: None,
                target_track: None,
                actor_scope: None,
                restricted_scope_applied: false,
            });
            deep.service_diagnostics = service_diag;
            deep.redaction_applied = true;
        }
        diag.redact(&reg);
        diag
    });

    (explanation, diagnostics)
}

/// Build redacted `explanation` and `diagnostics` for `ket log` (`--json`, `--jsonl`, human).
pub(crate) fn build_log_explanation_and_diagnostics(
    entry_count: usize,
    genesis_nodes: usize,
    execution_mode: &str,
    elapsed_ms: f64,
) -> (
    Option<ket_core::DecisionExplanation>,
    Option<ket_core::VerboseDiagnostics>,
) {
    let opts = diagnostic_options();
    if opts.is_disabled() {
        return (None, None);
    }
    let reg = build_cli_redaction_registry();
    let explanation = opts.wants_explain().then(|| {
        let mut exp = ket_core::DecisionExplanation::new(
            "log",
            ket_core::DecisionOutcome::Verified,
            format!(
                "Verified SHA-512 hash chain and ML-DSA-87 signatures across {entry_count} audit log entry(ies) ({genesis_nodes} genesis node(s))."
            ),
        );
        exp.redact(&reg);
        exp
    });
    let diagnostics = opts.wants_verbose().then(|| {
        let mut diag = ket_core::VerboseDiagnostics::new("log", opts, execution_mode);
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes
            .push(format!("entries={entry_count} genesisNodes={genesis_nodes}"));
        diag.redact(&reg);
        diag
    });
    (explanation, diagnostics)
}

/// Build redacted `explanation` and `diagnostics` for `ket doctor` (`--json`, `--jsonl`, human).
pub(crate) fn build_doctor_explanation_and_diagnostics(
    warnings: usize,
    check_count: usize,
    elapsed_ms: f64,
) -> (
    Option<ket_core::DecisionExplanation>,
    Option<ket_core::VerboseDiagnostics>,
) {
    let opts = diagnostic_options();
    if opts.is_disabled() {
        return (None, None);
    }
    let reg = build_cli_redaction_registry();
    let explanation = opts.wants_explain().then(|| {
        let outcome = if warnings == 0 {
            ket_core::DecisionOutcome::Verified
        } else {
            ket_core::DecisionOutcome::Failed
        };
        let mut exp = ket_core::DecisionExplanation::new(
            "doctor",
            outcome,
            format!("Completed {check_count} environment and workspace health check(s) with {warnings} warning(s)."),
        );
        if warnings > 0 {
            exp.push_remediation("Inspect the WARN entries above to install missing tools or restore sandbox isolation.");
        }
        exp.redact(&reg);
        exp
    });
    let diagnostics = opts.wants_verbose().then(|| {
        let mut diag = ket_core::VerboseDiagnostics::new("doctor", opts, "standalone");
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes
            .push(format!("checks={check_count} warnings={warnings}"));
        diag.redact(&reg);
        diag
    });
    (explanation, diagnostics)
}

/// Populate fallback redacted `explanation` and `diagnostics` on a failing [`CliError`] when
/// `--explain` / `-v` / `-vv` was requested and the command did not already attach richer ones.
pub(crate) fn attach_fallback_error_diagnostics(
    err: &mut CliError,
    operation: &str,
    elapsed_ms: f64,
) {
    let opts = diagnostic_options();
    if opts.is_disabled() {
        return;
    }
    let reg = build_cli_redaction_registry();
    if opts.wants_explain() && err.explanation.is_none() {
        let outcome = match err.code {
            ErrorCode::VerificationFailed => ket_core::DecisionOutcome::BlockedVerification,
            ErrorCode::Conflict => ket_core::DecisionOutcome::BlockedConflict,
            ErrorCode::StaleState | ErrorCode::StalePlan => {
                ket_core::DecisionOutcome::BlockedStaleState
            }
            ErrorCode::PermissionDenied => ket_core::DecisionOutcome::BlockedPolicy,
            ErrorCode::ResourceLimit => ket_core::DecisionOutcome::BlockedResourceLimit,
            ErrorCode::MissingDependency => ket_core::DecisionOutcome::BlockedMissingDependency,
            _ => ket_core::DecisionOutcome::Failed,
        };
        let mut exp = ket_core::DecisionExplanation::new(
            operation,
            outcome,
            format!(
                "Operation '{operation}' failed with {} ({}): {}",
                err.code.as_str(),
                err.code.category().as_str(),
                redact_with_registry(&reg, &err.message)
            ),
        );
        for step in &err.next_steps {
            exp.push_remediation(step.clone());
        }
        if err.code == ErrorCode::General || err.code == ErrorCode::ServiceUnavailable {
            exp.push_uncertainty(ket_core::DecisionUncertainty {
                code: "external_or_unclassified_failure".to_owned(),
                scope: operation.to_owned(),
                reason: "The failure occurred outside semantic graph verification or in an external/service dependency.".to_owned(),
                impact: "Inspect the error message and `-vv` diagnostics rather than assuming a semantic conflict.".to_owned(),
            });
        }
        exp.redact(&reg);
        err.explanation = Some(Box::new(exp));
    }
    if opts.wants_verbose() && err.diagnostics.is_none() {
        let mut diag = ket_core::VerboseDiagnostics::new(operation, opts, "cli");
        diag.timings.total_ms = elapsed_ms;
        diag.backend_notes.push(format!(
            "errorCode={} category={} exitCode={}",
            err.code.as_str(),
            err.code.category().as_str(),
            err.exit_code()
        ));
        diag.redact(&reg);
        err.diagnostics = Some(Box::new(diag));
    }
}

/// Emit fallback execution diagnostics/explanation for commands that did not already emit
/// command-specific diagnostics, strictly respecting `--json` single-document stdout rules.
pub(crate) fn emit_fallback_success_diagnostics(operation: &str, elapsed_ms: f64) {
    let opts = diagnostic_options();
    if opts.is_disabled() || was_diagnostic_emitted() {
        return;
    }
    let mode = output_mode();
    if mode == OutputMode::Json {
        return;
    }
    let reg = build_cli_redaction_registry();
    if opts.wants_explain() {
        let mut exp = ket_core::DecisionExplanation::new(
            operation,
            ket_core::DecisionOutcome::Ran,
            format!("Operation '{operation}' completed successfully."),
        );
        exp.push_uncertainty(ket_core::DecisionUncertainty {
            code: "command_level_provenance_only".to_owned(),
            scope: operation.to_owned(),
            reason: "This command does not perform semantic candidate reconciliation or witness selection.".to_owned(),
            impact: "Only top-level execution outcome is available.".to_owned(),
        });
        exp.redact(&reg);
        if mode == OutputMode::Jsonl {
            let _ = emit_jsonl_explanation(&exp);
        } else {
            emit_human_explanation(&exp, false);
        }
    }
    if opts.wants_verbose() {
        let mut diag = ket_core::VerboseDiagnostics::new(operation, opts, "cli");
        diag.timings.total_ms = elapsed_ms;
        diag.redact(&reg);
        if mode == OutputMode::Jsonl {
            let _ = emit_jsonl_diagnostics(&diag);
        } else if mode == OutputMode::Human {
            emit_human_diagnostics(&diag);
        }
    }
}

/// Build a [`RedactionRegistry`] populated with high-confidence secret patterns and any
/// sensitive Ket environment token values.
pub(crate) fn build_cli_redaction_registry() -> RedactionRegistry {
    let mut reg = RedactionRegistry::new();
    for var in SENSITIVE_ENV_VARS {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.len() >= 4 {
                reg.register_secret_str(trimmed);
            }
        }
    }
    if let Some(store) = RUNTIME_SECRETS.get() {
        let guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for secret in guard.iter() {
            reg.register_secret_str(secret);
        }
    }
    reg
}

/// Redact secret patterns, Bearer/URL tokens, and sensitive Ket environment tokens from CLI text.
pub(crate) fn redact_cli_text(text: &str) -> String {
    let reg = build_cli_redaction_registry();
    redact_with_registry(&reg, text)
}

fn redact_with_registry(reg: &RedactionRegistry, text: &str) -> String {
    let stage1 = reg.redact_text(text);
    redact_bearer_and_url_tokens(&stage1)
}

fn redact_json_with_registry(reg: &RedactionRegistry, value: &mut Value) {
    reg.redact_json_value(value);
    redact_bearer_in_json(value);
}

fn redact_bearer_in_json(value: &mut Value) {
    match value {
        Value::String(s) => *s = redact_bearer_and_url_tokens(s),
        Value::Array(items) => {
            for item in items {
                redact_bearer_in_json(item);
            }
        }
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                redact_bearer_in_json(&mut v);
                map.insert(redact_bearer_and_url_tokens(&k), v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn redact_bearer_and_url_tokens(input: &str) -> String {
    let mut out = replace_marker_value(input, "Bearer ", false, |b| {
        !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b')' | b']' | b'}')
    });
    out = replace_marker_value(&out, "bearer ", false, |b| {
        !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b')' | b']' | b'}')
    });
    out = replace_marker_value(&out, "#token=", false, |b| {
        !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b'&' | b')' | b']' | b'}')
    });
    out = replace_marker_value(&out, "ket_tok_", true, |b| {
        !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b')' | b']' | b'}')
    });
    out
}

fn replace_marker_value(
    input: &str,
    marker: &str,
    replace_marker: bool,
    value_pred: fn(u8) -> bool,
) -> String {
    if !input.contains(marker) {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find(marker) {
        let start = search_from + rel;
        let val_start = start + marker.len();
        let mut end = val_start;
        while end < bytes.len() && value_pred(bytes[end]) {
            end += 1;
        }
        if end > val_start && &input[val_start..end] != ket_core::REDACTED_SECRET_MARKER {
            let cut = if replace_marker { start } else { val_start };
            out.push_str(&input[cursor..cut]);
            out.push_str(ket_core::REDACTED_SECRET_MARKER);
            cursor = end;
            search_from = end;
        } else {
            search_from = val_start;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Compute a deterministic cryptographic plan digest (`plan:<24-hex>`) bound to the exact
/// destructive operation name and canonical JSON payload of the reviewed impact.
pub(crate) fn compute_plan_digest(operation: &str, canonical_state: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ket-cli-plan-v1\0");
    hasher.update(operation.as_bytes());
    hasher.update(b"\0");
    let encoded = serde_json::to_vec(canonical_state).unwrap_or_default();
    hasher.update(&encoded);
    let full = hex::encode(hasher.finalize());
    format!("plan:{}", &full[..24])
}

/// Verify that a caller-supplied `--plan` digest matches the freshly computed live plan digest.
pub(crate) fn verify_plan_digest(
    operation: &str,
    supplied: &str,
    live: &str,
    refresh_cmd: &str,
) -> Result<(), String> {
    if supplied.trim() == live {
        return Ok(());
    }
    Err(CliError::stale_plan(format!(
        "Stale {operation} plan '{supplied}': workspace state changed and the current plan is '{live}'"
    ))
    .with_next_step(format!(
        "Re-run `{refresh_cmd}` to review the updated impact and obtain the current --plan digest."
    ))
    .with_details(json!({
        "operation": operation,
        "suppliedPlanId": supplied,
        "currentPlanId": live,
    }))
    .into_tagged_string())
}

/// Require an explicit TTY when `--interactive` is requested; never treat piped or closed stdin
/// as interactive consent.
pub(crate) fn require_interactive_tty(flow: &str, automation_hint: &str) -> Result<(), String> {
    if io::stdin().is_terminal() {
        return Ok(());
    }
    Err(CliError::interactive_required(format!(
        "Interactive {flow} requires a TTY on stdin; refusing to wait on non-interactive stdin"
    ))
    .with_next_step(automation_hint)
    .into_tagged_string())
}

/// Prompt on a verified TTY to confirm a reviewed destructive plan digest.
pub(crate) fn confirm_destructive_plan_tty(
    operation: &str,
    plan_id: &str,
    automation_hint: &str,
) -> Result<(), String> {
    require_interactive_tty(operation, automation_hint)?;
    eprint!("Type plan ID '{plan_id}' to authorize {operation} (anything else cancels): ");
    io::stderr().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    let read = io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("Failed to read confirmation from TTY: {e}"))?;
    if read == 0 || answer.trim() != plan_id {
        return Err(CliError::confirmation_required(format!(
            "Cancelled {operation}: confirmation did not match reviewed plan '{plan_id}'"
        ))
        .with_next_step(automation_hint)
        .into_tagged_string());
    }
    Ok(())
}

/// Emit a single JSONL event line and flush stdout immediately.
pub(crate) fn emit_jsonl_value(value: &Value) -> Result<(), String> {
    let line = serde_json::to_string(value).map_err(|e| e.to_string())?;
    let mut out = io::stdout().lock();
    writeln!(out, "{line}").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

/// Emit a pretty JSON document to stdout.
pub(crate) fn emit_json_value(value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

/// Return a standard error when `--jsonl` is requested for a command without streaming support.
pub(crate) fn unsupported_jsonl(command_name: &str) -> CliError {
    CliError::invalid_invocation(format!(
        "--jsonl streaming output is not supported for '{command_name}'"
    ))
    .with_next_step("Use --json for structured single-document output, or use --jsonl with streaming commands (watch, log, daemon logs, doctor, lens list).")
}

/// Enrich a typed JSON domain failure report (`check --json`, `land --json`, `lens check-edit --json`)
/// with additive CLI contract fields without mutating or removing any existing client keys.
pub(crate) fn enrich_negative_json_report(
    report: &mut Value,
    code: ErrorCode,
    next_steps: &[String],
) {
    if let Some(obj) = report.as_object_mut() {
        obj.entry("errorCode".to_owned())
            .or_insert_with(|| json!(code.as_str()));
        obj.entry("exitCategory".to_owned())
            .or_insert_with(|| json!(code.category().as_str()));
        obj.entry("exitCode".to_owned())
            .or_insert_with(|| json!(code.exit_code()));
        if !next_steps.is_empty() {
            obj.entry("nextSteps".to_owned())
                .or_insert_with(|| json!(next_steps));
        }
    }
    let reg = build_cli_redaction_registry();
    redact_json_with_registry(&reg, report);
}

/// Inspect raw argv before full clap parsing so clap usage errors can honor `--json`, `--jsonl`,
/// and `--quiet`.
pub(crate) fn detect_output_mode_from_argv() -> OutputMode {
    let mut mode = OutputMode::Human;
    for arg in std::env::args_os().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--jsonl" {
            mode = OutputMode::Jsonl;
        } else if arg == "--json" {
            mode = OutputMode::Json;
        } else if arg == "--quiet" || arg == "-q" {
            mode = OutputMode::Quiet;
        }
    }
    mode
}

/// Convert a clap parse error into a structured `E_INVALID_INVOCATION` [`CliError`].
pub(crate) fn from_clap_error(err: &clap::Error) -> CliError {
    let rendered = err.to_string();
    let concise = rendered
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("For more information")
                && !line.starts_with("Usage:")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let message = if concise.is_empty() {
        rendered.trim().to_owned()
    } else {
        concise
            .strip_prefix("error:")
            .map_or_else(|| concise.clone(), |rest| rest.trim().to_owned())
    };
    CliError::invalid_invocation(message)
        .with_next_step("Run `ket --help` or `ket <subcommand> --help` to inspect valid flags and automation options.")
}

/// Classify a failed verification payload (from `ket check` or `ket land`) into its
/// canonical [`ErrorCode`], distinguishing cancelled commands, missing external tools,
/// resource limits, and verification/timeout failures.
pub(crate) fn classify_verification_messages<'a>(
    messages: impl Iterator<Item = &'a str>,
) -> ErrorCode {
    if is_cancelled() {
        return ErrorCode::Cancelled;
    }
    let mut saw_resource_limit = false;
    let mut saw_missing_dep = false;
    for raw in messages {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("command cancelled by signal") || lower.contains("cancelled by signal") {
            return ErrorCode::Cancelled;
        }
        if lower.contains("max_bytes") || lower.contains("byte budget") {
            saw_resource_limit = true;
        }
        if is_missing_tool_message(&lower) {
            saw_missing_dep = true;
        }
    }
    if saw_resource_limit {
        ErrorCode::ResourceLimit
    } else if saw_missing_dep {
        ErrorCode::MissingDependency
    } else {
        ErrorCode::VerificationFailed
    }
}

fn is_missing_tool_message(lower: &str) -> bool {
    contains_any(
        lower,
        &[
            "compiler unavailable (fail-closed)",
            "interpreter unavailable (fail-closed)",
            "runtime unavailable (fail-closed)",
            "missing language worker",
            "unpinned language worker",
            "os witness sandbox unavailable (fail-closed)",
            "executable not found",
            "no runner for",
            "missing test command",
        ],
    ) || (lower.contains("cannot run ")
        && contains_any(
            lower,
            &[
                "no such file or directory",
                "program not found",
                "not found",
                "cannot find the file",
                "os error 2",
                "os error 3",
            ],
        ))
}

fn classify_message(raw: &str) -> ErrorCode {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("cancelled by signal") {
        return ErrorCode::Cancelled;
    }
    if is_missing_tool_message(&lower) {
        return ErrorCode::MissingDependency;
    }
    ErrorCode::from(classify_legacy_message(raw))
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn default_next_steps(code: ErrorCode, message: &str) -> Vec<String> {
    let lower = message.to_ascii_lowercase();
    match code {
        ErrorCode::InvalidInvocation => vec![
            "Run `ket --help` or `ket <subcommand> --help` to check flags and arguments.".into(),
        ],
        ErrorCode::InteractiveRequired => vec![
            "Pass non-interactive automation flags instead of relying on a TTY prompt.".into(),
        ],
        ErrorCode::ConfirmationRequired => vec![
            "Run with `--dry-run` first to review the impact and pass the returned `--plan <planId>`.".into(),
        ],
        ErrorCode::VerificationFailed => vec![
            "Fix the reported type or witness failures, then re-run `ket check` before `ket land`.".into(),
        ],
        ErrorCode::Conflict => {
            if lower.contains("superposition") {
                vec![
                    "Inspect competing variants with `ket diff` and resolve with `ket resolve <target> --from-lens` or `--take <N>`.".into(),
                ]
            } else if lower.contains("unlanded edit") {
                vec![
                    "Land edits with `ket land`, preview closure with `ket lens close <dir> --dry-run`, or authorize with `--plan <planId>` / `--force`.".into(),
                ]
            } else {
                vec![
                    "Run `ket status` and `ket diff` to inspect conflicts, or `ket sync` to reconcile.".into(),
                ]
            }
        }
        ErrorCode::StaleState => vec![
            "Run `ket status` or `ket sync` to refresh local state, then retry the command.".into(),
        ],
        ErrorCode::StalePlan => vec![
            "Re-run with `--dry-run` to inspect updated impact and obtain a fresh `--plan <planId>`.".into(),
        ],
        ErrorCode::PermissionDenied => {
            if lower.contains("approval") {
                vec![
                    "Create a proposal (`ket proposal create`) and obtain independent approval (`ket proposal approve --key-file <reviewer-key>`).".into(),
                ]
            } else {
                vec![
                    "Check credentials, certificate expiry, and policy scopes with `ket whoami`, `ket policy show`, or `ket lens list`.".into(),
                ]
            }
        }
        ErrorCode::ServiceUnavailable => vec![
            "Inspect local service health with `ket daemon status` and `ket daemon logs`, or check remote connectivity and retry.".into(),
        ],
        ErrorCode::MissingDependency => {
            if lower.contains("ket init") || lower.contains(".ket workspace") {
                vec!["Initialize a workspace with `ket init` or pass `--src <workspace>`.".into()]
            } else if lower.contains("plugin") {
                vec![
                    "Review `ket.plugins` and run with `--auto-install-plugins` or `ket plugin sync`.".into(),
                ]
            } else {
                vec!["Run `ket doctor` to diagnose missing tools, keys, or workspace prerequisites.".into()]
            }
        }
        ErrorCode::IntegrityError => vec![
            "Run `ket fsck` to inspect store integrity before attempting any recovery or upgrade.".into(),
        ],
        ErrorCode::ResourceLimit => vec![
            "Inspect workspace sizes/locks with `ket doctor` or `ket gc --dry-run`, or adjust configured limits.".into(),
        ],
        ErrorCode::Cancelled => vec![
            "Command was cancelled by signal; run `ket status` or `ket fsck` to confirm workspace state before retrying.".into(),
        ],
        ErrorCode::General => vec!["Run `ket doctor` to inspect workspace health.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_all_ten_contract_categories() {
        assert_eq!(ExitCategory::Success.exit_code(), 0);
        assert_eq!(ExitCategory::GeneralError.exit_code(), 1);
        assert_eq!(ErrorCode::InvalidInvocation.exit_code(), 2);
        assert_eq!(ErrorCode::InteractiveRequired.exit_code(), 2);
        assert_eq!(ErrorCode::ConfirmationRequired.exit_code(), 2);
        assert_eq!(ErrorCode::VerificationFailed.exit_code(), 3);
        assert_eq!(ErrorCode::Conflict.exit_code(), 4);
        assert_eq!(ErrorCode::StaleState.exit_code(), 5);
        assert_eq!(ErrorCode::StalePlan.exit_code(), 5);
        assert_eq!(ErrorCode::PermissionDenied.exit_code(), 6);
        assert_eq!(ErrorCode::ServiceUnavailable.exit_code(), 7);
        assert_eq!(ErrorCode::MissingDependency.exit_code(), 8);
        assert_eq!(ErrorCode::IntegrityError.exit_code(), 9);
        assert_eq!(ErrorCode::ResourceLimit.exit_code(), 10);
    }

    #[test]
    fn message_classifier_maps_all_error_categories() {
        assert_eq!(
            CliError::from_message("Invalid --meta format".into()).code,
            ErrorCode::InvalidInvocation
        );
        assert_eq!(
            CliError::from_message("witness w1 failed verification".into()).code,
            ErrorCode::VerificationFailed
        );
        assert_eq!(
            CliError::from_message("Causal conflict on compute_tax".into()).code,
            ErrorCode::Conflict
        );
        assert_eq!(
            CliError::from_message("The conflict changed. Review the new variants".into()).code,
            ErrorCode::StaleState
        );
        assert_eq!(
            CliError::from_message("HTTP 401 unauthorized token".into()).code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            CliError::from_message("Daemon startup failed. See ket daemon logs".into()).code,
            ErrorCode::ServiceUnavailable
        );
        assert_eq!(
            CliError::from_message("No .ket workspace here or above. Run 'ket init'".into()).code,
            ErrorCode::MissingDependency
        );
        assert_eq!(
            CliError::from_message("Audit verification failed: invalid ML-DSA-87 signature".into())
                .code,
            ErrorCode::IntegrityError
        );
        assert_eq!(
            CliError::from_message("Text byte budget exceeded".into()).code,
            ErrorCode::ResourceLimit
        );
    }

    #[test]
    fn plan_digest_is_deterministic_and_sensitive_to_state_changes() {
        let a = compute_plan_digest("excise", &json!({"tip": "abc", "count": 2}));
        let b = compute_plan_digest("excise", &json!({"tip": "abc", "count": 2}));
        let c = compute_plan_digest("excise", &json!({"tip": "def", "count": 2}));
        assert_eq!(a, b);
        assert!(a.starts_with("plan:"));
        assert_ne!(a, c);
        assert!(verify_plan_digest("excise", &a, &b, "ket excise bot --dry-run").is_ok());
        let stale = verify_plan_digest("excise", &a, &c, "ket excise bot --dry-run").unwrap_err();
        let decoded = CliError::from_message(stale);
        assert_eq!(decoded.code, ErrorCode::StalePlan);
        assert_eq!(decoded.exit_code(), 5);
    }

    #[test]
    fn json_error_envelope_redacts_secrets_and_tokens() {
        let gh_token = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let stripe_token = format!("{}{}", "sk_live_", "1234567890abcdefghij1234");
        let err = CliError::permission_denied(format!(
            "Remote rejected Authorization: Bearer super-secret-jwt-token-9999 and {gh_token}"
        ))
        .with_next_step(format!("Avoid leaking {stripe_token} in shell args"));
        let env = err.to_json_envelope();
        let serialized = env.to_string();
        assert!(!serialized.contains("super-secret-jwt-token-9999"));
        assert!(!serialized.contains(&gh_token));
        assert!(!serialized.contains(&stripe_token));
        assert!(serialized.contains("<REDACTED:secret>"));
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "E_PERMISSION_DENIED");
        assert_eq!(env["error"]["exitCode"], 6);
    }

    #[test]
    fn tagged_error_roundtrips_cleanly() {
        let original = CliError::confirmation_required("Excise requires plan")
            .with_next_step("ket excise bot --plan plan:123")
            .with_details(json!({"planId": "plan:123"}));
        let tagged = original.into_tagged_string();
        let decoded = CliError::from_message(tagged);
        assert_eq!(decoded.code, ErrorCode::ConfirmationRequired);
        assert_eq!(decoded.exit_code(), 2);
        assert_eq!(decoded.next_steps, vec!["ket excise bot --plan plan:123"]);
        assert_eq!(decoded.details.unwrap()["planId"], "plan:123");
    }

    #[test]
    fn daemon_ports_are_not_http_status_codes() {
        for port in [45401, 40312] {
            let message = format!(
                "Active workspace daemon at http://127.0.0.1:{port} is unavailable or transitioning"
            );
            assert_eq!(classify_message(&message), ErrorCode::ServiceUnavailable);
            assert_eq!(
                CliError::from_message(message).exit_code(),
                ExitCategory::ServiceUnavailable.exit_code()
            );
        }
        for status in [401, 403] {
            let message = format!("Daemon unavailable (HTTP {status})");
            assert_eq!(classify_message(&message), ErrorCode::PermissionDenied);
        }
    }

    #[test]
    fn workspace_error_maps_directly_without_string_matching() {
        let cases = [
            (WorkspaceErrorCode::General, ErrorCode::General, 1),
            (
                WorkspaceErrorCode::InvalidInvocation,
                ErrorCode::InvalidInvocation,
                2,
            ),
            (
                WorkspaceErrorCode::InteractiveRequired,
                ErrorCode::InteractiveRequired,
                2,
            ),
            (
                WorkspaceErrorCode::ConfirmationRequired,
                ErrorCode::ConfirmationRequired,
                2,
            ),
            (
                WorkspaceErrorCode::VerificationFailed,
                ErrorCode::VerificationFailed,
                3,
            ),
            (WorkspaceErrorCode::Conflict, ErrorCode::Conflict, 4),
            (WorkspaceErrorCode::StaleState, ErrorCode::StaleState, 5),
            (WorkspaceErrorCode::StalePlan, ErrorCode::StalePlan, 5),
            (
                WorkspaceErrorCode::PermissionDenied,
                ErrorCode::PermissionDenied,
                6,
            ),
            (
                WorkspaceErrorCode::ServiceUnavailable,
                ErrorCode::ServiceUnavailable,
                7,
            ),
            (
                WorkspaceErrorCode::MissingDependency,
                ErrorCode::MissingDependency,
                8,
            ),
            (
                WorkspaceErrorCode::IntegrityError,
                ErrorCode::IntegrityError,
                9,
            ),
            (
                WorkspaceErrorCode::ResourceLimit,
                ErrorCode::ResourceLimit,
                10,
            ),
        ];

        for (ws_code, expected_code, expected_exit) in cases {
            let ws_err = WorkspaceError::new(
                ws_code,
                "misleading wording: HTTP 401 http://127.0.0.1:45401 http://127.0.0.1:40312 corrupt quota",
            )
            .with_next_step("custom next step")
            .with_details(json!({"source": "typed"}));
            let cli_err = CliError::from_workspace_error(ws_err);
            assert_eq!(cli_err.code, expected_code);
            assert_eq!(cli_err.exit_code(), expected_exit);
            assert_eq!(cli_err.next_steps, vec!["custom next step"]);
            assert_eq!(cli_err.details.as_ref().unwrap()["source"], "typed");
            assert_eq!(
                ExitCategory::from(ws_code.category()),
                expected_code.category()
            );
            assert_eq!(WorkspaceErrorCode::try_from(expected_code), Ok(ws_code));
        }
    }
}
