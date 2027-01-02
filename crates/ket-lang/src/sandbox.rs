//! OS-level sandbox isolation, capability probing, and resource-bounded witness execution.
//!
//! Enforces network, filesystem, and resource isolation using native OS primitives:
//! - Linux: `bwrap` (bubblewrap) namespaces + read-only bind mounts (or `unshare -r -n` fallback)
//!   paired with `prlimit` / `ulimit` resource caps (`RLIMIT_DATA`, `RLIMIT_AS`, `RLIMIT_NPROC`,
//!   `RLIMIT_CPU`).
//! - macOS: Seatbelt (`sandbox-exec -p <profile>`) network + filesystem containment paired with
//!   POSIX `ulimit` caps.
//! - Windows: Win32 `AppContainer` (network + filesystem isolation) paired with Win32 Job Objects
//!   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`,
//!   `JOB_OBJECT_LIMIT_JOB_MEMORY`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`, `JOB_OBJECT_LIMIT_JOB_TIME`).
//!
//! Fails closed whenever required OS isolation primitives are unavailable unless the operator
//! explicitly opts in via `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`.

use ket_core::{SandboxTelemetry, SandboxViolationKind};
use serde::{Deserialize, Serialize};
#[cfg(any(windows, test))]
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;
#[cfg(not(windows))]
use std::time::Instant;

/// Default per-witness wall-clock execution timeout.
pub const DEFAULT_WITNESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Default wall-clock timeout for sandboxed compiler/typecheck steps.
pub const DEFAULT_COMPILER_TIMEOUT: Duration = Duration::from_secs(60);

/// Default wall-clock timeout for sandboxed Cargo compilation steps.
pub const DEFAULT_CARGO_TIMEOUT: Duration = Duration::from_secs(120);

/// Default per-request timeout for sandboxed warm compiler workers.
pub const DEFAULT_WORKER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

static PROCESS_CANCELLED: AtomicBool = AtomicBool::new(false);

/// Signal all in-flight sandboxed witnesses and workers to terminate promptly.
pub fn request_cancel() {
    PROCESS_CANCELLED.store(true, Ordering::SeqCst);
}

/// Returns `true` after [`request_cancel`] has been invoked in this process.
pub fn is_cancelled() -> bool {
    PROCESS_CANCELLED.load(Ordering::SeqCst)
}

/// Default maximum committed memory per witness process/job (1 GiB).
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;

/// Default minimum memory cap for sandboxed compiler/typecheck invocations (2 GiB).
pub const DEFAULT_COMPILER_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum bytes captured per child output stream (stdout / stderr): 2 MiB.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum bytes read for a single line from an interactive sandboxed worker.
const MAX_INTERACTIVE_LINE_BYTES: usize = 4 * 1024 * 1024;

#[cfg(target_os = "linux")]
static STAGED_EXEC_FORK_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(target_os = "linux")]
pub(crate) const LINUX_ETXTBSY_BACKOFFS_MS: &[u64] = &[5, 10, 20, 40, 50];

/// Write a staged executable and close its writable descriptor while coordinating
/// with Linux process creation so sibling `fork`/`clone` calls cannot inherit an
/// open writable file descriptor to the staged binary.
pub(crate) fn write_staged_executable(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] unix_mode: u32,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    let _stage_guard = STAGED_EXEC_FORK_LOCK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(unix_mode))?;
    }
    drop(file);
    Ok(())
}

/// Spawn a child process while holding the Linux staging/fork coordination gate
/// so the child cannot inherit an open writable staged-executable descriptor.
/// Retries only direct kernel `ETXTBSY` (`ExecutableFileBusy`) failures within
/// the caller deadline because the target binary never executed.
#[cfg(not(windows))]
pub(crate) fn spawn_guarded_command_with_deadline(
    cmd: &mut Command,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] deadline: Option<Instant>,
) -> std::io::Result<Child> {
    #[cfg(target_os = "linux")]
    {
        let mut retry_idx = 0usize;
        loop {
            let result = {
                let _fork_guard = STAGED_EXEC_FORK_LOCK
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cmd.spawn()
            };
            match result {
                Ok(child) => return Ok(child),
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    let Some(&delay_ms) = LINUX_ETXTBSY_BACKOFFS_MS.get(retry_idx) else {
                        return Err(err);
                    };
                    retry_idx += 1;
                    let delay = Duration::from_millis(delay_ms);
                    if let Some(limit) = deadline {
                        let remaining = limit.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(err);
                        }
                        thread::sleep(delay.min(remaining));
                    } else {
                        thread::sleep(delay);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        cmd.spawn()
    }
}

/// Spawn a child process while holding the Linux staging/fork coordination gate.
#[cfg(not(windows))]
pub(crate) fn spawn_guarded_command(cmd: &mut Command) -> std::io::Result<Child> {
    spawn_guarded_command_with_deadline(cmd, None)
}

/// Run a child command and collect its output while guarding only the fork/exec window.
pub(crate) fn output_guarded_command(
    cmd: &mut std::process::Command,
) -> std::io::Result<std::process::Output> {
    #[cfg(target_os = "linux")]
    {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = spawn_guarded_command(cmd)?;
        child.wait_with_output()
    }
    #[cfg(not(target_os = "linux"))]
    {
        cmd.output()
    }
}

/// Detect an exact single-line Linux sandbox wrapper `ETXTBSY` launch failure
/// before the freshly staged executable ran any code.
#[cfg(target_os = "linux")]
pub(crate) fn is_linux_launcher_etxtbsy(
    staged_entry: &Path,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> bool {
    if !stdout.is_empty() {
        return false;
    }
    let Some(code) = exit_code else {
        return false;
    };
    let mut lines = stderr.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(line) = lines.next() else {
        return false;
    };
    if lines.next().is_some() {
        return false;
    }
    let path = staged_entry.to_string_lossy();
    let busy_desc = nix::errno::Errno::ETXTBSY.desc();
    let has_busy_suffix = |reason: &str| reason == "Text file busy" || reason == busy_desc;

    if code == 126 {
        for prefix in ["prlimit: failed to execute ", "unshare: failed to execute "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                if let Some(reason) = rest
                    .strip_prefix(path.as_ref())
                    .and_then(|s| s.strip_prefix(": "))
                {
                    return has_busy_suffix(reason);
                }
            }
        }
        if let Some((_, rest)) = line.split_once(": exec: ") {
            if let Some(reason) = rest
                .strip_prefix(path.as_ref())
                .and_then(|s| s.strip_prefix(": "))
            {
                return has_busy_suffix(reason);
            }
        }
    }
    if matches!(code, 1 | 126) {
        if let Some(rest) = line.strip_prefix("bwrap: execvp ") {
            if let Some(reason) = rest
                .strip_prefix(path.as_ref())
                .and_then(|s| s.strip_prefix(": "))
            {
                return has_busy_suffix(reason);
            }
        }
    }
    false
}

/// Bounded wait for child stdout/stderr pipes to reach EOF after a normal exit.
const PIPE_DRAIN_AFTER_EXIT_TIMEOUT: Duration = Duration::from_millis(250);

/// Bounded wait for child stdout/stderr pipes to reach EOF after process-group/job kill.
const PIPE_DRAIN_AFTER_KILL_TIMEOUT: Duration = Duration::from_millis(200);

/// Bounded wait for the parent stdin writer thread after child exit/kill.
const STDIN_JOIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Default maximum active processes per witness sandbox.
#[cfg(windows)]
pub const DEFAULT_MAX_PROCESSES: u32 = 128;

/// Default maximum active processes per witness sandbox (Unix `RLIMIT_NPROC` is per-UID).
#[cfg(not(windows))]
pub const DEFAULT_MAX_PROCESSES: u32 = 512;

/// Environment variable that explicitly opts into unsandboxed witness fallback.
pub const UNSAFE_UNSANDBOXED_ENV: &str = "KET_UNSAFE_UNSANDBOXED_WITNESSES";

const SAFE_BOOTSTRAP_ENV_KEYS: &[&str] = &[
    "PATH",
    "Path",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    #[cfg(windows)]
    "ProgramData",
    #[cfg(windows)]
    "ProgramFiles",
    #[cfg(windows)]
    "ProgramFiles(x86)",
    #[cfg(windows)]
    "CommonProgramFiles",
    #[cfg(windows)]
    "CommonProgramFiles(x86)",
    "LANG",
    "LC_ALL",
];

/// Detected OS sandbox enforcement backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxBackend {
    LinuxBubblewrap,
    LinuxUnshare,
    LinuxPrlimitOnly,
    MacosSeatbelt,
    WindowsAppContainerJob,
    WindowsJobObject,
    UnsandboxedFallback,
}

impl SandboxBackend {
    /// Stable machine-readable identifier for this sandbox backend.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxBubblewrap => "linux-bubblewrap",
            Self::LinuxUnshare => "linux-unshare",
            Self::LinuxPrlimitOnly => "linux-prlimit-only",
            Self::MacosSeatbelt => "macos-seatbelt",
            Self::WindowsAppContainerJob => "windows-appcontainer-job",
            Self::WindowsJobObject => "windows-job-object",
            Self::UnsandboxedFallback => "unsandboxed-fallback",
        }
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime probe report of which OS isolation primitives actually work in this environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxCapabilities {
    pub os: String,
    pub backend: SandboxBackend,
    pub network_isolation: bool,
    pub filesystem_isolation: bool,
    pub resource_limits: bool,
    pub kill_on_close: bool,
    #[serde(default)]
    pub details: Vec<String>,
}

impl SandboxCapabilities {
    /// Returns true if all standard isolation dimensions (network, filesystem, resources) are
    /// supported by the active OS backend.
    pub const fn full_isolation(&self) -> bool {
        self.network_isolation && self.filesystem_isolation && self.resource_limits
    }

    /// Construct a synthetic capability report representing no OS isolation primitives.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            backend: SandboxBackend::UnsandboxedFallback,
            network_isolation: false,
            filesystem_isolation: false,
            resource_limits: false,
            kill_on_close: false,
            details: vec![reason.into()],
        }
    }
}

/// Cooperative cancellation flag shared across parallel verification and probe processes.
#[derive(Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    /// Create a new non-cancelled cooperative cancellation flag.
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Wrap an existing shared cancellation flag.
    pub const fn from_atomic(flag: Arc<AtomicBool>) -> Self {
        Self(flag)
    }

    /// Signal cancellation to any verification or probe process observing this flag.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Returns `true` when cancellation has been signaled.
    pub fn is_cancelled(&self) -> bool {
        is_cancelled() || self.0.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for CancelFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelFlag")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl PartialEq for CancelFlag {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CancelFlag {}

/// Execution policy governing OS-level containment for a witness or project test invocation.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub allow_network: bool,
    pub require_network_isolation: bool,
    pub require_filesystem_isolation: bool,
    pub require_resource_limits: bool,
    pub unsafe_allow_unsandboxed: bool,
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    pub max_cpu_secs: u64,
    pub max_output_bytes: usize,
    pub timeout: Duration,
    pub extra_read_paths: Vec<PathBuf>,
    pub extra_env: Vec<(String, String)>,
    pub force_unavailable_for_test: bool,
    /// When `true`, verification runs MUST bypass shared verification caches (e.g. when accessing
    /// decrypted secrets or decrypted confidential modules).
    pub bypass_verification_cache: bool,
    /// Known decrypted secret byte sequences to scrub from compiler/witness `stdout`/`stderr`.
    pub secret_redaction_values: Vec<Vec<u8>>,
    /// Known `OpaqueScope` / private-lens identifiers to scrub from compiler/witness diagnostics.
    pub opaque_redaction_identifiers: Vec<String>,
    /// Optional cooperative cancellation flag checked before spawn and while waiting on child processes.
    pub cancel: Option<CancelFlag>,
}

impl fmt::Debug for SandboxPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxPolicy")
            .field("allow_network", &self.allow_network)
            .field("require_network_isolation", &self.require_network_isolation)
            .field("require_filesystem_isolation", &self.require_filesystem_isolation)
            .field("require_resource_limits", &self.require_resource_limits)
            .field("unsafe_allow_unsandboxed", &self.unsafe_allow_unsandboxed)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_processes", &self.max_processes)
            .field("max_cpu_secs", &self.max_cpu_secs)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("timeout", &self.timeout)
            .field("extra_read_paths", &self.extra_read_paths)
            .field("extra_env_count", &self.extra_env.len())
            .field("force_unavailable_for_test", &self.force_unavailable_for_test)
            .field("bypass_verification_cache", &self.bypass_verification_cache)
            .field(
                "secret_redaction_values_count",
                &self.secret_redaction_values.len(),
            )
            .field(
                "opaque_redaction_identifiers_count",
                &self.opaque_redaction_identifiers.len(),
            )
            .field("cancel", &self.cancel)
            .finish()
    }
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self::for_timeout(DEFAULT_WITNESS_TIMEOUT)
    }
}

impl SandboxPolicy {
    /// Construct the default fail-closed sandbox policy with the given wall-clock timeout.
    pub fn for_timeout(timeout: Duration) -> Self {
        let cpu_secs = timeout.as_secs().saturating_mul(2).max(10);
        let policy = Self {
            allow_network: false,
            require_network_isolation: true,
            require_filesystem_isolation: true,
            require_resource_limits: true,
            unsafe_allow_unsandboxed: unsafe_unsandboxed_env_enabled(),
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_processes: DEFAULT_MAX_PROCESSES,
            max_cpu_secs: cpu_secs,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            timeout,
            extra_read_paths: Vec::new(),
            extra_env: Vec::new(),
            force_unavailable_for_test: false,
            bypass_verification_cache: false,
            secret_redaction_values: Vec::new(),
            opaque_redaction_identifiers: Vec::new(),
            cancel: None,
        };
        match std::env::var("KET_SYNTHETIC_CANARY") {
            Ok(token) if token.len() >= 16 => policy.with_secret_env("KET_WITNESS_CANARY", token),
            _ => policy,
        }
    }

    /// Return a copy of this policy with authorized outbound network access toggled.
    pub const fn with_allow_network(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self
    }

    /// Return a copy of this policy with explicit unsandboxed fallback toggled.
    pub const fn with_unsafe_allow_unsandboxed(mut self, allow: bool) -> Self {
        self.unsafe_allow_unsandboxed = allow;
        self
    }

    /// Return a copy of this policy with the specified wall-clock timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.max_cpu_secs = self.max_cpu_secs.max(timeout.as_secs().saturating_mul(2).max(10));
        self
    }

    /// Return a copy of this policy with a custom memory cap in bytes.
    pub const fn with_max_memory_bytes(mut self, bytes: u64) -> Self {
        self.max_memory_bytes = bytes;
        self
    }

    /// Return a copy of this policy with a custom process count limit.
    pub const fn with_max_processes(mut self, count: u32) -> Self {
        self.max_processes = count;
        self
    }

    /// Return a copy of this policy with a custom CPU time cap in seconds.
    pub const fn with_max_cpu_secs(mut self, secs: u64) -> Self {
        self.max_cpu_secs = secs;
        self
    }

    /// Return a copy of this policy with a custom per-stream (stdout/stderr) capture cap in bytes.
    pub const fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }

    /// Return a copy of this policy with an additional scrubbed-safe environment variable.
    pub fn with_extra_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
    }

    /// Return a copy of this policy with an authorized decrypted secret environment variable.
    ///
    /// Automatically enables shared verification cache bypass and diagnostic secret scrubbing.
    pub fn with_secret_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let val = value.into();
        if !val.is_empty() {
            self.secret_redaction_values.push(val.as_bytes().to_vec());
        }
        self.extra_env.push((key.into(), val));
        self.bypass_verification_cache = true;
        self
    }

    /// Return a copy of this policy with verification cache bypass toggled.
    pub const fn with_bypass_verification_cache(mut self, bypass: bool) -> Self {
        self.bypass_verification_cache = bypass;
        self
    }

    /// Return a copy of this policy with an attached cooperative cancellation flag.
    pub fn with_cancel(mut self, cancel: CancelFlag) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Returns `true` when cooperative cancellation has been requested on this policy.
    pub fn is_cancelled(&self) -> bool {
        is_cancelled() || self.cancel.as_ref().is_some_and(CancelFlag::is_cancelled)
    }

    /// Return a copy of this policy with additional secret byte sequences to scrub from diagnostics.
    pub fn with_secret_redaction_values(mut self, values: impl IntoIterator<Item = Vec<u8>>) -> Self {
        for v in values {
            if !v.is_empty() {
                self.secret_redaction_values.push(v);
                self.bypass_verification_cache = true;
            }
        }
        self
    }

    /// Return a copy of this policy with additional `OpaqueScope` / private-lens identifiers to scrub.
    pub fn with_opaque_redaction_identifiers(
        mut self,
        idents: impl IntoIterator<Item = String>,
    ) -> Self {
        for id in idents {
            if !id.trim().is_empty() {
                self.opaque_redaction_identifiers.push(id);
                self.bypass_verification_cache = true;
            }
        }
        self
    }

    /// Returns `true` when this policy has any secret or `OpaqueScope` redaction entries configured.
    pub const fn has_redactions(&self) -> bool {
        !self.secret_redaction_values.is_empty() || !self.opaque_redaction_identifiers.is_empty()
    }

    /// Build a [`ket_core::RedactionRegistry`] from all secret values and opaque identifiers on this policy.
    pub fn redaction_registry(&self) -> ket_core::RedactionRegistry {
        let mut reg = ket_core::RedactionRegistry::new();
        for secret in &self.secret_redaction_values {
            reg.register_secret_bytes(secret);
        }
        for ident in &self.opaque_redaction_identifiers {
            reg.register_opaque_identifier(ident);
        }
        reg
    }

    /// Return a copy of this policy with an additional validated read-only path.
    pub fn with_extra_read_path(mut self, path: impl Into<PathBuf>) -> Self {
        let p = path.into();
        if !self.extra_read_paths.contains(&p) {
            self.extra_read_paths.push(p);
        }
        self
    }

    /// Return a copy of this policy with additional validated read-only paths.
    pub fn with_extra_read_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        for p in paths {
            if !self.extra_read_paths.contains(&p) {
                self.extra_read_paths.push(p);
            }
        }
        self
    }

    /// Derive a network-denied compiler/typechecker sandbox policy from this policy.
    ///
    /// Preserves fail-closed semantics (`unsafe_allow_unsandboxed`, `force_unavailable_for_test`)
    /// and any explicit shorter timeout while giving standard invocations enough memory and
    /// wall-clock budget for `rustc`, `cargo`, `tsc`, and Python compilation.
    pub fn for_compiler(&self, min_timeout: Duration, min_memory_bytes: u64) -> Self {
        let mut policy = self.clone();
        policy.allow_network = false;
        let effective_timeout = if self.timeout < DEFAULT_WITNESS_TIMEOUT {
            self.timeout
        } else {
            self.timeout.max(min_timeout)
        };
        policy.timeout = effective_timeout;
        policy.max_cpu_secs = policy
            .max_cpu_secs
            .max(effective_timeout.as_secs().saturating_mul(2).max(10));
        policy.max_memory_bytes = policy.max_memory_bytes.max(min_memory_bytes);
        policy
    }

    /// Return missing required isolation primitives for `caps`.
    pub fn missing_requirements(&self, caps: &SandboxCapabilities) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.require_network_isolation && !self.allow_network && !caps.network_isolation {
            missing.push("network isolation");
        }
        if self.require_filesystem_isolation && !caps.filesystem_isolation {
            missing.push("filesystem isolation");
        }
        if self.require_resource_limits && !caps.resource_limits {
            missing.push("resource limits");
        }
        missing
    }
}

/// Returns true when `KET_UNSAFE_UNSANDBOXED_WITNESSES=1` is set in the current environment.
pub fn unsafe_unsandboxed_env_enabled() -> bool {
    std::env::var_os(UNSAFE_UNSANDBOXED_ENV).as_deref() == Some(OsStr::new("1"))
}

/// Output and runtime containment telemetry from a single sandboxed witness invocation.
#[derive(Debug, Clone)]
pub struct WitnessExecOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub status_desc: String,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub telemetry: SandboxTelemetry,
}

/// Cached runtime capability probe of OS sandbox primitives.
pub fn probe_sandbox_capabilities() -> SandboxCapabilities {
    static CACHED: OnceLock<SandboxCapabilities> = OnceLock::new();
    CACHED
        .get_or_init(probe_sandbox_capabilities_uncached)
        .clone()
}

/// Perform a fresh runtime probe of OS sandbox primitives by executing minimal probe commands.
pub fn probe_sandbox_capabilities_uncached() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        probe_linux()
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos()
    }
    #[cfg(windows)]
    {
        probe_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        SandboxCapabilities::unavailable(format!(
            "No OS sandbox backend implemented for target OS {}",
            std::env::consts::OS
        ))
    }
}

/// Execute a witness process with the default fail-closed OS sandbox policy and timeout.
pub fn run_sandboxed_witness(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
) -> std::io::Result<WitnessExecOutput> {
    let policy = SandboxPolicy::for_timeout(timeout);
    run_sandboxed_witness_with_policy(program, args, cwd, &policy)
}

/// Execute a witness process under an explicit [`SandboxPolicy`].
pub fn run_sandboxed_witness_with_policy(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
) -> std::io::Result<WitnessExecOutput> {
    run_sandboxed_inner(program, args, cwd, None, policy)
}

/// Execute a sandboxed process with piped stdin bytes under an explicit [`SandboxPolicy`].
///
/// Used by Tier-2 external language plugins speaking line-delimited JSON-RPC over stdio
/// (`ket.plugin/v1`) so plugin execution inherits the exact same OS-level network, filesystem,
/// and resource containment as witness runs.
pub fn run_sandboxed_stdio_with_policy(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_bytes: &[u8],
    policy: &SandboxPolicy,
) -> std::io::Result<WitnessExecOutput> {
    run_sandboxed_inner(program, args, cwd, Some(stdin_bytes), policy)
}

fn run_sandboxed_inner(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_bytes: Option<&[u8]>,
    policy: &SandboxPolicy,
) -> std::io::Result<WitnessExecOutput> {
    if policy.is_cancelled() {
        let msg = format!("Verification cancelled before running {program}");
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: false,
            cancelled: true,
            status_desc: msg.clone(),
            stdout: String::new(),
            stderr: msg.clone(),
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_total_bytes: 0,
            stderr_total_bytes: 0,
            telemetry: SandboxTelemetry {
                backend: "cancelled".to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited: false,
                allow_network: policy.allow_network,
                unsafe_unsandboxed: policy.unsafe_allow_unsandboxed,
                violations: Vec::new(),
                detail: Some(msg),
            },
        });
    }
    let caps = if policy.force_unavailable_for_test {
        SandboxCapabilities::unavailable("OS sandbox forced unavailable by test policy")
    } else {
        probe_sandbox_capabilities()
    };

    let missing = policy.missing_requirements(&caps);
    let allow_unsandboxed = policy.unsafe_allow_unsandboxed;
    if !missing.is_empty() && !allow_unsandboxed {
        let diag = if caps.details.is_empty() {
            String::new()
        } else {
            format!(" ({})", caps.details.join("; "))
        };
        let msg = format!(
            "OS witness sandbox unavailable (fail-closed): missing {} on {} [backend={}]{diag}. \
             Install/enable OS sandbox primitives or explicitly opt in with \
             --unsafe-unsandboxed-witnesses or {UNSAFE_UNSANDBOXED_ENV}=1.",
            missing.join(", "),
            caps.os,
            caps.backend
        );
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: false,
            cancelled: false,
            status_desc: msg.clone(),
            stdout: String::new(),
            stderr: msg.clone(),
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_total_bytes: 0,
            stderr_total_bytes: 0,
            telemetry: SandboxTelemetry {
                backend: caps.backend.as_str().to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited: false,
                allow_network: policy.allow_network,
                unsafe_unsandboxed: false,
                violations: vec![SandboxViolationKind::SandboxUnavailable],
                detail: Some(msg),
            },
        });
    }

    let unsafe_fallback = allow_unsandboxed && !missing.is_empty();

    #[cfg(target_os = "linux")]
    let mut output = execute_linux(program, args, cwd, stdin_bytes, policy, &caps, unsafe_fallback)?;

    #[cfg(target_os = "macos")]
    let mut output = execute_macos(program, args, cwd, stdin_bytes, policy, &caps, unsafe_fallback)?;

    #[cfg(windows)]
    let mut output = execute_windows(program, args, cwd, stdin_bytes, policy, &caps, unsafe_fallback)?;

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let mut output = execute_unsandboxed_command(
        program,
        args,
        cwd,
        stdin_bytes,
        policy,
        SandboxBackend::UnsandboxedFallback,
        false,
        false,
        false,
        unsafe_fallback,
    )?;

    for (_, token) in policy
        .extra_env
        .iter()
        .filter(|(k, v)| k == "KET_WITNESS_CANARY" && !v.is_empty())
    {
        if output.stdout.contains(token)
            || output.stderr.contains(token)
            || artifact_contains(cwd, token.as_bytes(), &mut (16 * 1024 * 1024), 0)
        {
            push_violation(&mut output.telemetry, SandboxViolationKind::CanaryLeak);
        }
        output.stdout = output.stdout.replace(token, "[REDACTED]");
        output.stderr = output.stderr.replace(token, "[REDACTED]");
    }
    classify_violations(&mut output, policy, cwd);
    if !output.telemetry.violations.is_empty() && output.success {
        output.success = false;
        output.status_desc = format!(
            "Witness rejected due to sandbox violation: {:?}",
            output.telemetry.violations
        );
    }
    if policy.has_redactions() {
        let reg = policy.redaction_registry();
        output.stdout = reg.redact_text(&output.stdout);
        output.stderr = reg.redact_text(&output.stderr);
        output.status_desc = reg.redact_text(&output.status_desc);
        if let Some(ref mut detail) = output.telemetry.detail {
            *detail = reg.redact_text(detail);
        }
    }
    Ok(output)
}

/// Error returned when spawning a long-lived sandboxed interactive worker fails.
#[derive(Debug)]
pub enum SandboxSpawnError {
    /// OS sandbox primitives are unavailable and the policy is fail-closed.
    Unavailable {
        message: String,
        telemetry: SandboxTelemetry,
    },
    /// Underlying OS I/O error spawning the process.
    Io(std::io::Error),
}

impl fmt::Display for SandboxSpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { message, .. } => f.write_str(message),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for SandboxSpawnError {}

enum SandboxedChildInner {
    #[cfg(not(windows))]
    Unix { child: Child, killed: bool },
    #[cfg(windows)]
    Windows {
        proc: win_custody::Process,
        job: Option<win_custody::Job>,
        lease: Option<win_impl::AppContainerLease>,
    },
}

/// Long-lived interactive child process running inside Ket's OS sandbox with
/// deadline-bounded line-oriented IPC over stdin/stdout.
pub struct SandboxedChild {
    inner: SandboxedChildInner,
    stdin: Option<Box<dyn Write + Send>>,
    writer: Option<WorkerWriter>,
    stdout_rx: mpsc::Receiver<std::io::Result<String>>,
    stderr_reader: Option<BoundedPipeReader>,
    _reader_thread: Option<thread::JoinHandle<()>>,
    telemetry: SandboxTelemetry,
    #[cfg(target_os = "linux")]
    received_stdout: bool,
    #[cfg(target_os = "linux")]
    last_exit: Option<(Option<i32>, String)>,
}

struct WorkerWriter {
    lines: mpsc::SyncSender<String>,
    replies: mpsc::Receiver<std::io::Result<()>>,
}

impl WorkerWriter {
    fn spawn(mut input: Box<dyn Write + Send>) -> Self {
        let (lines, requests) = mpsc::sync_channel::<String>(1);
        let (results, replies) = mpsc::sync_channel(1);
        thread::spawn(move || {
            while let Ok(line) = requests.recv() {
                let result = writeln!(input, "{line}").and_then(|()| input.flush());
                if results.send(result).is_err() {
                    break;
                }
            }
        });
        Self { lines, replies }
    }
}

impl fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("telemetry", &self.telemetry)
            .finish_non_exhaustive()
    }
}

impl SandboxedChild {
    /// Return sandbox containment telemetry for this worker.
    pub const fn telemetry(&self) -> &SandboxTelemetry {
        &self.telemetry
    }

    /// Write a single JSON/command line to the sandboxed worker's stdin and flush.
    pub fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "sandboxed worker stdin closed",
            ));
        };
        writeln!(stdin, "{line}")?;
        stdin.flush()
    }

    /// Include pipe backpressure in the request deadline, even when the child stops reading.
    pub(crate) fn exchange(&mut self, line: String, timeout: Duration) -> Result<String, String> {
        let start = std::time::Instant::now();
        if let Some(input) = self.stdin.take() {
            self.writer = Some(WorkerWriter::spawn(input));
        }
        let writer = self.writer.as_ref().ok_or("Worker stdin closed")?;
        writer.lines.try_send(line).map_err(|e| e.to_string())?;
        let Ok(result) = writer
            .replies
            .recv_timeout(timeout.saturating_sub(start.elapsed()))
        else {
            self.kill();
            return Err("Plugin write timed out".into());
        };
        if let Err(e) = result {
            return Err(self.unexpected_exit_error(&format!("sandboxed worker write failed: {e}")));
        }
        self.read_line_timeout(timeout.saturating_sub(start.elapsed()))
    }

    /// Report whether this interactive child exited before emitting any stdout
    /// due to a Linux launcher `ETXTBSY` failure on `staged_entry`.
    #[cfg(target_os = "linux")]
    pub(crate) fn exited_with_linux_etxtbsy(&self, staged_entry: &Path) -> bool {
        if self.received_stdout {
            return false;
        }
        self.last_exit.as_ref().is_some_and(|(code, stderr)| {
            is_linux_launcher_etxtbsy(staged_entry, *code, "", stderr)
        })
    }

    fn unexpected_exit_error(&mut self, base: &str) -> String {
        let mut parts = Vec::new();
        #[cfg(target_os = "linux")]
        let mut exit_code = None;
        #[cfg(not(windows))]
        {
            let SandboxedChildInner::Unix { child, .. } = &mut self.inner;
            let deadline = Instant::now() + Duration::from_millis(50);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt as _;
                            if let Some(sig) = status.signal() {
                                parts.push(format!("signal {sig}"));
                            } else if let Some(code) = status.code() {
                                #[cfg(target_os = "linux")]
                                {
                                    exit_code = Some(code);
                                }
                                parts.push(format!("exit code {code}"));
                            }
                        }
                        #[cfg(not(unix))]
                        if let Some(code) = status.code() {
                            parts.push(format!("exit code {code}"));
                        }
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    _ => break,
                }
            }
        }
        #[cfg(target_os = "linux")]
        let mut raw_stderr = String::new();
        if let Some(reader) = self.stderr_reader.take() {
            let captured = reader.finish(Duration::from_millis(50));
            let snippet: String = captured
                .text
                .trim()
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(256)
                .collect();
            #[cfg(target_os = "linux")]
            {
                raw_stderr = captured.text;
            }
            let snippet = snippet.trim();
            if !snippet.is_empty() {
                parts.push(snippet.to_string());
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.last_exit = Some((exit_code, raw_stderr));
        }
        if parts.is_empty() {
            base.to_string()
        } else {
            format!("{base} ({})", parts.join(": "))
        }
    }

    /// Read the next line from the sandboxed worker's stdout with a strict wall-clock deadline.
    ///
    /// On timeout, terminates the sandboxed worker process tree immediately so no wedged
    /// child can leak or hold workspace locks.
    pub fn read_line_timeout(&mut self, timeout: Duration) -> Result<String, String> {
        let start = std::time::Instant::now();
        loop {
            if is_cancelled() {
                self.kill();
                return Err("Command cancelled by signal".into());
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                self.kill();
                return Err(format!(
                    "sandboxed worker timed out after {}ms",
                    timeout.as_millis()
                ));
            }
            let slice = remaining.min(Duration::from_millis(50));
            match self.stdout_rx.recv_timeout(slice) {
                Ok(Ok(line)) => {
                    return if line.is_empty() {
                        Err(self.unexpected_exit_error("sandboxed worker exited unexpectedly"))
                    } else {
                        #[cfg(target_os = "linux")]
                        {
                            self.received_stdout = true;
                        }
                        Ok(line)
                    };
                }
                Ok(Err(e)) => return Err(format!("sandboxed worker read failed: {e}")),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(
                        self.unexpected_exit_error("sandboxed worker closed stdout unexpectedly")
                    );
                }
            }
        }
    }

    /// Read the next line from the sandboxed worker's stdout with a wall-clock deadline and
    /// cooperative cancellation via `policy`.
    pub fn read_line_timeout_with_policy(
        &mut self,
        timeout: Duration,
        policy: &SandboxPolicy,
    ) -> Result<String, String> {
        let start = std::time::Instant::now();
        loop {
            if policy.is_cancelled() {
                self.kill();
                return Err("Verification cancelled".into());
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                self.kill();
                return Err(format!(
                    "sandboxed worker timed out after {}ms",
                    timeout.as_millis()
                ));
            }
            let slice = remaining.min(Duration::from_millis(25));
            match self.stdout_rx.recv_timeout(slice) {
                Ok(Ok(line)) => {
                    return if line.is_empty() {
                        Err(self.unexpected_exit_error("sandboxed worker exited unexpectedly"))
                    } else {
                        #[cfg(target_os = "linux")]
                        {
                            self.received_stdout = true;
                        }
                        Ok(line)
                    };
                }
                Ok(Err(e)) => return Err(format!("sandboxed worker read failed: {e}")),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(
                        self.unexpected_exit_error("sandboxed worker closed stdout unexpectedly")
                    );
                }
            }
        }
    }

    /// Return the OS process ID of the sandboxed child when available.
    pub fn pid(&self) -> Option<u32> {
        match &self.inner {
            #[cfg(not(windows))]
            SandboxedChildInner::Unix { child, killed } => (!*killed).then(|| child.id()),
            #[cfg(windows)]
            SandboxedChildInner::Windows { proc, .. } => proc.pid().ok(),
        }
    }

    /// Return `true` if the sandboxed child process has not exited or been killed.
    pub fn is_alive(&mut self) -> bool {
        match &mut self.inner {
            #[cfg(not(windows))]
            SandboxedChildInner::Unix { child, killed } => {
                if *killed {
                    return false;
                }
                matches!(child.try_wait(), Ok(None))
            }
            #[cfg(windows)]
            SandboxedChildInner::Windows { proc, .. } => matches!(
                proc.wait(Some(Duration::ZERO)),
                Ok(win_custody::WaitOutcome::TimedOut)
            ),
        }
    }

    /// Immediately terminate the sandboxed worker process tree and close its stdin pipe.
    pub fn kill(&mut self) {
        self.stdin = None;
        self.writer = None;
        self.stderr_reader = None;
        match &mut self.inner {
            #[cfg(not(windows))]
            SandboxedChildInner::Unix { child, killed } => {
                if !*killed {
                    *killed = true;
                    #[cfg(unix)]
                    unix_kill_process_group(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            #[cfg(windows)]
            SandboxedChildInner::Windows { proc, job, lease } => {
                if let Some(j) = job.as_ref() {
                    let _ = j.terminate(1);
                }
                let _ = proc.terminate(1);
                let _ = proc.wait(Some(Duration::from_secs(2)));
                *job = None;
                *lease = None;
            }
        }
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        self.kill();
    }
}

fn spawn_stdout_line_reader<R: Read + Send + 'static>(
    reader: R,
) -> (
    mpsc::Receiver<std::io::Result<String>>,
    thread::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::sync_channel(1);
    let handle = thread::spawn(move || {
        let mut buf_reader = BufReader::new(reader);
        loop {
            let mut raw = Vec::new();
            let read_res = (&mut buf_reader)
                .take((MAX_INTERACTIVE_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw);
            match read_res {
                Ok(0) => {
                    let _ = tx.send(Ok(String::new()));
                    break;
                }
                Ok(n) if n > MAX_INTERACTIVE_LINE_BYTES && !raw.ends_with(b"\n") => {
                    let _ = tx.send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "sandboxed worker stdout line exceeded {MAX_INTERACTIVE_LINE_BYTES} byte limit"
                        ),
                    )));
                    break;
                }
                Ok(_) => {
                    let line = String::from_utf8_lossy(&raw).into_owned();
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        }
    });
    (rx, handle)
}

/// Spawn a long-lived interactive worker process inside Ket's fail-closed OS sandbox.
pub fn spawn_sandboxed_interactive(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
) -> Result<SandboxedChild, SandboxSpawnError> {
    let caps = if policy.force_unavailable_for_test {
        SandboxCapabilities::unavailable("OS sandbox forced unavailable by test policy")
    } else {
        probe_sandbox_capabilities()
    };

    let missing = policy.missing_requirements(&caps);
    let allow_unsandboxed = policy.unsafe_allow_unsandboxed;
    if !missing.is_empty() && !allow_unsandboxed {
        let diag = if caps.details.is_empty() {
            String::new()
        } else {
            format!(" ({})", caps.details.join("; "))
        };
        let msg = format!(
            "OS witness sandbox unavailable (fail-closed): missing {} on {} [backend={}]{diag}. \
             Install/enable OS sandbox primitives or explicitly opt in with \
             --unsafe-unsandboxed-witnesses or {UNSAFE_UNSANDBOXED_ENV}=1.",
            missing.join(", "),
            caps.os,
            caps.backend
        );
        return Err(SandboxSpawnError::Unavailable {
            message: msg.clone(),
            telemetry: SandboxTelemetry {
                backend: caps.backend.as_str().to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited: false,
                allow_network: policy.allow_network,
                unsafe_unsandboxed: false,
                violations: vec![SandboxViolationKind::SandboxUnavailable],
                detail: Some(msg),
            },
        });
    }

    let unsafe_fallback = allow_unsandboxed && !missing.is_empty();

    #[cfg(target_os = "linux")]
    {
        spawn_linux_interactive(program, args, cwd, policy, &caps, unsafe_fallback)
    }
    #[cfg(target_os = "macos")]
    {
        spawn_macos_interactive(program, args, cwd, policy, &caps, unsafe_fallback)
    }
    #[cfg(windows)]
    {
        win_impl::spawn_windows_interactive(program, args, cwd, policy, &caps, unsafe_fallback)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);
        apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
        let mut child = cmd.spawn().map_err(SandboxSpawnError::Io)?;
        let stdin = child.stdin.take().ok_or_else(|| {
            SandboxSpawnError::Io(std::io::Error::other("missing child stdin pipe"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            SandboxSpawnError::Io(std::io::Error::other("missing child stdout pipe"))
        })?;
        let stderr_reader = child
            .stderr
            .take()
            .map(|stderr| BoundedPipeReader::spawn(stderr, 4096));
        let (stdout_rx, reader_thread) = spawn_stdout_line_reader(stdout);
        Ok(SandboxedChild {
            inner: SandboxedChildInner::Unix {
                child,
                killed: false,
            },
            stdin: Some(Box::new(stdin)),
            writer: None,
            stdout_rx,
            stderr_reader,
            _reader_thread: Some(reader_thread),
            telemetry: SandboxTelemetry {
                backend: SandboxBackend::UnsandboxedFallback.as_str().to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited: false,
                allow_network: policy.allow_network,
                unsafe_unsandboxed: unsafe_fallback,
                violations: Vec::new(),
                detail: Some(
                    "UNTRUSTED/UNVERIFIED: running with --unsafe-unsandboxed-witnesses fallback \
                     because no OS sandbox backend is available"
                        .to_string(),
                ),
            },
        })
    }
}

/// Merge two optional sandbox telemetry records into a single summary.
pub fn merge_sandbox_telemetry(
    first: Option<SandboxTelemetry>,
    second: Option<SandboxTelemetry>,
) -> Option<SandboxTelemetry> {
    match (first, second) {
        (None, other) | (other, None) => other,
        (Some(mut a), Some(b)) => {
            a.enforced &= b.enforced;
            a.network_isolated &= b.network_isolated;
            a.filesystem_isolated &= b.filesystem_isolated;
            a.resource_limited &= b.resource_limited;
            a.allow_network |= b.allow_network;
            a.unsafe_unsandboxed |= b.unsafe_unsandboxed;
            for v in b.violations {
                if !a.violations.contains(&v) {
                    a.violations.push(v);
                }
            }
            if a.detail.is_none() {
                a.detail = b.detail;
            }
            Some(a)
        }
    }
}

/// Merge per-witness sandbox telemetry records into a single summary for `VerificationResult`.
pub fn aggregate_sandbox_telemetry(
    results: &[ket_core::WitnessResult],
) -> Option<SandboxTelemetry> {
    let mut iter = results.iter().filter_map(|r| r.sandbox.as_ref());
    let first = iter.next()?.clone();
    let mut combined = first;
    for next in iter {
        combined.enforced &= next.enforced;
        combined.network_isolated &= next.network_isolated;
        combined.filesystem_isolated &= next.filesystem_isolated;
        combined.resource_limited &= next.resource_limited;
        combined.allow_network |= next.allow_network;
        combined.unsafe_unsandboxed |= next.unsafe_unsandboxed;
        for v in &next.violations {
            if !combined.violations.contains(v) {
                combined.violations.push(v.clone());
            }
        }
        if combined.detail.is_none() {
            combined.detail.clone_from(&next.detail);
        }
    }
    Some(combined)
}

fn artifact_contains(dir: &Path, token: &[u8], budget: &mut usize, depth: usize) -> bool {
    if depth > 12 || *budget == 0 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten().take(4096) {
        if *budget == 0 {
            break;
        }
        *budget = budget.saturating_sub(256);
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && artifact_contains(&entry.path(), token, budget, depth + 1) {
            return true;
        }
        if kind.is_file() {
            let Ok(file) = std::fs::File::open(entry.path()) else {
                continue;
            };
            let mut data = Vec::new();
            let _ = file.take(*budget as u64).read_to_end(&mut data);
            *budget = budget.saturating_sub(data.len());
            if data.windows(token.len()).any(|w| w == token) {
                return true;
            }
        }
    }
    false
}

fn classify_violations(output: &mut WitnessExecOutput, policy: &SandboxPolicy, cwd: &Path) {
    if output.timed_out {
        push_violation(&mut output.telemetry, SandboxViolationKind::TimeoutExceeded);
    }
    if output.success {
        return;
    }

    let combined = format!("{}\n{}", output.stdout, output.stderr);
    let lower = combined.to_ascii_lowercase();
    let exit_code = output.exit_code;

    if is_cpu_limit_violation(exit_code, &lower) {
        push_violation(&mut output.telemetry, SandboxViolationKind::CpuLimitExceeded);
    }
    if is_memory_limit_violation(exit_code, &lower) {
        push_violation(
            &mut output.telemetry,
            SandboxViolationKind::MemoryLimitExceeded,
        );
    }
    if is_process_limit_violation(&lower) {
        push_violation(
            &mut output.telemetry,
            SandboxViolationKind::ProcessLimitExceeded,
        );
    }
    if output.telemetry.network_isolated
        && !policy.allow_network
        && is_network_blocked_error(&lower)
    {
        push_violation(&mut output.telemetry, SandboxViolationKind::NetworkBlocked);
    }
    let hidden_path = output.telemetry.backend == SandboxBackend::LinuxBubblewrap.as_str()
        && combined.lines().any(|line| {
            line.split_once("No such file or directory: ")
                .is_some_and(|(_, path)| {
                    let target = Path::new(path.trim_matches(['\'', '"']));
                    target.is_absolute() && !target.starts_with(cwd)
                })
        });
    if output.telemetry.filesystem_isolated && (hidden_path || is_filesystem_blocked_error(&lower))
    {
        push_violation(
            &mut output.telemetry,
            SandboxViolationKind::FilesystemBlocked,
        );
    }

    if !output.telemetry.violations.is_empty() && output.telemetry.detail.is_none() {
        output.telemetry.detail = Some(format!(
            "Runtime sandbox violation(s): {:?}",
            output.telemetry.violations
        ));
    }
}

fn push_violation(telemetry: &mut SandboxTelemetry, kind: SandboxViolationKind) {
    if !telemetry.violations.contains(&kind) {
        telemetry.violations.push(kind);
    }
}

fn is_cpu_limit_violation(exit_code: Option<i32>, lower: &str) -> bool {
    matches!(exit_code, Some(152 | -1_073_741_756))
        || lower.contains("cpu time limit exceeded")
        || lower.contains("sigxcpu")
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    haystack.match_indices(needle).any(|(start, matched)| {
        let end = start + matched.len();
        let left_ok =
            start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
        let right_ok =
            end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
        left_ok && right_ok
    })
}

fn is_memory_limit_violation(exit_code: Option<i32>, lower: &str) -> bool {
    let oom_code = matches!(
        exit_code,
        Some(137 | 134 | -1_073_741_801 | -1_073_741_523 | -2_147_483_645)
    );
    let oom_text = lower.contains("memoryerror")
        || lower.contains("cannot allocate memory")
        || lower.contains("out of memory")
        || lower.contains("reached heap limit")
        || lower.contains("allocation failed")
        || lower.contains("memory allocation of")
        || contains_token(lower, "enomem")
        || lower.contains("bad_alloc");
    oom_text || (oom_code && !lower.contains("assertionerror") && !lower.contains("test result:"))
}

fn is_process_limit_violation(lower: &str) -> bool {
    lower.contains("winerror 1816")
        || lower.contains("not enough quota")
        || lower.contains("resource temporarily unavailable")
        || lower.contains("blockingioerror")
        || contains_token(lower, "eagain")
        || lower.contains("fork: retry")
        || lower.contains("cannot fork")
        || lower.contains("os error 11")
        || lower.contains("os error 1816")
}

fn is_network_blocked_error(lower: &str) -> bool {
    let net_marker = contains_token(lower, "enetunreach")
        || contains_token(lower, "ehostunreach")
        || lower.contains("network is unreachable")
        || lower.contains("winerror 10013")
        || contains_token(lower, "wsaeacces")
        || contains_token(lower, "wsaenetunreach")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("name or service not known")
        || lower.contains("getaddrinfo")
        || contains_token(lower, "eai_again")
        || contains_token(lower, "enotfound")
        || lower.contains("connect eacces")
        || lower.contains("connect eperm");
    if net_marker {
        return true;
    }
    let has_socket_ctx = lower.contains("socket")
        || lower.contains("connect")
        || lower.contains("tcp")
        || lower.contains("http")
        || lower.contains("urllib");
    let has_perm_err = lower.contains("permissionerror")
        || lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("operation not permitted")
        || contains_token(lower, "eacces")
        || contains_token(lower, "eperm")
        || lower.contains("connectionrefused")
        || lower.contains("timeouterror")
        || contains_token(lower, "etimedout")
        || lower.contains("timed out");
    has_socket_ctx && has_perm_err
}

fn is_filesystem_blocked_error(lower: &str) -> bool {
    if is_network_blocked_error(lower) {
        return false;
    }
    lower.contains("read-only file system")
        || contains_token(lower, "erofs")
        || lower.contains("permissionerror")
        || lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("winerror 5")
        || lower.contains("os error 5")
        || contains_token(lower, "eacces")
        || contains_token(lower, "eperm")
        || lower.contains("operation not permitted")
}

/// Default glibc arena cap for Linux sandboxed processes so high-core hosts do not exhaust
/// `RLIMIT_AS` / `RLIMIT_DATA` with per-thread 64 MiB virtual arena reservations.
#[cfg(target_os = "linux")]
const DEFAULT_LINUX_MALLOC_ARENA_MAX: &str = "2";

#[cfg(not(windows))]
fn apply_scrubbed_env(
    cmd: &mut Command,
    program: &str,
    cwd: &Path,
    extra_env: &[(String, String)],
) {
    cmd.env_clear();
    for key in SAFE_BOOTSTRAP_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("TMP", cwd)
        .env("TEMP", cwd)
        .env("TMPDIR", cwd)
        .env("PYTHONDONTWRITEBYTECODE", "1");
    #[cfg(target_os = "linux")]
    cmd.env("MALLOC_ARENA_MAX", DEFAULT_LINUX_MALLOC_ARENA_MAX);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let prog_name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program);
    if matches!(prog_name, "cargo" | "rustc" | "rustfmt") {
        let host_home = std::env::var_os("HOME").map(PathBuf::from);
        if let Some(rustup) = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| host_home.as_ref().map(|h| h.join(".rustup")))
        {
            cmd.env("RUSTUP_HOME", rustup);
        }
        if let Some(cargo) = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| host_home.as_ref().map(|h| h.join(".cargo")))
        {
            if !extra_env.iter().any(|(k, _)| k == "CARGO_HOME") {
                cmd.env("CARGO_HOME", cargo);
            }
        }
        cmd.env("CARGO_TARGET_DIR", cwd.join("target"));
    }
}

#[derive(Debug, Default)]
struct CapturedOutput {
    text: String,
    truncated: bool,
    total_bytes: u64,
}

#[derive(Debug, Default)]
struct PipeBufferState {
    bytes: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

struct BoundedPipeReader {
    state: Arc<Mutex<PipeBufferState>>,
    stop_draining: Arc<AtomicBool>,
    done_rx: mpsc::Receiver<()>,
    eof_reached: bool,
    handle: Option<thread::JoinHandle<()>>,
}

impl BoundedPipeReader {
    fn spawn<R: Read + Send + 'static>(mut reader: R, max_bytes: usize) -> Self {
        let state = Arc::new(Mutex::new(PipeBufferState::default()));
        let stop_draining = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = mpsc::channel();
        let state_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop_draining);
        let handle = thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut guard = state_bg
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.total_bytes = guard.total_bytes.saturating_add(n as u64);
                        let remaining = max_bytes.saturating_sub(guard.bytes.len());
                        if remaining > 0 {
                            let take = remaining.min(n);
                            guard.bytes.extend_from_slice(&chunk[..take]);
                            if take < n {
                                guard.truncated = true;
                            }
                        } else {
                            guard.truncated = true;
                        }
                    }
                }
            }
            let _ = done_tx.send(());
        });
        Self {
            state,
            stop_draining,
            done_rx,
            eof_reached: false,
            handle: Some(handle),
        }
    }

    fn wait_eof(&mut self, timeout: Duration) -> bool {
        if self.eof_reached {
            return true;
        }
        match self.done_rx.recv_timeout(timeout) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.eof_reached = true;
                true
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
        }
    }

    fn finish(mut self, timeout: Duration) -> CapturedOutput {
        let finished = self.wait_eof(timeout);
        if finished {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        } else {
            self.stop_draining.store(true, Ordering::Relaxed);
            let _ = self.handle.take();
        }
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CapturedOutput {
            text: String::from_utf8_lossy(&guard.bytes).into_owned(),
            truncated: guard.truncated,
            total_bytes: guard.total_bytes,
        }
    }
}

struct BoundedStdinWriter {
    done_rx: mpsc::Receiver<()>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BoundedStdinWriter {
    fn spawn<W: Write + Send + 'static>(mut writer: W, bytes: Vec<u8>) -> Self {
        let (done_tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let _ = writer.write_all(&bytes);
            let _ = writer.flush();
            drop(writer);
            let _ = done_tx.send(());
        });
        Self {
            done_rx,
            handle: Some(handle),
        }
    }

    fn finish(mut self, timeout: Duration) {
        if matches!(
            self.done_rx.recv_timeout(timeout),
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
        ) {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        } else {
            let _ = self.handle.take();
        }
    }
}

#[cfg(unix)]
fn unix_kill_process_group(pgid: u32) {
    if let Ok(raw) = i32::try_from(pgid) {
        if raw > 1 {
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(raw),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_pgid_rss_bytes(pgid: u32) -> u64 {
    let pgid_str = pgid.to_string();
    let Ok(out) = Command::new("/bin/ps")
        .args(["-g", &pgid_str, "-o", "rss="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut total_kb = 0u64;
    for line in text.lines() {
        if let Ok(rss_kb) = line.trim().parse::<u64>() {
            total_kb = total_kb.saturating_add(rss_kb);
        }
    }
    total_kb.saturating_mul(1024)
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn run_command_with_limits(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: usize,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    max_memory_bytes: Option<u64>,
    cancel: Option<&CancelFlag>,
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    mut telemetry: SandboxTelemetry,
) -> std::io::Result<WitnessExecOutput> {
    if is_cancelled() || cancel.is_some_and(CancelFlag::is_cancelled) {
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: false,
            cancelled: true,
            status_desc: "Verification cancelled".to_string(),
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_total_bytes: 0,
            stderr_total_bytes: 0,
            telemetry,
        });
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let start = Instant::now();
    let mut child = spawn_guarded_command_with_deadline(cmd, Some(start + timeout))?;
    let child_pid = child.id();
    let in_writer = stdin_bytes
        .zip(child.stdin.take())
        .map(|(bytes, in_pipe)| BoundedStdinWriter::spawn(in_pipe, bytes.to_vec()));
    let mut out_reader = child
        .stdout
        .take()
        .map(|p| BoundedPipeReader::spawn(p, max_output_bytes));
    let mut err_reader = child
        .stderr
        .take()
        .map(|p| BoundedPipeReader::spawn(p, max_output_bytes));

    let mut timed_out = false;
    let mut cancelled = false;
    #[cfg(target_os = "macos")]
    let mut oom_killed: Option<u64> = None;
    #[cfg(target_os = "macos")]
    let mut next_rss_check = start + Duration::from_millis(50);
    #[cfg(target_os = "macos")]
    let mut rss_poll_interval = Duration::from_millis(50);

    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if is_cancelled() || cancel.is_some_and(CancelFlag::is_cancelled) {
            cancelled = true;
            #[cfg(unix)]
            unix_kill_process_group(child_pid);
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        let now = Instant::now();
        #[cfg(target_os = "macos")]
        if let Some(limit) = max_memory_bytes.filter(|&b| b > 0) {
            if now >= next_rss_check {
                let rss_bytes = macos_pgid_rss_bytes(child_pid);
                if rss_bytes > limit {
                    oom_killed = Some(limit);
                    unix_kill_process_group(child_pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                if rss_bytes >= limit / 2 {
                    rss_poll_interval = Duration::from_millis(50);
                } else {
                    rss_poll_interval = (rss_poll_interval * 2).min(Duration::from_millis(200));
                }
                next_rss_check = now + rss_poll_interval;
            }
        }
        if now.duration_since(start) >= timeout {
            timed_out = true;
            #[cfg(unix)]
            unix_kill_process_group(child_pid);
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };

    if let Some(writer) = in_writer {
        writer.finish(STDIN_JOIN_TIMEOUT);
    }

    let was_killed = timed_out || cancelled || {
        #[cfg(target_os = "macos")]
        {
            oom_killed.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    };

    let drain_timeout = if was_killed {
        PIPE_DRAIN_AFTER_KILL_TIMEOUT
    } else {
        PIPE_DRAIN_AFTER_EXIT_TIMEOUT
    };

    let out_eof = out_reader
        .as_mut()
        .is_none_or(|r| r.wait_eof(drain_timeout));
    let err_eof = err_reader
        .as_mut()
        .is_none_or(|r| r.wait_eof(drain_timeout));

    #[cfg(unix)]
    if !was_killed && (!out_eof || !err_eof) {
        unix_kill_process_group(child_pid);
    }

    let final_wait = if out_eof && err_eof {
        Duration::ZERO
    } else {
        PIPE_DRAIN_AFTER_KILL_TIMEOUT
    };
    let out_cap = out_reader.map_or_default(|r| r.finish(final_wait));
    let err_cap = err_reader.map_or_default(|r| r.finish(final_wait));

    #[cfg(target_os = "macos")]
    if let Some(limit) = oom_killed {
        push_violation(&mut telemetry, SandboxViolationKind::MemoryLimitExceeded);
        telemetry.detail = Some(format!(
            "Runtime sandbox violation(s): {:?}",
            telemetry.violations
        ));
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: Some(137),
            timed_out: false,
            cancelled: false,
            status_desc: format!("Witness exceeded memory limit ({limit} bytes)"),
            stdout: out_cap.text,
            stderr: err_cap.text,
            stdout_truncated: out_cap.truncated,
            stderr_truncated: err_cap.truncated,
            stdout_total_bytes: out_cap.total_bytes,
            stderr_total_bytes: err_cap.total_bytes,
            telemetry,
        });
    }

    if cancelled {
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: false,
            cancelled: true,
            status_desc: "Verification cancelled".to_string(),
            stdout: out_cap.text,
            stderr: err_cap.text,
            stdout_truncated: out_cap.truncated,
            stderr_truncated: err_cap.truncated,
            stdout_total_bytes: out_cap.total_bytes,
            stderr_total_bytes: err_cap.total_bytes,
            telemetry,
        });
    }

    if timed_out {
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: true,
            cancelled: false,
            status_desc: format!("Witness timed out after {}ms", timeout.as_millis()),
            stdout: out_cap.text,
            stderr: err_cap.text,
            stdout_truncated: out_cap.truncated,
            stderr_truncated: err_cap.truncated,
            stdout_total_bytes: out_cap.total_bytes,
            stderr_total_bytes: err_cap.total_bytes,
            telemetry,
        });
    }

    let st = status.expect("child exited");
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if telemetry.resource_limited && st.signal() == Some(24) {
            push_violation(&mut telemetry, SandboxViolationKind::CpuLimitExceeded);
        }
    }
    Ok(WitnessExecOutput {
        success: st.success(),
        exit_code: st.code(),
        timed_out: false,
        cancelled: false,
        status_desc: format!("Witness exited with status {st}"),
        stdout: out_cap.text,
        stderr: err_cap.text,
        stdout_truncated: out_cap.truncated,
        stderr_truncated: err_cap.truncated,
        stdout_total_bytes: out_cap.total_bytes,
        stderr_total_bytes: err_cap.total_bytes,
        telemetry,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[allow(clippy::too_many_arguments)]
fn execute_unsandboxed_command(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_bytes: Option<&[u8]>,
    policy: &SandboxPolicy,
    backend: SandboxBackend,
    network_isolated: bool,
    filesystem_isolated: bool,
    resource_limited: bool,
    unsafe_unsandboxed: bool,
) -> std::io::Result<WitnessExecOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(cwd);
    apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
    let telemetry = SandboxTelemetry {
        backend: backend.as_str().to_string(),
        enforced: network_isolated && filesystem_isolated && resource_limited,
        network_isolated,
        filesystem_isolated,
        resource_limited,
        allow_network: policy.allow_network,
        unsafe_unsandboxed,
        violations: Vec::new(),
        detail: if unsafe_unsandboxed {
            Some(
                "UNTRUSTED/UNVERIFIED: running with --unsafe-unsandboxed-witnesses fallback \
                 because no OS sandbox backend is available"
                    .to_string(),
            )
        } else {
            None
        },
    };
    run_command_with_limits(
        &mut cmd,
        stdin_bytes,
        policy.timeout,
        policy.max_output_bytes,
        None,
        policy.cancel.as_ref(),
        telemetry,
    )
}

#[cfg(unix)]
fn resolve_unix_executable(program: &str, cwd: &Path) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.components().count() > 1 {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        return candidate.is_file().then_some(candidate);
    }
    let path_env = std::env::var_os("PATH")
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin"));
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn pyvenv_home_dir(exe: &Path) -> Option<PathBuf> {
    let venv_root = exe.parent()?.parent()?;
    let cfg = std::fs::read_to_string(venv_root.join("pyvenv.cfg")).ok()?;
    for line in cfg.lines() {
        if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("home") {
                let path = PathBuf::from(value.trim());
                if path.is_dir() {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// Return ONLY the safe read-only subdirectories of a Cargo home directory
/// (`bin`, `registry`, `git`), strictly excluding `credentials`, `credentials.toml`,
/// and the top-level `.cargo` directory itself.
pub fn safe_cargo_mount_paths(cargo_home: &Path) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    collect_safe_cargo_ro_paths(cargo_home, &mut out);
    out.into_iter().collect()
}

fn collect_safe_cargo_ro_paths(cargo_home: &Path, out: &mut BTreeSet<PathBuf>) {
    for sub in ["bin", "registry", "git"] {
        let p = cargo_home.join(sub);
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                out.insert(p);
            }
        }
    }
}

fn is_cargo_home_dir(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|n| n.eq_ignore_ascii_case(".cargo"))
    {
        return true;
    }
    if let Some(env_cargo) = std::env::var_os("CARGO_HOME").map(PathBuf::from) {
        if path == env_cargo {
            return true;
        }
        if let (Ok(ca), Ok(cb)) = (path.canonicalize(), env_cargo.canonicalize()) {
            if ca == cb {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
fn collect_toolchain_ro_paths(program: &str, cwd: &Path) -> Vec<PathBuf> {
    let mut paths = BTreeSet::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(exe) = resolve_unix_executable(program, cwd) {
        if let Some(py_home) = pyvenv_home_dir(&exe) {
            if let Some(root) = safe_toolchain_root(&py_home.join("python"), home.as_deref()) {
                paths.insert(root);
            }
        }
        for candidate in [exe.clone(), exe.canonicalize().unwrap_or(exe)] {
            if let Some(root) = safe_toolchain_root(&candidate, home.as_deref()) {
                paths.insert(root);
            }
        }
    }
    let prog_name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program);
    if matches!(prog_name, "cargo" | "rustc" | "rustfmt") {
        if let Some(val) = std::env::var_os("RUSTUP_HOME") {
            let p = PathBuf::from(val);
            if p.is_dir() {
                paths.insert(p);
            }
        }
        if let Some(val) = std::env::var_os("CARGO_HOME") {
            let p = PathBuf::from(val);
            if p.is_dir() {
                collect_safe_cargo_ro_paths(&p, &mut paths);
            }
        }
        if let Some(ref h) = home {
            let rustup = h.join(".rustup");
            if rustup.is_dir() {
                paths.insert(rustup);
            }
            let cargo = h.join(".cargo");
            if cargo.is_dir() {
                collect_safe_cargo_ro_paths(&cargo, &mut paths);
            }
        }
    }
    paths.into_iter().collect()
}

#[cfg(any(unix, test))]
fn safe_toolchain_root(exe: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let parent = exe.parent()?;
    let root = if parent.file_name().and_then(OsStr::to_str) == Some("bin") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    if root == Path::new("/")
        || root.starts_with("/usr")
        || root.starts_with("/bin")
        || root.starts_with("/sbin")
        || root.starts_with("/lib")
        || root.starts_with("/opt")
    {
        return None;
    }
    if is_cargo_home_dir(root) {
        if parent != root
            && parent
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
            && parent.is_dir()
        {
            return Some(parent.to_path_buf());
        }
        return None;
    }
    if let Some(h) = home {
        if parent == h {
            return None;
        }
        if root == h {
            return parent.is_dir().then(|| parent.to_path_buf());
        }
        if let (Ok(ch), Ok(cp)) = (h.canonicalize(), parent.canonicalize()) {
            if cp == ch {
                return None;
            }
            if let Ok(cr) = root.canonicalize() {
                if cr == ch {
                    return parent.is_dir().then(|| parent.to_path_buf());
                }
            }
        }
    }
    root.is_dir().then(|| root.to_path_buf())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxResourceLimiter {
    Prlimit,
    Ulimit,
    None,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinuxLimitValues {
    data_bytes: u64,
    as_bytes: u64,
    nproc: u64,
    cpu_secs: u64,
}

#[cfg(target_os = "linux")]
fn linux_true_bin() -> &'static str {
    if Path::new("/bin/true").is_file() {
        "/bin/true"
    } else if Path::new("/usr/bin/true").is_file() {
        "/usr/bin/true"
    } else {
        "true"
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_resource_limiter() -> LinuxResourceLimiter {
    let true_bin = linux_true_bin();
    let has_prlimit = output_guarded_command(
        Command::new("prlimit").args(["--nofile=1024", "--", true_bin]),
    )
    .is_ok_and(|o| o.status.success());
    if has_prlimit {
        return LinuxResourceLimiter::Prlimit;
    }
    let has_ulimit = output_guarded_command(
        Command::new("/bin/sh").args(["-c", "ulimit -t 5 && ulimit -v 262144 && true"]),
    )
    .is_ok_and(|o| o.status.success());
    if has_ulimit {
        LinuxResourceLimiter::Ulimit
    } else {
        LinuxResourceLimiter::None
    }
}

#[cfg(target_os = "linux")]
fn cached_linux_resource_limiter() -> LinuxResourceLimiter {
    static CACHED: OnceLock<LinuxResourceLimiter> = OnceLock::new();
    *CACHED.get_or_init(probe_linux_resource_limiter)
}

#[cfg(target_os = "linux")]
fn probe_linux() -> SandboxCapabilities {
    let mut details = Vec::new();
    let true_bin = linux_true_bin();

    let limiter = probe_linux_resource_limiter();
    let has_resource_limits = limiter != LinuxResourceLimiter::None;
    match limiter {
        LinuxResourceLimiter::Prlimit => {
            details.push("prlimit resource caps available".to_string());
        }
        LinuxResourceLimiter::Ulimit => {
            details.push("prlimit missing; POSIX ulimit resource caps available".to_string());
        }
        LinuxResourceLimiter::None => {
            details.push("neither prlimit nor shell ulimit available".to_string());
        }
    }

    match output_guarded_command(Command::new("bwrap").args([
        "--unshare-net",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--",
        true_bin,
    ])) {
        Ok(out) if out.status.success() => {
            details.push("bubblewrap (bwrap) network + mount + pid namespaces active".to_string());
            return SandboxCapabilities {
                os: "linux".to_string(),
                backend: SandboxBackend::LinuxBubblewrap,
                network_isolation: true,
                filesystem_isolation: true,
                resource_limits: has_resource_limits,
                kill_on_close: true,
                details,
            };
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            details.push(format!("bwrap probe failed: {err}"));
        }
        Err(e) => {
            details.push(format!("bwrap unavailable: {e}"));
        }
    }

    match output_guarded_command(Command::new("unshare").args(["-r", "-n", "--", true_bin])) {
        Ok(out) if out.status.success() => {
            details.push("unshare -r -n network namespace available (no FS mount isolation)".to_string());
            return SandboxCapabilities {
                os: "linux".to_string(),
                backend: SandboxBackend::LinuxUnshare,
                network_isolation: true,
                filesystem_isolation: false,
                resource_limits: has_resource_limits,
                kill_on_close: false,
                details,
            };
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            details.push(format!("unshare -r -n probe failed: {err}"));
        }
        Err(e) => {
            details.push(format!("unshare unavailable: {e}"));
        }
    }

    if has_resource_limits {
        SandboxCapabilities {
            os: "linux".to_string(),
            backend: SandboxBackend::LinuxPrlimitOnly,
            network_isolation: false,
            filesystem_isolation: false,
            resource_limits: true,
            kill_on_close: false,
            details,
        }
    } else {
        SandboxCapabilities {
            os: "linux".to_string(),
            backend: SandboxBackend::UnsandboxedFallback,
            network_isolation: false,
            filesystem_isolation: false,
            resource_limits: false,
            kill_on_close: false,
            details,
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_hard_limit(label: &str) -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/self/limits").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(label) {
            let mut cols = rest.split_whitespace();
            let _soft = cols.next()?;
            let hard = cols.next()?;
            if hard == "unlimited" {
                return None;
            }
            return hard.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(clippy::missing_const_for_fn))]
fn clamp_hard(
    requested: u64,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] label: &str,
) -> u64 {
    #[cfg(target_os = "linux")]
    {
        read_linux_hard_limit(label)
            .filter(|&hard| hard > 0)
            .map_or(requested, |hard| requested.min(hard))
    }
    #[cfg(not(target_os = "linux"))]
    {
        requested
    }
}

#[cfg(any(target_os = "linux", test))]
fn compute_linux_limits(
    program: &str,
    policy: &SandboxPolicy,
    is_long_lived: bool,
) -> LinuxLimitValues {
    let prog_name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program);
    let data_bytes = clamp_hard(policy.max_memory_bytes, "Max data size");
    let raw_as = if prog_name == "node" {
        policy.max_memory_bytes.max(32 * 1024 * 1024 * 1024)
    } else if matches!(prog_name, "cargo" | "rustc" | "rustfmt") {
        policy.max_memory_bytes.max(8 * 1024 * 1024 * 1024)
    } else {
        policy
            .max_memory_bytes
            .saturating_mul(2)
            .max(256 * 1024 * 1024)
    };
    let as_bytes = clamp_hard(raw_as, "Max address space");
    let nproc = clamp_hard(u64::from(policy.max_processes.max(1)), "Max processes");
    let requested_cpu = if is_long_lived {
        policy.max_cpu_secs.max(300)
    } else {
        policy.max_cpu_secs.max(1)
    };
    let cpu_secs = clamp_hard(requested_cpu, "Max cpu time");
    LinuxLimitValues {
        data_bytes,
        as_bytes,
        nproc,
        cpu_secs,
    }
}

#[cfg(any(target_os = "linux", test))]
fn build_linux_inner_command(
    limiter: LinuxResourceLimiter,
    program: &str,
    args: &[&str],
    policy: &SandboxPolicy,
    is_long_lived: bool,
) -> Vec<String> {
    let limits = compute_linux_limits(program, policy, is_long_lived);
    match limiter {
        LinuxResourceLimiter::Prlimit => {
            let mut inner = vec![
                "prlimit".to_string(),
                format!("--data={}", limits.data_bytes),
                format!("--as={}", limits.as_bytes),
                format!("--nproc={}", limits.nproc),
                format!("--cpu={}", limits.cpu_secs),
                "--".to_string(),
                program.to_string(),
            ];
            inner.extend(args.iter().map(|s| (*s).to_string()));
            inner
        }
        LinuxResourceLimiter::Ulimit => {
            let data_kb = limits.data_bytes.div_ceil(1024).max(1);
            let as_kb = limits.as_bytes.div_ceil(1024).max(1);
            let wrapper = format!(
                "ulimit -d {data_kb} 2>/dev/null || true; \
                 ulimit -v {as_kb} 2>/dev/null || true; \
                 ulimit -t {} 2>/dev/null || true; \
                 ulimit -u {} 2>/dev/null || ulimit -p {} 2>/dev/null || true; \
                 exec \"$@\"",
                limits.cpu_secs, limits.nproc, limits.nproc
            );
            let mut inner = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                wrapper,
                "--".to_string(),
                program.to_string(),
            ];
            inner.extend(args.iter().map(|s| (*s).to_string()));
            inner
        }
        LinuxResourceLimiter::None => {
            let mut inner = Vec::with_capacity(args.len() + 1);
            inner.push(program.to_string());
            inner.extend(args.iter().map(|s| (*s).to_string()));
            inner
        }
    }
}

#[cfg(target_os = "linux")]
fn build_linux_command(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
    is_long_lived: bool,
) -> std::io::Result<(Command, SandboxTelemetry)> {
    if resolve_unix_executable(program, cwd).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Executable not found: {program}"),
        ));
    }
    let limiter = if caps.resource_limits {
        cached_linux_resource_limiter()
    } else {
        LinuxResourceLimiter::None
    };
    let resource_limited = limiter != LinuxResourceLimiter::None;
    let inner_cmd = build_linux_inner_command(limiter, program, args, policy, is_long_lived);

    let effective_backend = caps.backend;

    match effective_backend {
        SandboxBackend::LinuxBubblewrap => {
            let mut cmd = Command::new("bwrap");
            cmd.args([
                "--die-with-parent",
                "--new-session",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--tmpfs",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
            ]);
            if !policy.allow_network {
                cmd.arg("--unshare-net");
            }
            for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt"] {
                if Path::new(sys_dir).exists() {
                    cmd.args(["--ro-bind", sys_dir, sys_dir]);
                }
            }
            let mut etc_entries: Vec<&str> = vec![
                "/etc/ld.so.cache",
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d",
                "/etc/alternatives",
                "/etc/localtime",
                "/etc/timezone",
                "/etc/ssl",
                "/etc/ca-certificates",
                "/etc/nsswitch.conf",
                "/etc/protocols",
                "/etc/services",
                "/etc/mime.types",
            ];
            if policy.allow_network {
                etc_entries.push("/etc/resolv.conf");
                etc_entries.push("/etc/hosts");
            }
            for entry in etc_entries {
                if Path::new(entry).exists() {
                    cmd.args(["--ro-bind", entry, entry]);
                }
            }

            let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
            let mut ro_set = BTreeSet::new();
            for path in collect_toolchain_ro_paths(program, cwd)
                .into_iter()
                .chain(policy.extra_read_paths.iter().cloned())
            {
                if path.exists() {
                    let clean = path.canonicalize().unwrap_or(path);
                    if !clean.starts_with(cwd) && !clean.starts_with(&cwd_canon) {
                        ro_set.insert(clean);
                    }
                }
            }
            for path in ro_set {
                let s = path.to_string_lossy().into_owned();
                cmd.args(["--ro-bind", &s, &s]);
            }

            let cwd_str = cwd_canon.to_string_lossy().into_owned();
            cmd.args(["--bind", &cwd_str, &cwd_str]);
            if cwd != cwd_canon {
                let raw_str = cwd.to_string_lossy().into_owned();
                cmd.args(["--bind", &raw_str, &raw_str]);
            }
            cmd.args(["--chdir", &cwd_str]);
            cmd.arg("--");
            cmd.args(&inner_cmd);
            apply_scrubbed_env(&mut cmd, program, &cwd_canon, &policy.extra_env);

            let telemetry = SandboxTelemetry {
                backend: SandboxBackend::LinuxBubblewrap.as_str().to_string(),
                enforced: !unsafe_unsandboxed,
                network_isolated: !policy.allow_network,
                filesystem_isolated: true,
                resource_limited,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: if unsafe_unsandboxed {
                    Some(
                        "UNTRUSTED/UNVERIFIED: running bwrap with degraded resource limits under \
                         --unsafe-unsandboxed-witnesses fallback"
                            .to_string(),
                    )
                } else {
                    None
                },
            };
            Ok((cmd, telemetry))
        }
        SandboxBackend::LinuxUnshare => {
            let mut cmd = if policy.allow_network {
                let mut c = Command::new(&inner_cmd[0]);
                c.args(&inner_cmd[1..]);
                c
            } else {
                let mut c = Command::new("unshare");
                c.args(["-r", "-n", "--"]);
                c.args(&inner_cmd);
                c
            };
            cmd.current_dir(cwd);
            apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
            let telemetry = SandboxTelemetry {
                backend: SandboxBackend::LinuxUnshare.as_str().to_string(),
                enforced: !unsafe_unsandboxed,
                network_isolated: !policy.allow_network,
                filesystem_isolated: false,
                resource_limited,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: if unsafe_unsandboxed {
                    Some(
                        "UNTRUSTED/UNVERIFIED: unshare provides network isolation without \
                         filesystem mount isolation under --unsafe-unsandboxed-witnesses fallback"
                            .to_string(),
                    )
                } else {
                    None
                },
            };
            Ok((cmd, telemetry))
        }
        SandboxBackend::LinuxPrlimitOnly => {
            let mut cmd = Command::new(&inner_cmd[0]);
            cmd.args(&inner_cmd[1..]).current_dir(cwd);
            apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
            let telemetry = SandboxTelemetry {
                backend: SandboxBackend::LinuxPrlimitOnly.as_str().to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: Some(
                    "UNTRUSTED/UNVERIFIED: running with resource limits only under \
                     --unsafe-unsandboxed-witnesses fallback"
                        .to_string(),
                ),
            };
            Ok((cmd, telemetry))
        }
        _ => {
            let mut cmd = Command::new(program);
            cmd.args(args).current_dir(cwd);
            apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
            let telemetry = SandboxTelemetry {
                backend: SandboxBackend::UnsandboxedFallback.as_str().to_string(),
                enforced: false,
                network_isolated: false,
                filesystem_isolated: false,
                resource_limited: false,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: Some(
                    "UNTRUSTED/UNVERIFIED: running unsandboxed under \
                     --unsafe-unsandboxed-witnesses fallback because no OS sandbox is available"
                        .to_string(),
                ),
            };
            Ok((cmd, telemetry))
        }
    }
}

#[cfg(target_os = "linux")]
fn execute_linux(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_bytes: Option<&[u8]>,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
) -> std::io::Result<WitnessExecOutput> {
    let (mut cmd, telemetry) =
        build_linux_command(program, args, cwd, policy, caps, unsafe_unsandboxed, false)?;
    run_command_with_limits(
        &mut cmd,
        stdin_bytes,
        policy.timeout,
        policy.max_output_bytes,
        Some(policy.max_memory_bytes),
        policy.cancel.as_ref(),
        telemetry,
    )
}

#[cfg(target_os = "linux")]
fn spawn_linux_interactive(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
) -> Result<SandboxedChild, SandboxSpawnError> {
    let (mut cmd, telemetry) =
        build_linux_command(program, args, cwd, policy, caps, unsafe_unsandboxed, true)
            .map_err(SandboxSpawnError::Io)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = spawn_guarded_command_with_deadline(&mut cmd, Some(Instant::now() + policy.timeout))
        .map_err(SandboxSpawnError::Io)?;
    let stdin = child.stdin.take().ok_or_else(|| {
        SandboxSpawnError::Io(std::io::Error::other("missing child stdin pipe"))
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        SandboxSpawnError::Io(std::io::Error::other("missing child stdout pipe"))
    })?;
    let stderr_reader = child
        .stderr
        .take()
        .map(|stderr| BoundedPipeReader::spawn(stderr, 4096));
    let (stdout_rx, reader_thread) = spawn_stdout_line_reader(stdout);
    Ok(SandboxedChild {
        inner: SandboxedChildInner::Unix {
            child,
            killed: false,
        },
        stdin: Some(Box::new(stdin)),
        writer: None,
        stdout_rx,
        stderr_reader,
        _reader_thread: Some(reader_thread),
        telemetry,
        received_stdout: false,
        last_exit: None,
    })
}

#[cfg(target_os = "macos")]
fn probe_macos() -> SandboxCapabilities {
    let mut details = Vec::new();
    let has_ulimit = Command::new("/bin/sh")
        .args(["-c", "ulimit -t 5 && true"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());

    let probe_profile = "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n\
         (allow file-read*\n\
           (literal \"/\")\n\
           (subpath \"/System\")\n\
           (subpath \"/usr/lib\")\n\
           (subpath \"/usr/bin\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/Library/Apple\"))\n\
         (allow file-write* (literal \"/dev/null\"))\n";
    match Command::new("/usr/bin/sandbox-exec")
        .args(["-p", probe_profile, "/usr/bin/true"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            details.push(
                "macOS Seatbelt sandbox-exec active (default-deny network + filesystem + signal)"
                    .to_string(),
            );
            if has_ulimit {
                details.push("POSIX ulimit resource caps available".to_string());
            }
            SandboxCapabilities {
                os: "macos".to_string(),
                backend: SandboxBackend::MacosSeatbelt,
                network_isolation: true,
                filesystem_isolation: true,
                resource_limits: has_ulimit,
                kill_on_close: false,
                details,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            details.push(format!("sandbox-exec probe failed ({}): {err}", out.status));
            SandboxCapabilities {
                os: "macos".to_string(),
                backend: SandboxBackend::UnsandboxedFallback,
                network_isolation: false,
                filesystem_isolation: false,
                resource_limits: has_ulimit,
                kill_on_close: false,
                details,
            }
        }
        Err(e) => {
            details.push(format!("sandbox-exec unavailable: {e}"));
            SandboxCapabilities {
                os: "macos".to_string(),
                backend: SandboxBackend::UnsandboxedFallback,
                network_isolation: false,
                filesystem_isolation: false,
                resource_limits: has_ulimit,
                kill_on_close: false,
                details,
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn seatbelt_escape(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn macos_xcode_contents_dirs() -> Vec<PathBuf> {
    let mut dirs = BTreeSet::new();
    let default_xcode = PathBuf::from("/Applications/Xcode.app/Contents");
    if default_xcode.is_dir() {
        dirs.insert(default_xcode);
    }
    let candidates = [
        std::env::var_os("DEVELOPER_DIR").map(PathBuf::from),
        std::fs::read_link("/var/select/developer_dir").ok(),
        std::fs::read_link("/private/var/select/developer_dir").ok(),
    ];
    for candidate in candidates.into_iter().flatten() {
        let dev_dir = candidate.canonicalize().unwrap_or(candidate);
        let contents = if dev_dir.file_name().and_then(OsStr::to_str) == Some("Developer") {
            dev_dir.parent().map(Path::to_path_buf)
        } else {
            Some(dev_dir)
        };
        if let Some(dir) = contents {
            if (dir.starts_with("/Applications/") || dir.starts_with("/Library/Developer"))
                && dir.is_dir()
            {
                dirs.insert(dir);
            }
        }
    }
    dirs.into_iter().collect()
}

#[cfg(target_os = "macos")]
fn build_seatbelt_profile(
    cwd: &Path,
    extra_ro: &[PathBuf],
    allow_network: bool,
) -> String {
    use std::fmt::Write as _;
    let mut profile = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n\
         (allow file-read*\n\
           (literal \"/\")\n\
           (subpath \"/System\")\n\
           (subpath \"/usr/lib\")\n\
           (subpath \"/usr/bin\")\n\
           (subpath \"/usr/sbin\")\n\
           (subpath \"/usr/share\")\n\
           (subpath \"/usr/include\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/sbin\")\n\
           (subpath \"/Library/Apple\")\n\
           (subpath \"/Library/Developer\")\n\
           (literal \"/Library/Preferences/com.apple.dt.Xcode.plist\")\n\
           (subpath \"/private/var/select\")\n\
           (subpath \"/var/select\")\n\
           (subpath \"/opt/homebrew\")\n\
           (subpath \"/usr/local\")\n\
           (subpath \"/private/var/db/timezone\")\n\
           (subpath \"/var/db/timezone\")\n\
           (literal \"/private/etc/localtime\")\n\
           (literal \"/etc/localtime\")\n\
           (literal \"/private/etc/protocols\")\n\
           (literal \"/private/etc/services\")\n\
           (subpath \"/private/etc/ssl\")\n\
           (subpath \"/etc/ssl\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/random\")\n\
           (literal \"/dev/urandom\")\n\
           (literal \"/dev/dtracehelper\")\n\
           (literal \"/dev/autofs_nowait\")\n\
           (subpath \"/dev/fd\"))\n\
         (allow file-write*\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/dtracehelper\")\n\
           (subpath \"/dev/fd\"))\n\
         (allow file-ioctl\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/dtracehelper\"))\n\
         (allow mach-lookup\n\
           (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n",
    );
    for xcode_dir in macos_xcode_contents_dirs() {
        let esc = seatbelt_escape(&xcode_dir);
        let _ = writeln!(profile, "(allow file-read* (subpath \"{esc}\"))");
    }
    if allow_network {
        profile.push_str(
            "(allow network*)\n\
             (allow file-read*\n\
               (literal \"/private/etc/resolv.conf\")\n\
               (literal \"/etc/resolv.conf\")\n\
               (literal \"/private/etc/hosts\")\n\
               (literal \"/etc/hosts\"))\n\
             (allow mach-lookup\n\
               (global-name \"com.apple.mDNSResponder\")\n\
               (global-name \"com.apple.SystemConfiguration.configd\")\n\
               (global-name \"com.apple.trustd\")\n\
               (global-name \"com.apple.trustd.agent\"))\n",
        );
    }
    for p in extra_ro {
        if p.exists() {
            let rule_kind = if p.is_file() { "literal" } else { "subpath" };
            let esc = seatbelt_escape(p);
            let _ = writeln!(profile, "(allow file-read* ({rule_kind} \"{esc}\"))");
            if let Ok(canon) = p.canonicalize() {
                if canon != *p {
                    let esc_canon = seatbelt_escape(&canon);
                    let _ = writeln!(profile, "(allow file-read* ({rule_kind} \"{esc_canon}\"))");
                }
            }
        }
    }
    let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    for dir in [cwd, cwd_canon.as_path()] {
        let esc = seatbelt_escape(dir);
        let _ = writeln!(profile, "(allow file-read* file-write* (subpath \"{esc}\"))");
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let mut homes = Vec::with_capacity(2);
        if let Ok(canon_home) = home.canonicalize() {
            if canon_home != home {
                homes.push(canon_home);
            }
        }
        homes.push(home);
        for h in &homes {
            for rel in [".ket", ".ssh", ".aws", ".gnupg"] {
                let esc = seatbelt_escape(&h.join(rel));
                let _ = writeln!(
                    profile,
                    "(deny file-read* file-write* (subpath \"{esc}\"))"
                );
            }
            for cred in [".cargo/credentials", ".cargo/credentials.toml"] {
                let esc = seatbelt_escape(&h.join(cred));
                let _ = writeln!(
                    profile,
                    "(deny file-read* file-write* (literal \"{esc}\"))"
                );
            }
        }
    }
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME").map(PathBuf::from) {
        let mut cargo_homes = Vec::with_capacity(2);
        if let Ok(canon_cargo) = cargo_home.canonicalize() {
            if canon_cargo != cargo_home {
                cargo_homes.push(canon_cargo);
            }
        }
        cargo_homes.push(cargo_home);
        for ch in &cargo_homes {
            for cred in ["credentials", "credentials.toml"] {
                let esc = seatbelt_escape(&ch.join(cred));
                let _ = writeln!(
                    profile,
                    "(deny file-read* file-write* (literal \"{esc}\"))"
                );
            }
        }
    }
    profile
}

#[cfg(target_os = "macos")]
fn build_macos_command(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
    is_long_lived: bool,
) -> std::io::Result<(Command, SandboxTelemetry)> {
    if resolve_unix_executable(program, cwd).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Executable not found: {program}"),
        ));
    }
    if caps.backend == SandboxBackend::MacosSeatbelt && !unsafe_unsandboxed {
        let mut extra_ro = collect_toolchain_ro_paths(program, cwd);
        extra_ro.extend(policy.extra_read_paths.iter().cloned());
        let profile = build_seatbelt_profile(cwd, &extra_ro, policy.allow_network);
        let cpu = if is_long_lived {
            policy.max_cpu_secs.max(300)
        } else {
            policy.max_cpu_secs.max(1)
        };
        let nproc = policy.max_processes.max(1);
        let wrapper = format!(
            "ulimit -t {cpu} 2>/dev/null || true; ulimit -u {nproc} 2>/dev/null || true; exec \"$@\""
        );
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args(["-p", &profile, "/bin/sh", "-c", &wrapper, "--", program])
            .args(args)
            .current_dir(cwd);
        apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
        let telemetry = SandboxTelemetry {
            backend: SandboxBackend::MacosSeatbelt.as_str().to_string(),
            enforced: true,
            network_isolated: !policy.allow_network,
            filesystem_isolated: true,
            resource_limited: caps.resource_limits,
            allow_network: policy.allow_network,
            unsafe_unsandboxed: false,
            violations: Vec::new(),
            detail: None,
        };
        Ok((cmd, telemetry))
    } else {
        let mut cmd = Command::new(program);
        cmd.args(args).current_dir(cwd);
        apply_scrubbed_env(&mut cmd, program, cwd, &policy.extra_env);
        let telemetry = SandboxTelemetry {
            backend: SandboxBackend::UnsandboxedFallback.as_str().to_string(),
            enforced: false,
            network_isolated: false,
            filesystem_isolated: false,
            resource_limited: false,
            allow_network: policy.allow_network,
            unsafe_unsandboxed,
            violations: Vec::new(),
            detail: Some(
                "UNTRUSTED/UNVERIFIED: running unsandboxed under \
                 --unsafe-unsandboxed-witnesses fallback because no OS sandbox is available"
                    .to_string(),
            ),
        };
        Ok((cmd, telemetry))
    }
}

#[cfg(target_os = "macos")]
fn execute_macos(
    program: &str,
    args: &[&str],
    cwd: &Path,
    stdin_bytes: Option<&[u8]>,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
) -> std::io::Result<WitnessExecOutput> {
    let (mut cmd, telemetry) =
        build_macos_command(program, args, cwd, policy, caps, unsafe_unsandboxed, false)?;
    let mem_cap = if telemetry.enforced {
        Some(policy.max_memory_bytes)
    } else {
        None
    };
    run_command_with_limits(
        &mut cmd,
        stdin_bytes,
        policy.timeout,
        policy.max_output_bytes,
        mem_cap,
        policy.cancel.as_ref(),
        telemetry,
    )
}

#[cfg(target_os = "macos")]
fn spawn_macos_interactive(
    program: &str,
    args: &[&str],
    cwd: &Path,
    policy: &SandboxPolicy,
    caps: &SandboxCapabilities,
    unsafe_unsandboxed: bool,
) -> Result<SandboxedChild, SandboxSpawnError> {
    let (mut cmd, telemetry) =
        build_macos_command(program, args, cwd, policy, caps, unsafe_unsandboxed, true)
            .map_err(SandboxSpawnError::Io)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = spawn_guarded_command_with_deadline(&mut cmd, Some(Instant::now() + policy.timeout))
        .map_err(SandboxSpawnError::Io)?;
    let stdin = child.stdin.take().ok_or_else(|| {
        SandboxSpawnError::Io(std::io::Error::other("missing child stdin pipe"))
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        SandboxSpawnError::Io(std::io::Error::other("missing child stdout pipe"))
    })?;
    let stderr_reader = child
        .stderr
        .take()
        .map(|stderr| BoundedPipeReader::spawn(stderr, 4096));
    let (stdout_rx, reader_thread) = spawn_stdout_line_reader(stdout);
    Ok(SandboxedChild {
        inner: SandboxedChildInner::Unix {
            child,
            killed: false,
        },
        stdin: Some(Box::new(stdin)),
        writer: None,
        stdout_rx,
        stderr_reader,
        _reader_thread: Some(reader_thread),
        telemetry,
    })
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if !rest.starts_with("UNC\\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Derive a deterministic, workspace-scoped Windows `AppContainer` profile name
/// (`<= 64` UTF-16 code units as required by `CreateAppContainerProfile`).
///
/// Distinct workspaces and distinct network modes (`nonet` vs `net`) always map to
/// distinct `AppContainer` SIDs so NTFS ACL grants for one workspace never grant access
/// to another workspace.
#[cfg(any(windows, test))]
fn windows_workspace_profile_name(cwd: &Path, allow_network: bool) -> String {
    let clean = strip_windows_verbatim_prefix(
        &cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf()),
    );
    let normalized = clean.to_string_lossy().to_ascii_lowercase();
    let mode = if allow_network { "net" } else { "nonet" };
    let mut hasher = Sha256::new();
    hasher.update(b"ket.appcontainer.workspace.v2\0");
    hasher.update(mode.as_bytes());
    hasher.update([0]);
    hasher.update(normalized.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("ket.ws.v2.{mode}.{}", &digest[..24])
}

#[cfg(windows)]
mod win_impl {
    use super::{
        collect_safe_cargo_ro_paths, is_cargo_home_dir, spawn_stdout_line_reader,
        strip_windows_verbatim_prefix, windows_workspace_profile_name, BoundedPipeReader,
        BoundedStdinWriter, SandboxBackend, SandboxCapabilities, SandboxPolicy, SandboxSpawnError,
        SandboxedChild, SandboxedChildInner, WitnessExecOutput, PIPE_DRAIN_AFTER_EXIT_TIMEOUT,
        PIPE_DRAIN_AFTER_KILL_TIMEOUT, SAFE_BOOTSTRAP_ENV_KEYS, STDIN_JOIN_TIMEOUT,
    };
    use ket_core::SandboxTelemetry;
    use std::collections::{BTreeSet, HashMap};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};
    use win_custody::{
        anonymous_pipe, null_device, AppContainerAccess, AppContainerProfile, Job, JobLimits,
        Launch, WaitOutcome,
    };

    fn profile_init_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn with_appcontainer_lock<T>(f: impl FnOnce() -> T) -> T {
        let _guard = profile_init_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file_lock = std::env::var_os("LOCALAPPDATA").and_then(|dir| {
            let lock_dir = PathBuf::from(dir).join("ket");
            let _ = std::fs::create_dir_all(&lock_dir);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_dir.join("appcontainer.lock"))
                .ok()?;
            let _ = file.lock();
            Some(file)
        });
        f()
    }

    const fn access_tag(access: AppContainerAccess) -> u8 {
        match access {
            AppContainerAccess::Read => 1,
            AppContainerAccess::ReadWrite => 2,
            AppContainerAccess::ReadExecute => 3,
            AppContainerAccess::ReadWriteExecute => 4,
            _ => 0,
        }
    }

    struct ActiveProfileEntry {
        profile: Arc<AppContainerProfile>,
        refcount: usize,
        /// `(path, access_tag)` pairs already verified during this active workspace session.
        checked_access: BTreeSet<(PathBuf, u8)>,
        /// Paths where this session actually wrote a new NTFS ACE (`ensure_path_access == Ok(true)`)
        /// that must be revoked on teardown.
        modified_acl_paths: BTreeSet<PathBuf>,
    }

    fn active_profiles() -> &'static Mutex<HashMap<String, ActiveProfileEntry>> {
        static PROFILES: OnceLock<Mutex<HashMap<String, ActiveProfileEntry>>> = OnceLock::new();
        PROFILES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn icacls_exe_path() -> PathBuf {
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("SYSTEMROOT"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        sys_root.join(r"System32\icacls.exe")
    }

    fn revoke_sid_acl_from_path(path: &Path, sid_string: &str) {
        if path == Path::new(r"\\.\NUL") || !path.exists() {
            return;
        }
        let sid_arg = format!("*{sid_string}");
        let _ = Command::new(icacls_exe_path())
            .arg(path)
            .args(["/remove:g", &sid_arg, "/Q", "/C"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// Reference-counted RAII lease for a per-workspace Windows `AppContainer` profile.
    ///
    /// When the last active lease for a workspace drops, every temporary NTFS ACE added by
    /// this session is revoked via `icacls /remove:g *<SID>` and the `AppContainer` profile is
    /// deleted so neither ACL grants nor profiles leak across workspaces.
    pub(super) struct AppContainerLease {
        name: String,
        profile: Option<Arc<AppContainerProfile>>,
    }

    impl AppContainerLease {
        fn acquire(cwd: &Path, allow_network: bool) -> Result<Self, String> {
            let name = windows_workspace_profile_name(cwd, allow_network);
            with_appcontainer_lock(|| {
                {
                    let mut map = active_profiles()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(entry) = map.get_mut(&name) {
                        entry.refcount = entry.refcount.saturating_add(1);
                        return Ok(Self {
                            name,
                            profile: Some(Arc::clone(&entry.profile)),
                        });
                    }
                }

                let mut last_err = String::new();
                for attempt in 0..8u64 {
                    let res = if allow_network {
                        AppContainerProfile::create_or_open_with_capabilities(
                            &name,
                            "Ket Witness Sandbox (Workspace, Network Authorized)",
                            "Workspace-isolated witness sandbox with authorized outbound network access",
                            &["internetClient", "privateNetworkClientServer"],
                        )
                    } else {
                        AppContainerProfile::create_or_open(
                            &name,
                            "Ket Witness Sandbox (Workspace, Network Denied)",
                            "Workspace-isolated witness sandbox with outbound network denied",
                        )
                    };
                    match res {
                        Ok(profile) => {
                            let arc = Arc::new(profile);
                            let mut map = active_profiles()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            map.insert(
                                name.clone(),
                                ActiveProfileEntry {
                                    profile: Arc::clone(&arc),
                                    refcount: 1,
                                    checked_access: BTreeSet::new(),
                                    modified_acl_paths: BTreeSet::new(),
                                },
                            );
                            return Ok(Self {
                                name,
                                profile: Some(arc),
                            });
                        }
                        Err(e) => {
                            last_err = format!("AppContainer profile error: {e}");
                            thread::sleep(Duration::from_millis(25 * (attempt + 1)));
                        }
                    }
                }
                Err(last_err)
            })
        }

        fn profile(&self) -> &AppContainerProfile {
            self.profile
                .as_deref()
                .expect("AppContainerLease profile active until drop")
        }

        fn ensure_path_access(&self, path: &Path, access: AppContainerAccess) -> io::Result<()> {
            let key = (path.to_path_buf(), access_tag(access));
            {
                let map = active_profiles()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if map
                    .get(&self.name)
                    .is_some_and(|e| e.checked_access.contains(&key))
                {
                    return Ok(());
                }
            }
            with_appcontainer_lock(|| {
                {
                    let map = active_profiles()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if map
                        .get(&self.name)
                        .is_some_and(|e| e.checked_access.contains(&key))
                    {
                        return Ok(());
                    }
                }
                let profile = self.profile();
                let mut last_err = None;
                for attempt in 0..4u64 {
                    match profile.ensure_path_access(path, access) {
                        Ok(wrote_ace) => {
                            let mut map = active_profiles()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(entry) = map.get_mut(&self.name) {
                                entry.checked_access.insert(key);
                                if wrote_ace {
                                    entry.modified_acl_paths.insert(path.to_path_buf());
                                }
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            last_err = Some(e);
                            thread::sleep(Duration::from_millis(50 * (attempt + 1)));
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| io::Error::other("ensure_path_access failed")))
            })
        }
    }

    impl Drop for AppContainerLease {
        fn drop(&mut self) {
            self.profile = None;
            with_appcontainer_lock(|| {
                let removed = {
                    let mut map = active_profiles()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let should_remove = map.get_mut(&self.name).is_some_and(|entry| {
                        entry.refcount = entry.refcount.saturating_sub(1);
                        entry.refcount == 0
                    });
                    if should_remove {
                        map.remove(&self.name)
                    } else {
                        None
                    }
                };
                if let Some(entry) = removed {
                    if let Ok(sid) = entry.profile.sid_string() {
                        for path in entry.modified_acl_paths.into_iter().rev() {
                            revoke_sid_acl_from_path(&path, &sid);
                        }
                    }
                    if let Ok(profile) = Arc::try_unwrap(entry.profile) {
                        let _ = profile.delete();
                    }
                }
            });
        }
    }

    fn cmd_exe_path() -> PathBuf {
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("SYSTEMROOT"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        sys_root.join(r"System32\cmd.exe")
    }

    fn resolve_windows_executable(
        program: &str,
        cwd: &Path,
        lease: Option<&AppContainerLease>,
    ) -> io::Result<(PathBuf, Vec<String>, Option<String>)> {
        let candidates = find_windows_executables(program, cwd);
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Executable not found on PATH: {program}"),
            ));
        }

        let mut acl_error: Option<String> = None;
        let chosen = if let Some(lease) = lease {
            let mut accessible = None;
            for cand in &candidates {
                match ensure_executable_accessible_in_app_container(lease, cand, cwd) {
                    Ok(runnable) => {
                        accessible = Some(runnable);
                        break;
                    }
                    Err(reason) => {
                        if acl_error.is_none() {
                            acl_error = Some(reason);
                        }
                    }
                }
            }
            if let Some(exe) = accessible {
                acl_error = None;
                exe
            } else {
                candidates[0].clone()
            }
        } else {
            candidates[0].clone()
        };

        let is_batch = chosen
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
        if is_batch {
            let prefix = vec![
                "/d".to_string(),
                "/c".to_string(),
                chosen.to_string_lossy().into_owned(),
            ];
            Ok((cmd_exe_path(), prefix, acl_error))
        } else {
            Ok((chosen, Vec::new(), acl_error))
        }
    }

    fn find_windows_executables(program: &str, cwd: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let path = Path::new(program);
        let extensions: &[&str] = if path.extension().is_some() {
            &[""]
        } else {
            &[".exe", ".cmd", ".bat", ""]
        };
        if path.components().count() > 1 {
            let base = if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            };
            for ext in extensions {
                let candidate = if ext.is_empty() {
                    base.clone()
                } else {
                    PathBuf::from(format!("{}{ext}", base.display()))
                };
                if candidate.is_file() {
                    found.push(candidate);
                    break;
                }
            }
            return found;
        }
        let Some(path_env) = std::env::var_os("PATH").or_else(|| std::env::var_os("Path")) else {
            return found;
        };
        for dir in std::env::split_paths(&path_env) {
            for ext in extensions {
                let candidate = dir.join(format!("{program}{ext}"));
                if let Ok(meta) = candidate.metadata() {
                    if meta.len() == 0 && dir.ends_with("Microsoft/WindowsApps") {
                        continue;
                    }
                    if meta.is_file() && !found.contains(&candidate) {
                        found.push(candidate);
                    }
                }
            }
        }
        found
    }

    fn is_windows_system_dir(path: &Path) -> bool {
        let norm = path.to_string_lossy().to_ascii_lowercase();
        let sys_root = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".to_string())
            .to_ascii_lowercase();
        norm == sys_root || norm.starts_with(&format!("{sys_root}\\"))
    }

    fn has_sibling_dlls(exe: &Path) -> bool {
        let Some(parent) = exe.parent() else {
            return true;
        };
        let Ok(entries) = std::fs::read_dir(parent) else {
            return true;
        };
        entries.flatten().any(|entry| {
            entry
                .path()
                .extension()
                .and_then(OsStr::to_str)
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
        })
    }

    fn stage_standalone_exe_for_app_container(
        lease: &AppContainerLease,
        exe: &Path,
    ) -> Result<PathBuf, String> {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA unset".to_string())?;
        let cache_dir = local_app_data.join("ket").join("sandbox-runtime");
        std::fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        lease
            .ensure_path_access(&cache_dir, AppContainerAccess::ReadExecute)
            .map_err(|e| e.to_string())?;
        let meta = std::fs::metadata(exe).map_err(|e| e.to_string())?;
        let stem = exe
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or("runtime");
        let ext = exe
            .extension()
            .and_then(OsStr::to_str)
            .unwrap_or("exe");
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let staged = cache_dir.join(format!("{stem}-{}-{mtime}.{ext}", meta.len()));
        if !staged.is_file() {
            let tmp = cache_dir.join(format!(
                "{stem}-{}-{}.{ext}.tmp",
                std::process::id(),
                mtime
            ));
            std::fs::copy(exe, &tmp).map_err(|e| e.to_string())?;
            if std::fs::rename(&tmp, &staged).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
        lease
            .ensure_path_access(&staged, AppContainerAccess::ReadExecute)
            .map_err(|e| e.to_string())?;
        Ok(staged)
    }

    fn ensure_executable_accessible_in_app_container(
        lease: &AppContainerLease,
        exe: &Path,
        cwd: &Path,
    ) -> Result<PathBuf, String> {
        if let Some(py_home) = super::pyvenv_home_dir(exe) {
            if !is_windows_system_dir(&py_home) {
                if let Err(err) =
                    lease.ensure_path_access(&py_home, AppContainerAccess::ReadExecute)
                {
                    return Err(format!(
                        "Windows AppContainer cannot execute venv '{}' because its base Python directory '{}' does not grant ALL APPLICATION PACKAGES (S-1-15-2-1) read/execute access ({err}). \
                         Grant access (e.g. `icacls \"{}\" /grant \"*S-1-15-2-1:(OI)(CI)(RX)\"`), use a user-installed Python, or pass --unsafe-unsandboxed-witnesses.",
                        exe.display(),
                        py_home.display(),
                        py_home.display()
                    ));
                }
            }
        }
        if exe.starts_with(cwd) || is_windows_system_dir(exe) {
            return Ok(exe.to_path_buf());
        }
        if let Some(target_dir) = safe_windows_toolchain_root(exe) {
            let acl_err = match lease.ensure_path_access(&target_dir, AppContainerAccess::ReadExecute)
            {
                Ok(()) => match lease.ensure_path_access(exe, AppContainerAccess::ReadExecute) {
                    Ok(()) => return Ok(exe.to_path_buf()),
                    Err(err) => err.to_string(),
                },
                Err(err) => {
                    if !has_sibling_dlls(exe)
                        && exe
                            .extension()
                            .and_then(OsStr::to_str)
                            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                    {
                        if let Ok(staged) = stage_standalone_exe_for_app_container(lease, exe) {
                            return Ok(staged);
                        }
                    }
                    err.to_string()
                }
            };
            return Err(format!(
                "Windows AppContainer cannot execute '{}' because '{}' does not grant ALL APPLICATION PACKAGES (S-1-15-2-1) read/execute access ({acl_err}). \
                 Grant access (e.g. `icacls \"{}\" /grant \"*S-1-15-2-1:(OI)(CI)(RX)\"`), use a user-installed runtime, or pass --unsafe-unsandboxed-witnesses.",
                exe.display(),
                target_dir.display(),
                target_dir.display()
            ));
        }

        if lease
            .ensure_path_access(exe, AppContainerAccess::ReadExecute)
            .is_ok()
        {
            return Ok(exe.to_path_buf());
        }
        if !has_sibling_dlls(exe)
            && exe
                .extension()
                .and_then(OsStr::to_str)
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            if let Ok(staged) = stage_standalone_exe_for_app_container(lease, exe) {
                return Ok(staged);
            }
        }
        Err(format!(
            "Windows AppContainer cannot execute '{}' without granting broad parent directory access. \
             Install the runtime in a dedicated subdirectory or pass --unsafe-unsandboxed-witnesses.",
            exe.display()
        ))
    }

    pub(super) fn safe_windows_toolchain_root(exe: &Path) -> Option<PathBuf> {
        let parent = exe.parent()?;
        let root = if parent
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|n| n.eq_ignore_ascii_case("bin") || n.eq_ignore_ascii_case("Scripts"))
        {
            parent.parent().unwrap_or(parent)
        } else {
            parent
        };
        if is_windows_system_dir(root) {
            return None;
        }
        if is_cargo_home_dir(root) {
            if parent != root
                && parent
                    .file_name()
                    .and_then(OsStr::to_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
                && parent.is_dir()
            {
                return Some(parent.to_path_buf());
            }
            return None;
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            let clean_parent = parent
                .canonicalize()
                .map_or_else(|_| parent.to_path_buf(), |p| strip_windows_verbatim_prefix(&p));
            let clean_profile = profile
                .canonicalize()
                .map_or_else(|_| profile.clone(), |p| strip_windows_verbatim_prefix(&p));
            if parent == profile || clean_parent == clean_profile {
                return None;
            }
            let clean_root = root
                .canonicalize()
                .map_or_else(|_| root.to_path_buf(), |p| strip_windows_verbatim_prefix(&p));
            if root == profile || clean_root == clean_profile {
                return parent.is_dir().then(|| parent.to_path_buf());
            }
        }
        root.parent()?;
        root.is_dir().then(|| root.to_path_buf())
    }

    fn grant_app_container_paths(
        lease: &AppContainerLease,
        exe: &Path,
        program: &str,
        cwd: &Path,
        extra_read_paths: &[PathBuf],
    ) {
        let _ = lease.ensure_path_access(cwd, AppContainerAccess::ReadWriteExecute);
        if let Ok(canon) = cwd.canonicalize() {
            let clean = strip_windows_verbatim_prefix(&canon);
            if clean != cwd {
                let _ = lease.ensure_path_access(&clean, AppContainerAccess::ReadWriteExecute);
            }
        }
        let _ = lease.ensure_path_access(Path::new(r"\\.\NUL"), AppContainerAccess::ReadWrite);

        let mut ro_roots = BTreeSet::new();
        if let Some(root) = safe_windows_toolchain_root(exe) {
            ro_roots.insert(root);
        }
        if let Ok(canon) = exe.canonicalize() {
            if let Some(root) = safe_windows_toolchain_root(&strip_windows_verbatim_prefix(&canon))
            {
                ro_roots.insert(root);
            }
        }
        let prog_lower = Path::new(program)
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or(program)
            .to_ascii_lowercase();
        if matches!(prog_lower.as_str(), "cargo" | "rustc" | "rustfmt") {
            if let Some(val) = std::env::var_os("RUSTUP_HOME") {
                let p = PathBuf::from(val);
                if p.is_dir() {
                    ro_roots.insert(p);
                }
            }
            if let Some(val) = std::env::var_os("CARGO_HOME") {
                let p = PathBuf::from(val);
                if p.is_dir() {
                    collect_safe_cargo_ro_paths(&p, &mut ro_roots);
                }
            }
            if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
                let rustup = home.join(".rustup");
                if rustup.is_dir() {
                    ro_roots.insert(rustup);
                }
                let cargo = home.join(".cargo");
                if cargo.is_dir() {
                    collect_safe_cargo_ro_paths(&cargo, &mut ro_roots);
                }
            }
        }
        for extra in extra_read_paths {
            if extra.exists() {
                ro_roots.insert(extra.clone());
                if let Ok(canon) = extra.canonicalize() {
                    let clean = strip_windows_verbatim_prefix(&canon);
                    if clean != *extra {
                        ro_roots.insert(clean);
                    }
                }
            }
        }
        for path in ro_roots {
            if !path.starts_with(cwd) && !is_windows_system_dir(&path) {
                let _ = lease.ensure_path_access(&path, AppContainerAccess::ReadExecute);
            }
        }
    }

    pub(super) fn probe_windows() -> SandboxCapabilities {
        let mut details = Vec::new();
        let test_limits = JobLimits::new()
            .kill_on_close(true)
            .die_on_unhandled_exception(true)
            .active_processes(16)
            .process_memory(256 * 1024 * 1024)
            .job_memory(512 * 1024 * 1024)
            .job_user_time(Duration::from_secs(5));
        let has_job = match Job::create(&test_limits) {
            Ok(job) => {
                details.push(
                    "Win32 Job Objects active (kill-on-close, memory, process, CPU limits)"
                        .to_string(),
                );
                Some(job)
            }
            Err(e) => {
                details.push(format!("Win32 Job Object creation failed: {e}"));
                None
            }
        };

        let app_container_ok = if let Some(ref job) = has_job {
            let probe_name = format!("ket.ws.v2.probe.{}", std::process::id());
            let created_profile = with_appcontainer_lock(|| {
                let mut last_err = String::new();
                for attempt in 0..8u64 {
                    match AppContainerProfile::create_or_open(
                        &probe_name,
                        "Ket Witness Sandbox Probe",
                        "Ephemeral probe profile for Windows AppContainer verification",
                    ) {
                        Ok(profile) => return Ok(profile),
                        Err(e) => {
                            last_err = format!("AppContainer profile error: {e}");
                            thread::sleep(Duration::from_millis(25 * (attempt + 1)));
                        }
                    }
                }
                Err(last_err)
            });
            match created_profile {
                Ok(profile) => {
                    let cmd_exe = cmd_exe_path();
                    let probe_run = (|| -> io::Result<bool> {
                        let null_in = null_device()?;
                        let null_out = null_device()?;
                        let null_err = null_device()?;
                        let mut launch = Launch::new(&cmd_exe);
                        launch
                            .args(["/d", "/c", "exit 0"])
                            .stdin(&null_in)
                            .stdout(&null_out)
                            .stderr(&null_err)
                            .app_container(&profile);
                        let proc = launch.spawn_in_job(job)?;
                        let outcome = proc.wait(Some(Duration::from_secs(5)))?;
                        Ok(outcome == WaitOutcome::Signaled && proc.exit_code()? == Some(0))
                    })();
                    let _ = with_appcontainer_lock(|| profile.delete());
                    match probe_run {
                        Ok(true) => {
                            details.push(
                                "Windows AppContainer active (per-workspace SID network + filesystem isolation)"
                                    .to_string(),
                            );
                            true
                        }
                        Ok(false) => {
                            details.push("Windows AppContainer probe exited non-zero".to_string());
                            false
                        }
                        Err(e) => {
                            details.push(format!("Windows AppContainer probe failed: {e}"));
                            false
                        }
                    }
                }
                Err(e) => {
                    details.push(e);
                    false
                }
            }
        } else {
            false
        };

        if app_container_ok && has_job.is_some() {
            SandboxCapabilities {
                os: "windows".to_string(),
                backend: SandboxBackend::WindowsAppContainerJob,
                network_isolation: true,
                filesystem_isolation: true,
                resource_limits: true,
                kill_on_close: true,
                details,
            }
        } else if has_job.is_some() {
            SandboxCapabilities {
                os: "windows".to_string(),
                backend: SandboxBackend::WindowsJobObject,
                network_isolation: false,
                filesystem_isolation: false,
                resource_limits: true,
                kill_on_close: true,
                details,
            }
        } else {
            SandboxCapabilities {
                os: "windows".to_string(),
                backend: SandboxBackend::UnsandboxedFallback,
                network_isolation: false,
                filesystem_isolation: false,
                resource_limits: false,
                kill_on_close: false,
                details,
            }
        }
    }

    fn windows_msvc_env() -> Option<(PathBuf, String)> {
        static CACHED: OnceLock<Option<(PathBuf, String)>> = OnceLock::new();
        CACHED
            .get_or_init(|| {
                let pf_roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"]
                    .iter()
                    .filter_map(std::env::var_os)
                    .map(PathBuf::from)
                    .collect();
                let mut linker = None;
                let mut vc_lib = None;
                'outer: for pf in &pf_roots {
                    let vs_root = pf.join("Microsoft Visual Studio");
                    let Ok(years) = std::fs::read_dir(&vs_root) else {
                        continue;
                    };
                    let mut year_dirs: Vec<PathBuf> =
                        years.flatten().map(|e| e.path()).collect();
                    year_dirs.sort();
                    year_dirs.reverse();
                    for year in year_dirs {
                        let Ok(editions) = std::fs::read_dir(&year) else {
                            continue;
                        };
                        for ed in editions.flatten() {
                            let msvc = ed.path().join("VC").join("Tools").join("MSVC");
                            let Ok(vers) = std::fs::read_dir(&msvc) else {
                                continue;
                            };
                            let mut ver_dirs: Vec<PathBuf> =
                                vers.flatten().map(|e| e.path()).collect();
                            ver_dirs.sort();
                            ver_dirs.reverse();
                            for ver in ver_dirs {
                                let cand = ver
                                    .join("bin")
                                    .join("Hostx64")
                                    .join("x64")
                                    .join("link.exe");
                                let lib = ver.join("lib").join("x64");
                                if cand.is_file() && lib.is_dir() {
                                    linker = Some(cand);
                                    vc_lib = Some(lib);
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
                let (linker, vc_lib) = (linker?, vc_lib?);
                let mut lib_parts = vec![vc_lib.to_string_lossy().into_owned()];
                'sdk: for pf in &pf_roots {
                    let sdk_root = pf.join("Windows Kits").join("10").join("Lib");
                    let Ok(sdks) = std::fs::read_dir(&sdk_root) else {
                        continue;
                    };
                    let mut sdk_dirs: Vec<PathBuf> =
                        sdks.flatten().map(|e| e.path()).collect();
                    sdk_dirs.sort();
                    sdk_dirs.reverse();
                    for sdk in sdk_dirs {
                        let um = sdk.join("um").join("x64");
                        let ucrt = sdk.join("ucrt").join("x64");
                        if um.is_dir() && ucrt.is_dir() {
                            lib_parts.push(um.to_string_lossy().into_owned());
                            lib_parts.push(ucrt.to_string_lossy().into_owned());
                            break 'sdk;
                        }
                    }
                }
                Some((linker, lib_parts.join(";")))
            })
            .clone()
    }

    fn apply_windows_scrubbed_env(
        launch: &mut Launch<'_>,
        program: &str,
        effective_cwd: &Path,
        policy: &SandboxPolicy,
        use_app_container: bool,
    ) {
        launch.env_clear();
        for key in SAFE_BOOTSTRAP_ENV_KEYS {
            if let Ok(val) = std::env::var(key) {
                launch.env(key, val);
            }
        }
        launch
            .env("TMP", effective_cwd)
            .env("TEMP", effective_cwd)
            .env("TMPDIR", effective_cwd)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        for (k, v) in &policy.extra_env {
            launch.env(k, v);
        }
        if use_app_container {
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                launch.env("LOCALAPPDATA", local_app_data);
            }
        } else {
            launch.env("LOCALAPPDATA", effective_cwd);
        }
        let prog_stem = Path::new(program)
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or(program)
            .to_ascii_lowercase();
        if use_app_container && prog_stem == "node" {
            launch.env(
                "NODE_OPTIONS",
                "--preserve-symlinks --preserve-symlinks-main",
            );
        }
        if matches!(prog_stem.as_str(), "cargo" | "rustc" | "rustfmt") {
            let host_profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
            if let Some(rustup) = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .or_else(|| host_profile.as_ref().map(|h| h.join(".rustup")))
            {
                launch.env("RUSTUP_HOME", rustup);
            }
            if let Some(cargo) = std::env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| host_profile.as_ref().map(|h| h.join(".cargo")))
            {
                if !policy
                    .extra_env
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("CARGO_HOME"))
                {
                    launch.env("CARGO_HOME", cargo);
                }
            }
            launch.env("CARGO_TARGET_DIR", effective_cwd.join("target"));
            if use_app_container {
                if let Some((linker, lib_env)) = windows_msvc_env() {
                    if std::env::var_os("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER").is_none() {
                        launch.env("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER", &linker);
                    }
                    if std::env::var_os("LIB").is_none() {
                        launch.env("LIB", &lib_env);
                    }
                    if let Some(linker_dir) = linker.parent() {
                        let base_path = std::env::var("PATH")
                            .or_else(|_| std::env::var("Path"))
                            .unwrap_or_default();
                        let combined = if base_path.is_empty() {
                            linker_dir.to_string_lossy().into_owned()
                        } else {
                            format!("{};{base_path}", linker_dir.display())
                        };
                        launch.env("PATH", &combined);
                    }
                }
            }
            for key in [
                "VCINSTALLDIR",
                "VCToolsInstallDir",
                "VSINSTALLDIR",
                "WindowsSdkDir",
                "LIB",
                "INCLUDE",
            ] {
                if let Ok(val) = std::env::var(key) {
                    launch.env(key, val);
                }
            }
        }
    }

    pub(super) fn spawn_windows_interactive(
        program: &str,
        args: &[&str],
        cwd: &Path,
        policy: &SandboxPolicy,
        caps: &SandboxCapabilities,
        unsafe_unsandboxed: bool,
    ) -> Result<SandboxedChild, SandboxSpawnError> {
        let mut use_app_container =
            caps.backend == SandboxBackend::WindowsAppContainerJob && !unsafe_unsandboxed;
        let use_job = matches!(
            caps.backend,
            SandboxBackend::WindowsAppContainerJob | SandboxBackend::WindowsJobObject
        );

        let effective_cwd = cwd
            .canonicalize()
            .map_or_else(|_| cwd.to_path_buf(), |p| strip_windows_verbatim_prefix(&p));

        let mut lease = if use_app_container {
            Some(
                AppContainerLease::acquire(&effective_cwd, policy.allow_network)
                    .map_err(|e| SandboxSpawnError::Io(io::Error::other(e)))?,
            )
        } else {
            None
        };

        let (exe, prefix_args, acl_error) =
            resolve_windows_executable(program, cwd, lease.as_ref())
                .map_err(SandboxSpawnError::Io)?;
        let effective_unsafe = if let Some(reason) = acl_error {
            let needs_ac = (policy.require_network_isolation && !policy.allow_network)
                || policy.require_filesystem_isolation;
            if needs_ac && !policy.unsafe_allow_unsandboxed {
                return Err(SandboxSpawnError::Unavailable {
                    message: reason.clone(),
                    telemetry: SandboxTelemetry {
                        backend: SandboxBackend::WindowsJobObject.as_str().to_string(),
                        enforced: false,
                        network_isolated: false,
                        filesystem_isolated: false,
                        resource_limited: use_job,
                        allow_network: policy.allow_network,
                        unsafe_unsandboxed: false,
                        violations: vec![ket_core::SandboxViolationKind::SandboxUnavailable],
                        detail: Some(reason),
                    },
                });
            }
            use_app_container = false;
            lease = None;
            true
        } else {
            unsafe_unsandboxed
        };

        let limits = JobLimits::new()
            .kill_on_close(true)
            .die_on_unhandled_exception(true)
            .active_processes(policy.max_processes.max(1))
            .process_memory(usize::try_from(policy.max_memory_bytes).unwrap_or(usize::MAX))
            .job_memory(usize::try_from(policy.max_memory_bytes).unwrap_or(usize::MAX))
            .job_user_time(Duration::from_secs(policy.max_cpu_secs.max(600)));

        let job = if use_job {
            Some(Job::create(&limits).map_err(SandboxSpawnError::Io)?)
        } else {
            None
        };

        if let Some(ref active_lease) = lease {
            grant_app_container_paths(
                active_lease,
                &exe,
                program,
                &effective_cwd,
                &policy.extra_read_paths,
            );
            if effective_cwd != cwd {
                let _ =
                    active_lease.ensure_path_access(cwd, AppContainerAccess::ReadWriteExecute);
            }
        }

        let (in_read, in_write) = anonymous_pipe().map_err(SandboxSpawnError::Io)?;
        let (out_read, out_write) = anonymous_pipe().map_err(SandboxSpawnError::Io)?;
        let null_err = null_device().map_err(SandboxSpawnError::Io)?;

        let mut launch = Launch::new(&exe);
        launch
            .args(&prefix_args)
            .args(args)
            .current_dir(&effective_cwd);
        apply_windows_scrubbed_env(&mut launch, program, &effective_cwd, policy, use_app_container);
        launch.stdin(&in_read).stdout(&out_write).stderr(&null_err);
        if let Some(ref active_lease) = lease {
            launch.app_container(active_lease.profile());
        }

        let proc = if let Some(ref j) = job {
            launch.spawn_in_job(j).map_err(SandboxSpawnError::Io)?
        } else {
            launch.spawn().map_err(SandboxSpawnError::Io)?
        };
        drop(launch);

        drop(in_read);
        drop(out_write);
        drop(null_err);

        let stdin_file = File::from(in_write);
        let stdout_file = File::from(out_read);
        let (stdout_rx, reader_thread) = spawn_stdout_line_reader(stdout_file);

        let backend = if use_app_container {
            SandboxBackend::WindowsAppContainerJob
        } else if use_job {
            SandboxBackend::WindowsJobObject
        } else {
            SandboxBackend::UnsandboxedFallback
        };

        let telemetry = SandboxTelemetry {
            backend: backend.as_str().to_string(),
            enforced: use_app_container && use_job && !effective_unsafe,
            network_isolated: use_app_container && !policy.allow_network,
            filesystem_isolated: use_app_container,
            resource_limited: use_job,
            allow_network: policy.allow_network,
            unsafe_unsandboxed: effective_unsafe,
            violations: Vec::new(),
            detail: if effective_unsafe {
                Some(
                    "UNTRUSTED/UNVERIFIED: running with --unsafe-unsandboxed-witnesses fallback \
                     because AppContainer isolation is unavailable"
                        .to_string(),
                )
            } else {
                None
            },
        };

        Ok(SandboxedChild {
            inner: SandboxedChildInner::Windows { proc, job, lease },
            stdin: Some(Box::new(stdin_file)),
            writer: None,
            stdout_rx,
            stderr_reader: None,
            _reader_thread: Some(reader_thread),
            telemetry,
        })
    }

    pub(super) fn execute_windows(
        program: &str,
        args: &[&str],
        cwd: &Path,
        stdin_bytes: Option<&[u8]>,
        policy: &SandboxPolicy,
        caps: &SandboxCapabilities,
        unsafe_unsandboxed: bool,
    ) -> io::Result<WitnessExecOutput> {
        let setup_start = Instant::now();
        let mut use_app_container =
            caps.backend == SandboxBackend::WindowsAppContainerJob && !unsafe_unsandboxed;
        let use_job = matches!(
            caps.backend,
            SandboxBackend::WindowsAppContainerJob | SandboxBackend::WindowsJobObject
        );

        let effective_cwd = cwd
            .canonicalize()
            .map_or_else(|_| cwd.to_path_buf(), |p| strip_windows_verbatim_prefix(&p));

        let mut lease = if use_app_container {
            Some(
                AppContainerLease::acquire(&effective_cwd, policy.allow_network)
                    .map_err(io::Error::other)?,
            )
        } else {
            None
        };

        let (exe, prefix_args, acl_error) =
            resolve_windows_executable(program, cwd, lease.as_ref())?;
        let effective_unsafe = if let Some(reason) = acl_error {
            let needs_ac = (policy.require_network_isolation && !policy.allow_network)
                || policy.require_filesystem_isolation;
            if needs_ac && !policy.unsafe_allow_unsandboxed {
                return Ok(WitnessExecOutput {
                    success: false,
                    exit_code: None,
                    timed_out: false,
                    cancelled: false,
                    status_desc: reason.clone(),
                    stdout: String::new(),
                    stderr: reason.clone(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    stdout_total_bytes: 0,
                    stderr_total_bytes: 0,
                    telemetry: SandboxTelemetry {
                        backend: SandboxBackend::WindowsJobObject.as_str().to_string(),
                        enforced: false,
                        network_isolated: false,
                        filesystem_isolated: false,
                        resource_limited: use_job,
                        allow_network: policy.allow_network,
                        unsafe_unsandboxed: false,
                        violations: vec![ket_core::SandboxViolationKind::SandboxUnavailable],
                        detail: Some(reason),
                    },
                });
            }
            use_app_container = false;
            lease = None;
            true
        } else {
            unsafe_unsandboxed
        };

        let limits = JobLimits::new()
            .kill_on_close(true)
            .die_on_unhandled_exception(true)
            .active_processes(policy.max_processes.max(1))
            .process_memory(usize::try_from(policy.max_memory_bytes).unwrap_or(usize::MAX))
            .job_memory(usize::try_from(policy.max_memory_bytes).unwrap_or(usize::MAX))
            .job_user_time(Duration::from_secs(policy.max_cpu_secs.max(1)));

        let job = if use_job {
            Some(Job::create(&limits)?)
        } else {
            None
        };

        if let Some(ref active_lease) = lease {
            grant_app_container_paths(
                active_lease,
                &exe,
                program,
                &effective_cwd,
                &policy.extra_read_paths,
            );
            if effective_cwd != cwd {
                let _ =
                    active_lease.ensure_path_access(cwd, AppContainerAccess::ReadWriteExecute);
            }
        }

        let (out_read, out_write) = anonymous_pipe()?;
        let (err_read, err_write) = anonymous_pipe()?;
        let (stdin_read_pipe, stdin_write_pipe, null_in) = if stdin_bytes.is_some() {
            let (r, w) = anonymous_pipe()?;
            (Some(r), Some(w), None)
        } else {
            (None, None, Some(null_device()?))
        };

        let mut launch = Launch::new(&exe);
        launch.args(&prefix_args).args(args).current_dir(&effective_cwd);
        apply_windows_scrubbed_env(&mut launch, program, &effective_cwd, policy, use_app_container);
        if let Some(ref in_r) = stdin_read_pipe {
            launch.stdin(in_r);
        } else if let Some(ref null_in) = null_in {
            launch.stdin(null_in);
        }
        launch.stdout(&out_write).stderr(&err_write);
        if let Some(ref active_lease) = lease {
            launch.app_container(active_lease.profile());
        }

        let proc = if let Some(ref j) = job {
            launch.spawn_in_job(j)?
        } else {
            launch.spawn()?
        };
        drop(launch);

        drop(out_write);
        drop(err_write);
        drop(stdin_read_pipe);
        drop(null_in);

        let in_writer = stdin_bytes
            .zip(stdin_write_pipe)
            .map(|(bytes, in_w)| BoundedStdinWriter::spawn(File::from(in_w), bytes.to_vec()));
        let out_reader = BoundedPipeReader::spawn(File::from(out_read), policy.max_output_bytes);
        let err_reader = BoundedPipeReader::spawn(File::from(err_read), policy.max_output_bytes);

        let start = Instant::now();
        let setup_elapsed = setup_start.elapsed();
        let mut timed_out = false;
        let mut cancelled = false;
        let mut wait_error = None;
        loop {
            if policy.is_cancelled() {
                cancelled = true;
                break;
            }
            let remaining = policy.timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                timed_out = true;
                break;
            }
            let slice = remaining.min(Duration::from_millis(25));
            match proc.wait(Some(slice)) {
                Ok(WaitOutcome::Signaled) => break,
                Ok(WaitOutcome::TimedOut) => {}
                Ok(WaitOutcome::Abandoned) => {
                    wait_error = Some("Wait for sandboxed child was abandoned".to_owned());
                    break;
                }
                Err(error) => {
                    wait_error = Some(format!("Wait for sandboxed child: {error}"));
                    break;
                }
            }
        }
        let wait_elapsed = start.elapsed();
        let exit_code = if timed_out || cancelled || wait_error.is_some() {
            if let Some(ref j) = job {
                let _ = j.terminate(1);
            } else {
                let _ = proc.terminate(1);
            }
            let _ = proc.wait(Some(Duration::from_secs(2)));
            None
        } else {
            let code = proc.exit_code()?.map(|c| c as i32);
            if let Some(ref j) = job {
                let _ = j.terminate(0);
            }
            code
        };
        drop(proc);
        drop(job);
        drop(lease);

        if let Some(writer) = in_writer {
            writer.finish(STDIN_JOIN_TIMEOUT);
        }
        let drain_timeout = if timed_out || cancelled || wait_error.is_some() {
            PIPE_DRAIN_AFTER_KILL_TIMEOUT
        } else {
            PIPE_DRAIN_AFTER_EXIT_TIMEOUT
        };
        let out_cap = out_reader.finish(drain_timeout);
        let err_cap = err_reader.finish(drain_timeout);

        if let Some(error) = wait_error {
            return Err(io::Error::other(error));
        }

        let backend = if use_app_container {
            SandboxBackend::WindowsAppContainerJob
        } else if use_job {
            SandboxBackend::WindowsJobObject
        } else {
            SandboxBackend::UnsandboxedFallback
        };

        let telemetry = SandboxTelemetry {
            backend: backend.as_str().to_string(),
            enforced: use_app_container && use_job && !effective_unsafe,
            network_isolated: use_app_container && !policy.allow_network,
            filesystem_isolated: use_app_container,
            resource_limited: use_job,
            allow_network: policy.allow_network,
            unsafe_unsandboxed: effective_unsafe,
            violations: Vec::new(),
            detail: if effective_unsafe {
                Some(
                    "UNTRUSTED/UNVERIFIED: running with --unsafe-unsandboxed-witnesses fallback \
                     because AppContainer isolation is unavailable"
                        .to_string(),
                )
            } else {
                None
            },
        };

        if cancelled {
            return Ok(WitnessExecOutput {
                success: false,
                exit_code: None,
                timed_out: false,
                cancelled: true,
                status_desc: "Verification cancelled".to_string(),
                stdout: out_cap.text,
                stderr: err_cap.text,
                stdout_truncated: out_cap.truncated,
                stderr_truncated: err_cap.truncated,
                stdout_total_bytes: out_cap.total_bytes,
                stderr_total_bytes: err_cap.total_bytes,
                telemetry,
            });
        }

        if timed_out {
            if std::env::var_os("KET_CI_DIAGNOSTICS").is_some_and(|value| value == "1") {
                eprintln!(
                    "Windows witness timeout: setup={setup_elapsed:?}, wait={wait_elapsed:?}, cleanup={:?}, budget={:?}, stdout_bytes={}, stderr_bytes={}",
                    start.elapsed().saturating_sub(wait_elapsed),
                    policy.timeout,
                    out_cap.total_bytes,
                    err_cap.total_bytes
                );
            }
            return Ok(WitnessExecOutput {
                success: false,
                exit_code: None,
                timed_out: true,
                cancelled: false,
                status_desc: format!(
                    "Witness timed out after {}ms (elapsed {}ms)",
                    policy.timeout.as_millis(),
                    start.elapsed().as_millis()
                ),
                stdout: out_cap.text,
                stderr: err_cap.text,
                stdout_truncated: out_cap.truncated,
                stderr_truncated: err_cap.truncated,
                stdout_total_bytes: out_cap.total_bytes,
                stderr_total_bytes: err_cap.total_bytes,
                telemetry,
            });
        }

        let success = exit_code == Some(0);
        let status_desc = match exit_code {
            Some(code) => format!("Witness exited with exit code {code}"),
            None => "Witness terminated without exit code".to_string(),
        };
        Ok(WitnessExecOutput {
            success,
            exit_code,
            timed_out: false,
            cancelled: false,
            status_desc,
            stdout: out_cap.text,
            stderr: err_cap.text,
            stdout_truncated: out_cap.truncated,
            stderr_truncated: err_cap.truncated,
            stdout_total_bytes: out_cap.total_bytes,
            stderr_total_bytes: err_cap.total_bytes,
            telemetry,
        })
    }
}

#[cfg(windows)]
use win_impl::{execute_windows, probe_windows};

/// Output captured from a short-lived managed child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedChildOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stderr: String,
    pub stderr_truncated: bool,
}

enum ManagedChildInner {
    #[cfg(not(windows))]
    Unix {
        child: Child,
        stdin: Option<std::process::ChildStdin>,
    },
    #[cfg(windows)]
    Windows {
        proc: win_custody::Process,
        job: Option<win_custody::Job>,
        stdin: Option<std::fs::File>,
    },
}

/// Cross-platform custody guard for a short-lived helper process tree.
///
/// Spawns with a scrubbed environment, null stdout, a parent-held stdin lifeline pipe
/// (closing on parent exit/crash), bounded stderr capture, and process-group (Unix) or
/// kill-on-close Job Object (Windows) containment so cancellation or drop reaps all descendants.
pub struct ManagedChild {
    inner: ManagedChildInner,
    stderr_reader: Option<BoundedPipeReader>,
    reaped: bool,
}

impl fmt::Debug for ManagedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedChild")
            .field("reaped", &self.reaped)
            .finish_non_exhaustive()
    }
}

/// Spawn a short-lived child process under cross-platform process-tree custody.
pub fn spawn_managed_child(
    exe: &Path,
    args: &[std::ffi::OsString],
    env_pairs: &[(std::ffi::OsString, std::ffi::OsString)],
    max_stderr_bytes: usize,
) -> std::io::Result<ManagedChild> {
    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(exe);
        cmd.env_clear();
        for (k, v) in env_pairs {
            cmd.env(k, v);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let stderr_reader = child
            .stderr
            .take()
            .map(|r| BoundedPipeReader::spawn(r, max_stderr_bytes));
        Ok(ManagedChild {
            inner: ManagedChildInner::Unix { child, stdin },
            stderr_reader,
            reaped: false,
        })
    }
    #[cfg(windows)]
    {
        let limits = win_custody::JobLimits::new()
            .kill_on_close(true)
            .die_on_unhandled_exception(true);
        let job = win_custody::Job::create(&limits)?;
        let (stdin_read, stdin_write) = win_custody::anonymous_pipe()?;
        let (stderr_read, stderr_write) = win_custody::anonymous_pipe()?;
        let null_out = win_custody::null_device()?;
        let mut launch = win_custody::Launch::new(exe);
        launch.env_clear();
        for (k, v) in env_pairs {
            launch.env(k, v);
        }
        launch
            .args(args)
            .stdin(&stdin_read)
            .stdout(&null_out)
            .stderr(&stderr_write);
        let proc = launch.spawn_in_job(&job)?;
        drop(stdin_read);
        drop(stderr_write);
        let stderr_reader = Some(BoundedPipeReader::spawn(
            std::fs::File::from(stderr_read),
            max_stderr_bytes,
        ));
        Ok(ManagedChild {
            inner: ManagedChildInner::Windows {
                proc,
                job: Some(job),
                stdin: Some(stdin_write.into()),
            },
            stderr_reader,
            reaped: false,
        })
    }
}

impl ManagedChild {
    /// Return the OS process identifier of the managed child.
    #[cfg(not(windows))]
    pub fn pid(&self) -> u32 {
        match &self.inner {
            ManagedChildInner::Unix { child, .. } => child.id(),
        }
    }

    /// Wait for the child to exit while honouring an optional cooperative cancellation flag.
    pub fn wait_with_cancel(
        &mut self,
        cancel: Option<&AtomicBool>,
    ) -> Result<ManagedChildOutput, String> {
        loop {
            if is_cancelled() || cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                self.terminate_and_reap();
                return Err("Genesis worker cancelled".into());
            }
            match &mut self.inner {
                #[cfg(not(windows))]
                ManagedChildInner::Unix { child, stdin } => match child.try_wait() {
                    Ok(Some(status)) => {
                        self.reaped = true;
                        *stdin = None;
                        let captured = self
                            .stderr_reader
                            .take()
                            .map(|r| r.finish(PIPE_DRAIN_AFTER_EXIT_TIMEOUT));
                        return Ok(ManagedChildOutput {
                            success: status.success(),
                            exit_code: status.code(),
                            stderr: captured.as_ref().map_or_else(String::new, |c| c.text.clone()),
                            stderr_truncated: captured.is_some_and(|c| c.truncated),
                        });
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(20)),
                    Err(e) => {
                        self.terminate_and_reap();
                        return Err(format!("Wait for managed child: {e}"));
                    }
                },
                #[cfg(windows)]
                ManagedChildInner::Windows { proc, job, stdin } => {
                    match proc.wait(Some(Duration::from_millis(20))) {
                        Ok(win_custody::WaitOutcome::Signaled) => {
                            let code = proc.exit_code().ok().flatten().map(|c| c as i32);
                            self.reaped = true;
                            *stdin = None;
                            *job = None;
                            let captured = self
                                .stderr_reader
                                .take()
                                .map(|r| r.finish(PIPE_DRAIN_AFTER_EXIT_TIMEOUT));
                            return Ok(ManagedChildOutput {
                                success: code == Some(0),
                                exit_code: code,
                                stderr: captured
                                    .as_ref()
                                    .map_or_else(String::new, |c| c.text.clone()),
                                stderr_truncated: captured.is_some_and(|c| c.truncated),
                            });
                        }
                        Ok(win_custody::WaitOutcome::TimedOut) => {}
                        Ok(win_custody::WaitOutcome::Abandoned) => {
                            self.terminate_and_reap();
                            return Err("Wait for managed child was abandoned".into());
                        }
                        Err(e) => {
                            self.terminate_and_reap();
                            return Err(format!("Wait for managed child: {e}"));
                        }
                    }
                }
            }
        }
    }

    /// Force-terminate the child and its entire process group / job tree and reap it.
    pub fn terminate_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;
        match &mut self.inner {
            #[cfg(not(windows))]
            ManagedChildInner::Unix { child, stdin } => {
                *stdin = None;
                #[cfg(unix)]
                unix_kill_process_group(child.id());
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            ManagedChildInner::Windows { proc, job, stdin } => {
                *stdin = None;
                if let Some(j) = job.as_ref() {
                    let _ = j.terminate(1);
                }
                let _ = proc.terminate(1);
                let _ = proc.wait(Some(Duration::from_secs(2)));
                *job = None;
            }
        }
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.finish(PIPE_DRAIN_AFTER_KILL_TIMEOUT);
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.terminate_and_reap();
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) mod recipe;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn closed_worker_input_reports_exit_status_and_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let timeout = Duration::from_secs(5);
        let mut policy = SandboxPolicy::for_timeout(timeout).with_unsafe_allow_unsandboxed(true);
        policy.force_unavailable_for_test = true;
        let mut worker = spawn_sandboxed_interactive(
            "/bin/sh",
            &["-c", "exec 0<&-; echo worker-failed >&2; exit 23"],
            dir.path(),
            &policy,
        )
        .unwrap();
        let SandboxedChildInner::Unix { child, killed } = &mut worker.inner;
        assert_eq!(child.wait().unwrap().code(), Some(23));
        *killed = true;
        let error = worker.exchange("request".into(), timeout).unwrap_err();
        assert!(error.contains("exit code 23") && error.contains("worker-failed"), "{error}");
    }

    #[test]
    fn missing_input_is_an_ordinary_failure() {
        let stderr = "Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\nFileNotFoundError: [Errno 2] No such file or directory: '/tmp/.tmpxIkMlp/signer-key.json'\n";
        let lower = stderr.to_ascii_lowercase();
        assert!(!is_network_blocked_error(&lower));
        assert!(!is_filesystem_blocked_error(&lower));
    }

    #[test]
    fn dns_enotfound_token_is_network_blocked() {
        let node_err = "Error: getaddrinfo ENOTFOUND example.com".to_ascii_lowercase();
        assert!(is_network_blocked_error(&node_err));
        assert!(!is_filesystem_blocked_error(&node_err));

        let code_err = "request failed with code: 'ENOTFOUND'".to_ascii_lowercase();
        assert!(is_network_blocked_error(&code_err));
        assert!(!is_filesystem_blocked_error(&code_err));
    }

    #[test]
    fn safe_cargo_mount_paths_excludes_credentials_and_top_level_cargo_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_home = tmp.path().join(".cargo");
        std::fs::create_dir_all(cargo_home.join("bin")).unwrap();
        std::fs::create_dir_all(cargo_home.join("registry")).unwrap();
        std::fs::create_dir_all(cargo_home.join("git")).unwrap();
        std::fs::write(cargo_home.join("credentials.toml"), "token = 'secret'").unwrap();
        std::fs::write(cargo_home.join("credentials"), "token = 'secret'").unwrap();
        std::fs::write(cargo_home.join("config.toml"), "[build]\n").unwrap();

        let paths = safe_cargo_mount_paths(&cargo_home);
        assert!(paths.contains(&cargo_home.join("bin")));
        assert!(paths.contains(&cargo_home.join("registry")));
        assert!(paths.contains(&cargo_home.join("git")));
        assert!(!paths.contains(&cargo_home));
        assert!(!paths.contains(&cargo_home.join("credentials.toml")));
        assert!(!paths.contains(&cargo_home.join("credentials")));
        assert!(!paths.contains(&cargo_home.join("config.toml")));
    }

    #[test]
    fn safe_toolchain_root_never_returns_home_or_cargo_root() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        std::fs::create_dir_all(home.join(".nvm/versions/node/bin")).unwrap();

        let direct_in_home = home.join("mytool");
        assert_eq!(safe_toolchain_root(&direct_in_home, Some(&home)), None);

        let home_bin_tool = home.join("bin/mytool");
        assert_eq!(
            safe_toolchain_root(&home_bin_tool, Some(&home)),
            Some(home.join("bin"))
        );

        let cargo_bin_rustc = home.join(".cargo/bin/rustc");
        assert_eq!(
            safe_toolchain_root(&cargo_bin_rustc, Some(&home)),
            Some(home.join(".cargo/bin"))
        );

        let cargo_root_tool = home.join(".cargo/tool");
        assert_eq!(safe_toolchain_root(&cargo_root_tool, Some(&home)), None);

        let nvm_node = home.join(".nvm/versions/node/bin/node");
        assert_eq!(
            safe_toolchain_root(&nvm_node, Some(&home)),
            Some(home.join(".nvm/versions/node"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_scrubbed_env_bounds_glibc_malloc_arenas_and_allows_override() {
        let dir = tempfile::tempdir().unwrap();
        let mut default_cmd = Command::new("/bin/true");
        apply_scrubbed_env(&mut default_cmd, "/bin/true", dir.path(), &[]);
        let default_arena = default_cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("MALLOC_ARENA_MAX"))
            .and_then(|(_, v)| v)
            .and_then(OsStr::to_str);
        assert_eq!(default_arena, Some(DEFAULT_LINUX_MALLOC_ARENA_MAX));

        let mut override_cmd = Command::new("/bin/true");
        apply_scrubbed_env(
            &mut override_cmd,
            "/bin/true",
            dir.path(),
            &[("MALLOC_ARENA_MAX".to_string(), "4".to_string())],
        );
        let override_arena = override_cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("MALLOC_ARENA_MAX"))
            .and_then(|(_, v)| v)
            .and_then(OsStr::to_str);
        assert_eq!(override_arena, Some("4"));
    }

    #[test]
    fn linux_inner_command_applies_prlimit_ulimit_or_passthrough_accurately() {
        let policy = SandboxPolicy::for_timeout(Duration::from_secs(7))
            .with_max_memory_bytes(128 * 1024 * 1024)
            .with_max_processes(64)
            .with_max_cpu_secs(15);

        let prlimit_cmd = build_linux_inner_command(
            LinuxResourceLimiter::Prlimit,
            "python3",
            &["-c", "print(1)"],
            &policy,
            false,
        );
        assert_eq!(prlimit_cmd[0], "prlimit");
        assert!(prlimit_cmd.iter().any(|a| a.starts_with("--data=")));
        assert!(prlimit_cmd.iter().any(|a| a.starts_with("--as=")));
        assert!(prlimit_cmd.iter().any(|a| a.starts_with("--nproc=")));
        assert!(prlimit_cmd.iter().any(|a| a.starts_with("--cpu=")));
        assert_eq!(&prlimit_cmd[prlimit_cmd.len() - 3..], ["python3", "-c", "print(1)"]);

        let ulimit_cmd = build_linux_inner_command(
            LinuxResourceLimiter::Ulimit,
            "python3",
            &["-c", "print(1)"],
            &policy,
            false,
        );
        assert_eq!(ulimit_cmd[0], "/bin/sh");
        assert_eq!(ulimit_cmd[1], "-c");
        assert!(ulimit_cmd[2].contains("ulimit -d "));
        assert!(ulimit_cmd[2].contains("ulimit -v "));
        assert!(ulimit_cmd[2].contains("ulimit -t "));
        assert!(ulimit_cmd[2].contains("ulimit -u "));
        assert!(ulimit_cmd[2].contains("ulimit -p "));
        assert!(ulimit_cmd[2].contains("exec \"$@\""));
        assert_eq!(&ulimit_cmd[3..], ["--", "python3", "-c", "print(1)"]);

        let none_cmd = build_linux_inner_command(
            LinuxResourceLimiter::None,
            "python3",
            &["-c", "print(1)"],
            &policy,
            false,
        );
        assert_eq!(none_cmd, vec!["python3", "-c", "print(1)"]);
    }

    #[test]
    fn windows_workspace_profile_name_is_scoped_per_workspace_and_network_mode() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        let nonet_a1 = windows_workspace_profile_name(dir_a.path(), false);
        let nonet_a2 = windows_workspace_profile_name(dir_a.path(), false);
        let net_a = windows_workspace_profile_name(dir_a.path(), true);
        let nonet_b = windows_workspace_profile_name(dir_b.path(), false);

        assert_eq!(nonet_a1, nonet_a2);
        assert_ne!(nonet_a1, nonet_b, "distinct workspaces must use distinct AppContainer SIDs");
        assert_ne!(nonet_a1, net_a, "network and non-network profiles must use distinct SIDs");
        for name in [&nonet_a1, &net_a, &nonet_b] {
            let utf16_len = name.encode_utf16().count();
            assert!(
                (1..=64).contains(&utf16_len),
                "AppContainer profile name exceeds 64 UTF-16 code units: {name} ({utf16_len})"
            );
            assert!(name.starts_with("ket.ws.v2."));
        }
    }

    #[test]
    fn bounded_pipe_reader_caps_buffer_and_drains_excess_bytes() {
        let payload = vec![b'A'; 512 * 1024];
        let cursor = std::io::Cursor::new(payload.clone());
        let reader = BoundedPipeReader::spawn(cursor, 16 * 1024);
        let out = reader.finish(Duration::from_secs(2));
        assert!(out.truncated);
        assert_eq!(out.text.len(), 16 * 1024);
        assert_eq!(out.total_bytes, payload.len() as u64);

        let small = std::io::Cursor::new(b"hello world".to_vec());
        let small_reader = BoundedPipeReader::spawn(small, 16 * 1024);
        let small_out = small_reader.finish(Duration::from_secs(2));
        assert!(!small_out.truncated);
        assert_eq!(small_out.text, "hello world");
        assert_eq!(small_out.total_bytes, 11);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_staging_lock_serializes_spawn_until_writable_fd_closes() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let stage_handle = thread::spawn(move || {
            let guard = STAGED_EXEC_FORK_LOCK
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            entered_tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(60));
            let released_at = Instant::now();
            drop(guard);
            released_at
        });

        entered_rx.recv().unwrap();
        let mut cmd = Command::new(linux_true_bin());
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_guarded_command(&mut cmd).unwrap();
        let spawned_at = Instant::now();
        let released_at = stage_handle.join().unwrap();
        assert!(child.wait().unwrap().success());
        assert!(
            spawned_at >= released_at,
            "guarded spawn must wait until active executable staging releases its writable FD"
        );

        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged-bin");
        let (write_entered_tx, write_entered_rx) = mpsc::channel();
        let staged_clone = staged.clone();
        let fork_guard = STAGED_EXEC_FORK_LOCK
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let writer = thread::spawn(move || {
            write_entered_tx.send(()).unwrap();
            write_staged_executable(&staged_clone, b"#!/bin/sh\nexit 0\n", 0o700).unwrap();
        });
        write_entered_rx.recv().unwrap();
        thread::sleep(Duration::from_millis(30));
        assert!(
            !staged.exists(),
            "staging must not open a writable executable FD while a guarded fork is in flight"
        );
        drop(fork_guard);
        writer.join().unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"#!/bin/sh\nexit 0\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_launcher_etxtbsy_matcher_is_exact_and_rejects_other_failures() {
        let staged = Path::new("/var/tmp/.tmp123456/ket-lang-python");

        assert!(is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "prlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "unshare: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "--: 1: exec: /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(is_linux_launcher_etxtbsy(
            staged,
            Some(1),
            "",
            "bwrap: execvp /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));

        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "{\"jsonrpc\":\"2.0\"}\n",
            "prlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "prlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Permission denied\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "prlimit: failed to execute /var/tmp/.tmp123456/other-bin: Text file busy\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "Text file busy\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(126),
            "",
            "plugin started\nprlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            Some(127),
            "",
            "prlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
        assert!(!is_linux_launcher_etxtbsy(
            staged,
            None,
            "",
            "prlimit: failed to execute /var/tmp/.tmp123456/ket-lang-python: Text file busy\n"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_spawn_guarded_retries_direct_etxtbsy_and_respects_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged-true");
        write_staged_executable(&staged, b"#!/bin/sh\nexit 0\n", 0o700).unwrap();

        let writer = std::fs::OpenOptions::new().write(true).open(&staged).unwrap();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            drop(writer);
        });
        let mut cmd = Command::new(&staged);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child =
            spawn_guarded_command_with_deadline(&mut cmd, Some(Instant::now() + Duration::from_secs(2)))
                .expect("transient kernel ETXTBSY should recover once writer closes");
        assert!(child.wait().unwrap().success());
        releaser.join().unwrap();

        let held_writer = std::fs::OpenOptions::new().write(true).open(&staged).unwrap();
        let started = Instant::now();
        let mut blocked_cmd = Command::new(&staged);
        blocked_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let err = spawn_guarded_command_with_deadline(
            &mut blocked_cmd,
            Some(started + Duration::from_millis(30)),
        )
        .expect_err("persistent writable FD must fail with ETXTBSY at deadline");
        assert_eq!(err.kind(), std::io::ErrorKind::ExecutableFileBusy);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "deadline-bounded ETXTBSY retry must not hang"
        );
        drop(held_writer);
    }
}
