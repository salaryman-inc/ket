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
use std::ffi::OsStr;
use std::fmt;
#[cfg(not(windows))]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::OnceLock;
#[cfg(not(windows))]
use std::thread;
#[cfg(not(windows))]
use std::time::Instant;
use std::time::Duration;

/// Default per-witness wall-clock execution timeout.
pub const DEFAULT_WITNESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum committed memory per witness process/job (1 GiB).
pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;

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

/// Execution policy governing OS-level containment for a witness or project test invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub allow_network: bool,
    pub require_network_isolation: bool,
    pub require_filesystem_isolation: bool,
    pub require_resource_limits: bool,
    pub unsafe_allow_unsandboxed: bool,
    pub max_memory_bytes: u64,
    pub max_processes: u32,
    pub max_cpu_secs: u64,
    pub timeout: Duration,
    pub extra_read_paths: Vec<PathBuf>,
    pub extra_env: Vec<(String, String)>,
    pub force_unavailable_for_test: bool,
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
        Self {
            allow_network: false,
            require_network_isolation: true,
            require_filesystem_isolation: true,
            require_resource_limits: true,
            unsafe_allow_unsandboxed: unsafe_unsandboxed_env_enabled(),
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_processes: DEFAULT_MAX_PROCESSES,
            max_cpu_secs: cpu_secs,
            timeout,
            extra_read_paths: Vec::new(),
            extra_env: Vec::new(),
            force_unavailable_for_test: false,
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

    /// Return a copy of this policy with an additional scrubbed-safe environment variable.
    pub fn with_extra_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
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
    pub status_desc: String,
    pub stdout: String,
    pub stderr: String,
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
            status_desc: msg.clone(),
            stdout: String::new(),
            stderr: msg.clone(),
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

    let unsafe_fallback = allow_unsandboxed;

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

    classify_violations(&mut output, policy);
    if !output.telemetry.violations.is_empty() && output.success {
        output.success = false;
        output.status_desc = format!(
            "Witness rejected due to sandbox violation: {:?}",
            output.telemetry.violations
        );
    }
    Ok(output)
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

fn classify_violations(output: &mut WitnessExecOutput, policy: &SandboxPolicy) {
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
    if output.telemetry.filesystem_isolated && is_filesystem_blocked_error(&lower) {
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
        || lower.contains("connect eperm")
        || lower.contains("connect econnrefused")
        || lower.contains("fetch failed")
        || lower.contains("urlerror");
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
        || lower.contains("filenotfounderror")
        || contains_token(lower, "enoent")
        || lower.contains("no such file or directory")
}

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
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let prog_name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program);
    if matches!(prog_name, "cargo" | "rustc") {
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
            cmd.env("CARGO_HOME", cargo);
        }
        cmd.env("CARGO_TARGET_DIR", cwd.join("target"));
    }
}

#[cfg(target_os = "macos")]
fn macos_subtree_pids_and_rss_bytes(root_pid: u32) -> (Vec<u32>, u64) {
    let Ok(out) = Command::new("/bin/ps")
        .args(["-eo", "pid=,ppid=,rss="])
        .stdin(Stdio::null())
        .output()
    else {
        return (vec![root_pid], 0);
    };
    if !out.status.success() {
        return (vec![root_pid], 0);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows: Vec<(u32, u32, u64)> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(p), Some(pp), Some(rss)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(rss_kb)) =
            (p.parse::<u32>(), pp.parse::<u32>(), rss.parse::<u64>())
        {
            rows.push((pid, ppid, rss_kb));
        }
    }
    let mut tree = vec![root_pid];
    let mut idx = 0;
    while idx < tree.len() {
        let cur = tree[idx];
        idx += 1;
        for &(pid, ppid, _) in &rows {
            if ppid == cur && !tree.contains(&pid) {
                tree.push(pid);
            }
        }
    }
    let mut total_kb = 0u64;
    for &(pid, _, rss_kb) in &rows {
        if tree.contains(&pid) {
            total_kb = total_kb.saturating_add(rss_kb);
        }
    }
    (tree, total_kb.saturating_mul(1024))
}

#[cfg(target_os = "macos")]
fn macos_kill_subtree(root_pid: u32) {
    let (pids, _) = macos_subtree_pids_and_rss_bytes(root_pid);
    if pids.is_empty() {
        return;
    }
    let mut cmd = Command::new("/bin/kill");
    cmd.arg("-9");
    for pid in pids.into_iter().rev() {
        cmd.arg(pid.to_string());
    }
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(windows))]
fn run_command_with_limits(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    max_memory_bytes: Option<u64>,
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    mut telemetry: SandboxTelemetry,
) -> std::io::Result<WitnessExecOutput> {
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let in_handle = if let (Some(bytes), Some(mut in_pipe)) = (stdin_bytes, child.stdin.take()) {
        let owned = bytes.to_vec();
        Some(thread::spawn(move || {
            let _ = in_pipe.write_all(&owned);
            let _ = in_pipe.flush();
        }))
    } else {
        None
    };
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    let start = Instant::now();
    let mut timed_out = false;
    #[cfg(target_os = "macos")]
    let mut oom_killed: Option<u64> = None;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        #[cfg(target_os = "macos")]
        if let Some(limit) = max_memory_bytes.filter(|&b| b > 0) {
            let (_, rss_bytes) = macos_subtree_pids_and_rss_bytes(child.id());
            if rss_bytes > limit {
                oom_killed = Some(limit);
                macos_kill_subtree(child.id());
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            #[cfg(target_os = "macos")]
            macos_kill_subtree(child.id());
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };

    if let Some(h) = in_handle {
        let _ = h.join();
    }
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();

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
            status_desc: format!("Witness exceeded memory limit ({limit} bytes)"),
            stdout,
            stderr,
            telemetry,
        });
    }

    if timed_out {
        return Ok(WitnessExecOutput {
            success: false,
            exit_code: None,
            timed_out: true,
            status_desc: format!("Witness timed out after {}ms", timeout.as_millis()),
            stdout,
            stderr,
            telemetry,
        });
    }

    let st = status.expect("child exited");
    Ok(WitnessExecOutput {
        success: st.success(),
        exit_code: st.code(),
        timed_out: false,
        status_desc: format!("Witness exited with status {st}"),
        stdout,
        stderr,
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
            Some("Running with --unsafe-unsandboxed-witnesses fallback".to_string())
        } else {
            None
        },
    };
    run_command_with_limits(&mut cmd, stdin_bytes, policy.timeout, None, telemetry)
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

#[cfg(unix)]
fn collect_toolchain_ro_paths(program: &str, cwd: &Path) -> Vec<PathBuf> {
    use std::collections::BTreeSet;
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
    if matches!(prog_name, "cargo" | "rustc") {
        for env_key in ["RUSTUP_HOME", "CARGO_HOME"] {
            if let Some(val) = std::env::var_os(env_key) {
                let p = PathBuf::from(val);
                if p.is_dir() {
                    paths.insert(p);
                }
            }
        }
        if let Some(ref h) = home {
            for sub in [".rustup", ".cargo"] {
                let p = h.join(sub);
                if p.is_dir() {
                    paths.insert(p);
                }
            }
        }
    }
    collect_symlink_targets(cwd, 3, &mut paths);
    paths.into_iter().collect()
}

#[cfg(unix)]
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
    if let Some(h) = home {
        if root == h {
            return Some(parent.to_path_buf());
        }
        if root.starts_with(h) && parent == h {
            return None;
        }
    }
    root.exists().then(|| root.to_path_buf())
}

#[cfg(any(unix, windows))]
fn collect_symlink_targets(dir: &Path, depth: usize, out: &mut std::collections::BTreeSet<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(resolved) = std::fs::canonicalize(&path) {
                out.insert(resolved);
            } else if let Ok(target) = std::fs::read_link(&path) {
                if target.exists() {
                    out.insert(target);
                }
            }
        } else if meta.is_dir() {
            let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
            if !matches!(name, "target" | ".git" | "node_modules") {
                collect_symlink_targets(&path, depth - 1, out);
            }
        }
    }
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
fn probe_linux() -> SandboxCapabilities {
    let mut details = Vec::new();
    let true_bin = linux_true_bin();

    let has_prlimit = Command::new("prlimit")
        .args(["--nofile=1024", "--", true_bin])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());

    let has_ulimit = if has_prlimit {
        true
    } else {
        Command::new("/bin/sh")
            .args(["-c", "ulimit -t 5 && true"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if has_prlimit {
        details.push("prlimit resource caps available".to_string());
    } else if has_ulimit {
        details.push("prlimit missing; POSIX ulimit fallback available".to_string());
    } else {
        details.push("neither prlimit nor shell ulimit available".to_string());
    }

    match Command::new("bwrap")
        .args([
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
        ])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            details.push("bubblewrap (bwrap) network + mount + pid namespaces active".to_string());
            return SandboxCapabilities {
                os: "linux".to_string(),
                backend: SandboxBackend::LinuxBubblewrap,
                network_isolation: true,
                filesystem_isolation: true,
                resource_limits: has_prlimit || has_ulimit,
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

    match Command::new("unshare")
        .args(["-r", "-n", "--", true_bin])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            details.push("unshare -r -n network namespace available (no FS mount isolation)".to_string());
            return SandboxCapabilities {
                os: "linux".to_string(),
                backend: SandboxBackend::LinuxUnshare,
                network_isolation: true,
                filesystem_isolation: false,
                resource_limits: has_prlimit || has_ulimit,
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

    if has_prlimit || has_ulimit {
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

#[cfg(target_os = "linux")]
fn clamp_hard(requested: u64, label: &str) -> u64 {
    read_linux_hard_limit(label)
        .filter(|&hard| hard > 0)
        .map_or(requested, |hard| requested.min(hard))
}

#[cfg(target_os = "linux")]
fn build_linux_prlimit_prefix(program: &str, policy: &SandboxPolicy) -> Vec<String> {
    let prog_name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program);
    let data_bytes = clamp_hard(policy.max_memory_bytes, "Max data size");
    let raw_as = if prog_name == "node" {
        policy.max_memory_bytes.max(32 * 1024 * 1024 * 1024)
    } else if matches!(prog_name, "cargo" | "rustc") {
        policy.max_memory_bytes.max(8 * 1024 * 1024 * 1024)
    } else {
        policy
            .max_memory_bytes
            .saturating_mul(2)
            .max(256 * 1024 * 1024)
    };
    let as_bytes = clamp_hard(raw_as, "Max address space");
    let nproc = clamp_hard(u64::from(policy.max_processes.max(1)), "Max processes");
    let cpu = clamp_hard(policy.max_cpu_secs.max(1), "Max cpu time");
    vec![
        format!("--data={data_bytes}"),
        format!("--as={as_bytes}"),
        format!("--nproc={nproc}"),
        format!("--cpu={cpu}"),
        "--".to_string(),
    ]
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
    if resolve_unix_executable(program, cwd).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Executable not found: {program}"),
        ));
    }
    let has_prlimit = caps.resource_limits
        && Command::new("prlimit")
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success());

    let mut inner_cmd: Vec<String> = Vec::new();
    if has_prlimit {
        inner_cmd.push("prlimit".to_string());
        inner_cmd.extend(build_linux_prlimit_prefix(program, policy));
    }
    inner_cmd.push(program.to_string());
    inner_cmd.extend(args.iter().map(|s| (*s).to_string()));

    let effective_backend = if unsafe_unsandboxed {
        if has_prlimit {
            SandboxBackend::LinuxPrlimitOnly
        } else {
            SandboxBackend::UnsandboxedFallback
        }
    } else {
        caps.backend
    };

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

            let mut ro_paths = collect_toolchain_ro_paths(program, cwd);
            ro_paths.extend(policy.extra_read_paths.iter().cloned());
            for path in ro_paths {
                if path.exists() && !path.starts_with(cwd) {
                    let s = path.to_string_lossy().into_owned();
                    cmd.args(["--ro-bind", &s, &s]);
                }
            }

            let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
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
                resource_limited: has_prlimit,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: None,
            };
            run_command_with_limits(
                &mut cmd,
                stdin_bytes,
                policy.timeout,
                Some(policy.max_memory_bytes),
                telemetry,
            )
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
                resource_limited: has_prlimit,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: if unsafe_unsandboxed {
                    Some("unshare provides network isolation without filesystem mount isolation".to_string())
                } else {
                    None
                },
            };
            run_command_with_limits(
                &mut cmd,
                stdin_bytes,
                policy.timeout,
                Some(policy.max_memory_bytes),
                telemetry,
            )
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
                resource_limited: has_prlimit,
                allow_network: policy.allow_network,
                unsafe_unsandboxed,
                violations: Vec::new(),
                detail: Some("Running with prlimit only under --unsafe-unsandboxed-witnesses".to_string()),
            };
            run_command_with_limits(
                &mut cmd,
                stdin_bytes,
                policy.timeout,
                Some(policy.max_memory_bytes),
                telemetry,
            )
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
                detail: Some("Running unsandboxed under --unsafe-unsandboxed-witnesses".to_string()),
            };
            run_command_with_limits(
                &mut cmd,
                stdin_bytes,
                policy.timeout,
                Some(policy.max_memory_bytes),
                telemetry,
            )
        }
    }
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
         (allow default)\n\
         (deny network*)\n\
         (deny file-write*)\n\
         (allow file-write* (literal \"/dev/null\"))\n\
         (deny file-read* (subpath \"/Users\") (subpath \"/private/var/folders\"))\n\
         (allow file-read-metadata)\n";
    match Command::new("/usr/bin/sandbox-exec")
        .args(["-p", probe_profile, "/usr/bin/true"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            details.push("macOS Seatbelt sandbox-exec active (network + filesystem)".to_string());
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
fn build_seatbelt_profile(
    cwd: &Path,
    extra_ro: &[PathBuf],
    allow_network: bool,
) -> String {
    use std::fmt::Write as _;
    let mut profile = String::from("(version 1)\n(allow default)\n");
    if allow_network {
        profile.push_str("(allow network*)\n");
    } else {
        profile.push_str("(deny network*)\n");
    }
    profile.push_str(
        "(deny file-write*)\n\
         (allow file-write*\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/dtracehelper\"))\n\
         (deny file-read*\n\
           (subpath \"/Users\")\n\
           (subpath \"/Volumes\")\n\
           (subpath \"/tmp\")\n\
           (subpath \"/private/tmp\")\n\
           (subpath \"/var/folders\")\n\
           (subpath \"/private/var/folders\")\n\
           (literal \"/etc/master.passwd\")\n\
           (literal \"/private/etc/master.passwd\"))\n\
         (allow file-read-metadata)\n",
    );
    for p in extra_ro {
        if p.exists() {
            let esc = seatbelt_escape(p);
            let _ = writeln!(profile, "(allow file-read* (subpath \"{esc}\"))");
            if let Ok(canon) = p.canonicalize() {
                if canon != *p {
                    let esc_canon = seatbelt_escape(&canon);
                    let _ = writeln!(profile, "(allow file-read* (subpath \"{esc_canon}\"))");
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
        }
    }
    profile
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
        let cpu = policy.max_cpu_secs.max(1);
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
            enforced: !unsafe_unsandboxed,
            network_isolated: !policy.allow_network,
            filesystem_isolated: true,
            resource_limited: caps.resource_limits,
            allow_network: policy.allow_network,
            unsafe_unsandboxed,
            violations: Vec::new(),
            detail: None,
        };
        run_command_with_limits(
            &mut cmd,
            stdin_bytes,
            policy.timeout,
            Some(policy.max_memory_bytes),
            telemetry,
        )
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
            detail: Some("Running unsandboxed under --unsafe-unsandboxed-witnesses".to_string()),
        };
        run_command_with_limits(&mut cmd, stdin_bytes, policy.timeout, None, telemetry)
    }
}

#[cfg(windows)]
mod win_impl {
    use super::{
        collect_symlink_targets, SandboxBackend, SandboxCapabilities, SandboxPolicy,
        WitnessExecOutput, SAFE_BOOTSTRAP_ENV_KEYS,
    };
    use ket_core::SandboxTelemetry;
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};
    use win_custody::{
        anonymous_pipe, null_device, AppContainerAccess, AppContainerProfile, Job, JobLimits,
        Launch, WaitOutcome,
    };

    const PROFILE_NONET: &str = "ket.witness.sandbox.v1.nonet";
    const PROFILE_NET: &str = "ket.witness.sandbox.v1.net";

    fn profile_init_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn app_container_profile(allow_network: bool) -> Result<&'static AppContainerProfile, String> {
        static NONET: OnceLock<Result<AppContainerProfile, String>> = OnceLock::new();
        static NET: OnceLock<Result<AppContainerProfile, String>> = OnceLock::new();
        let slot = if allow_network { &NET } else { &NONET };
        let res = slot.get_or_init(|| {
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
            let mut last_err = String::new();
            for attempt in 0..8u64 {
                let res = if allow_network {
                    AppContainerProfile::create_or_open_with_capabilities(
                        PROFILE_NET,
                        "Ket Witness Sandbox (Network Authorized)",
                        "Isolated witness sandbox with authorized outbound network access",
                        &["internetClient", "privateNetworkClientServer"],
                    )
                } else {
                    AppContainerProfile::create_or_open(
                        PROFILE_NONET,
                        "Ket Witness Sandbox (Network Denied)",
                        "Isolated witness sandbox with outbound network denied",
                    )
                };
                match res {
                    Ok(profile) => return Ok(profile),
                    Err(e) => {
                        last_err = format!("AppContainer profile error: {e}");
                        thread::sleep(Duration::from_millis(25 * (attempt + 1)));
                    }
                }
            }
            Err(last_err)
        });
        res.as_ref().map_err(Clone::clone)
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
        app_container: Option<&AppContainerProfile>,
    ) -> io::Result<(PathBuf, Vec<String>, Option<String>)> {
        let candidates = find_windows_executables(program, cwd);
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Executable not found on PATH: {program}"),
            ));
        }

        let mut acl_error: Option<String> = None;
        let chosen = if let Some(profile) = app_container {
            let mut accessible = None;
            for cand in &candidates {
                match ensure_executable_accessible_in_app_container(profile, cand, cwd) {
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
        profile: &AppContainerProfile,
        exe: &Path,
    ) -> Result<PathBuf, String> {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA unset".to_string())?;
        let cache_dir = local_app_data.join("ket").join("sandbox-runtime");
        std::fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        profile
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
        profile
            .ensure_path_access(&staged, AppContainerAccess::ReadExecute)
            .map_err(|e| e.to_string())?;
        Ok(staged)
    }

    fn ensure_executable_accessible_in_app_container(
        profile: &AppContainerProfile,
        exe: &Path,
        cwd: &Path,
    ) -> Result<PathBuf, String> {
        if let Some(py_home) = super::pyvenv_home_dir(exe) {
            if !is_windows_system_dir(&py_home)
                && profile
                    .ensure_path_access(&py_home, AppContainerAccess::ReadExecute)
                    .is_err()
            {
                return Err(format!(
                    "Windows AppContainer cannot execute venv '{}' because its base Python directory '{}' does not grant ALL APPLICATION PACKAGES (S-1-15-2-1) read/execute access. \
                     Grant access (e.g. `icacls \"{}\" /grant \"*S-1-15-2-1:(OI)(CI)(RX)\"`), use a user-installed Python, or pass --unsafe-unsandboxed-witnesses.",
                    exe.display(),
                    py_home.display(),
                    py_home.display()
                ));
            }
        }
        if exe.starts_with(cwd) || is_windows_system_dir(exe) {
            return Ok(exe.to_path_buf());
        }
        let target_dir = safe_windows_toolchain_root(exe).unwrap_or_else(|| {
            exe.parent()
                .map_or_else(|| exe.to_path_buf(), Path::to_path_buf)
        });
        match profile.ensure_path_access(&target_dir, AppContainerAccess::ReadExecute) {
            Ok(_) => {
                if profile
                    .ensure_path_access(exe, AppContainerAccess::ReadExecute)
                    .is_ok()
                {
                    return Ok(exe.to_path_buf());
                }
            }
            Err(_) => {
                if !has_sibling_dlls(exe)
                    && exe
                        .extension()
                        .and_then(OsStr::to_str)
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    if let Ok(staged) = stage_standalone_exe_for_app_container(profile, exe) {
                        return Ok(staged);
                    }
                }
            }
        }
        Err(format!(
            "Windows AppContainer cannot execute '{}' because '{}' does not grant ALL APPLICATION PACKAGES (S-1-15-2-1) read/execute access. \
             Grant access (e.g. `icacls \"{}\" /grant \"*S-1-15-2-1:(OI)(CI)(RX)\"`), use a user-installed runtime, or pass --unsafe-unsandboxed-witnesses.",
            exe.display(),
            target_dir.display(),
            target_dir.display()
        ))
    }

    fn safe_windows_toolchain_root(exe: &Path) -> Option<PathBuf> {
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
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            if root == profile || parent == profile {
                return None;
            }
        }
        root.parent()?;
        root.is_dir().then(|| root.to_path_buf())
    }

    fn strip_verbatim_prefix(path: &Path) -> PathBuf {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return PathBuf::from(rest);
            }
        }
        path.to_path_buf()
    }

    fn grant_app_container_paths(
        profile: &AppContainerProfile,
        exe: &Path,
        program: &str,
        cwd: &Path,
        extra_read_paths: &[PathBuf],
    ) {
        let _ = profile.ensure_path_access(cwd, AppContainerAccess::ReadWriteExecute);
        if let Ok(canon) = cwd.canonicalize() {
            let clean = strip_verbatim_prefix(&canon);
            if clean != cwd {
                let _ = profile.ensure_path_access(&clean, AppContainerAccess::ReadWriteExecute);
            }
        }
        let _ = profile.ensure_path_access(Path::new(r"\\.\NUL"), AppContainerAccess::ReadWrite);

        let mut ro_roots = BTreeSet::new();
        if let Some(root) = safe_windows_toolchain_root(exe) {
            ro_roots.insert(root);
        }
        if let Ok(canon) = exe.canonicalize() {
            if let Some(root) = safe_windows_toolchain_root(&canon) {
                ro_roots.insert(root);
            }
        }
        let prog_lower = Path::new(program)
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or(program)
            .to_ascii_lowercase();
        if matches!(prog_lower.as_str(), "cargo" | "rustc") {
            for key in ["CARGO_HOME", "RUSTUP_HOME"] {
                if let Some(val) = std::env::var_os(key) {
                    let p = PathBuf::from(val);
                    if p.is_dir() {
                        ro_roots.insert(p);
                    }
                }
            }
            if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
                for sub in [".cargo", ".rustup"] {
                    let p = home.join(sub);
                    if p.is_dir() {
                        ro_roots.insert(p);
                    }
                }
            }
        }
        collect_symlink_targets(cwd, 3, &mut ro_roots);
        for extra in extra_read_paths {
            if extra.exists() {
                ro_roots.insert(extra.clone());
            }
        }
        for path in ro_roots {
            if !path.starts_with(cwd) && !is_windows_system_dir(&path) {
                let _ = profile.ensure_path_access(&path, AppContainerAccess::ReadExecute);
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
            match app_container_profile(false) {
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
                            .app_container(profile);
                        let proc = launch.spawn_in_job(job)?;
                        let outcome = proc.wait(Some(Duration::from_secs(5)))?;
                        Ok(outcome == WaitOutcome::Signaled && proc.exit_code()? == Some(0))
                    })();
                    match probe_run {
                        Ok(true) => {
                            details.push(
                                "Windows AppContainer active (network + filesystem isolation)"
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

    pub(super) fn execute_windows(
        program: &str,
        args: &[&str],
        cwd: &Path,
        stdin_bytes: Option<&[u8]>,
        policy: &SandboxPolicy,
        caps: &SandboxCapabilities,
        unsafe_unsandboxed: bool,
    ) -> io::Result<WitnessExecOutput> {
        let mut use_app_container =
            caps.backend == SandboxBackend::WindowsAppContainerJob && !unsafe_unsandboxed;
        let use_job = matches!(
            caps.backend,
            SandboxBackend::WindowsAppContainerJob | SandboxBackend::WindowsJobObject
        );

        let initial_profile = if use_app_container {
            Some(app_container_profile(policy.allow_network).map_err(io::Error::other)?)
        } else {
            None
        };

        let (exe, prefix_args, acl_error) =
            resolve_windows_executable(program, cwd, initial_profile)?;
        let effective_unsafe = if let Some(reason) = acl_error {
            let needs_ac = (policy.require_network_isolation && !policy.allow_network)
                || policy.require_filesystem_isolation;
            if needs_ac && !policy.unsafe_allow_unsandboxed {
                return Ok(WitnessExecOutput {
                    success: false,
                    exit_code: None,
                    timed_out: false,
                    status_desc: reason.clone(),
                    stdout: String::new(),
                    stderr: reason.clone(),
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

        let effective_cwd = cwd
            .canonicalize()
            .map_or_else(|_| cwd.to_path_buf(), |p| strip_verbatim_prefix(&p));

        let profile = if use_app_container {
            let p = initial_profile.expect("profile initialized");
            grant_app_container_paths(p, &exe, program, &effective_cwd, &policy.extra_read_paths);
            if effective_cwd != cwd {
                let _ = p.ensure_path_access(cwd, AppContainerAccess::ReadWriteExecute);
            }
            Some(p)
        } else {
            None
        };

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
        launch.env_clear();
        for key in SAFE_BOOTSTRAP_ENV_KEYS {
            if let Ok(val) = std::env::var(key) {
                launch.env(key, val);
            }
        }
        launch
            .env("TMP", &effective_cwd)
            .env("TEMP", &effective_cwd)
            .env("TMPDIR", &effective_cwd)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        for (k, v) in &policy.extra_env {
            launch.env(k, v);
        }
        if use_app_container {
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                launch.env("LOCALAPPDATA", local_app_data);
            }
        } else {
            launch.env("LOCALAPPDATA", &effective_cwd);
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
        if matches!(prog_stem.as_str(), "cargo" | "rustc") {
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
                launch.env("CARGO_HOME", cargo);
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
        if let Some(ref in_r) = stdin_read_pipe {
            launch.stdin(in_r);
        } else if let Some(ref null_in) = null_in {
            launch.stdin(null_in);
        }
        launch.stdout(&out_write).stderr(&err_write);
        if let Some(p) = profile {
            launch.app_container(p);
        }

        let proc = if let Some(ref j) = job {
            launch.spawn_in_job(j)?
        } else {
            launch.spawn()?
        };

        drop(out_write);
        drop(err_write);
        drop(stdin_read_pipe);
        drop(null_in);

        let in_handle = if let (Some(bytes), Some(in_w)) = (stdin_bytes, stdin_write_pipe) {
            let owned = bytes.to_vec();
            Some(thread::spawn(move || {
                let mut file = File::from(in_w);
                let _ = file.write_all(&owned);
                let _ = file.flush();
            }))
        } else {
            None
        };

        let out_handle = thread::spawn(move || {
            let mut file = File::from(out_read);
            let mut buf = Vec::new();
            let _ = file.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).to_string()
        });
        let err_handle = thread::spawn(move || {
            let mut file = File::from(err_read);
            let mut buf = Vec::new();
            let _ = file.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).to_string()
        });

        let start = Instant::now();
        let outcome = proc.wait(Some(policy.timeout))?;
        let timed_out = outcome == WaitOutcome::TimedOut;
        let exit_code = if timed_out {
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
        drop(job);

        if let Some(h) = in_handle {
            let _ = h.join();
        }
        let stdout = out_handle.join().unwrap_or_default();
        let stderr = err_handle.join().unwrap_or_default();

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
                Some("Running with --unsafe-unsandboxed-witnesses fallback".to_string())
            } else {
                None
            },
        };

        if timed_out {
            return Ok(WitnessExecOutput {
                success: false,
                exit_code: None,
                timed_out: true,
                status_desc: format!(
                    "Witness timed out after {}ms (elapsed {}ms)",
                    policy.timeout.as_millis(),
                    start.elapsed().as_millis()
                ),
                stdout,
                stderr,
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
            status_desc,
            stdout,
            stderr,
            telemetry,
        })
    }
}

#[cfg(windows)]
use win_impl::{execute_windows, probe_windows};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_not_found_error_is_filesystem_not_network() {
        let stderr = "Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\nFileNotFoundError: [Errno 2] No such file or directory: '/tmp/.tmpxIkMlp/signer-key.json'\n";
        let lower = stderr.to_ascii_lowercase();
        assert!(!is_network_blocked_error(&lower));
        assert!(is_filesystem_blocked_error(&lower));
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
}
