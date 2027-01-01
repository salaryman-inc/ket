//! Native per-user OS service manager adapters for Linux (`systemd --user`), macOS
//! (`launchd` `LaunchAgent`), and Windows (user-context Scheduled Task).
//!
//! All three platform renderers and command adapters compile unconditionally across every OS
//! so unit tests, manifest validators, and test-double lifecycle suites verify all three
//! platforms deterministically without modifying the real user's OS service registration.

pub mod launchd;
pub mod systemd;
pub mod windows_task;

use super::paths::{
    ensure_private_state_dir, refuse_symlink, verify_private_file, SERVICE_REGISTRATION_FILE,
    WORKSPACE_STORAGE_SCHEMA_VERSION,
};
use crate::service_ipc::{
    negotiate_contract, NegotiatedContract, NegotiationOffer, ProtocolVersionRange,
    ServiceCapability,
};
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::write_private;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Schema version for `<state_dir>/registration.json`.
pub const SERVICE_REGISTRATION_SCHEMA_VERSION: u32 = 1;

/// Supported native per-user OS service manager platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePlatform {
    /// Linux per-user `systemd --user` unit (`ket-daemon.service`).
    LinuxSystemd,
    /// macOS per-user `launchd` `LaunchAgent` (`inc.salaryman.ket.daemon`).
    MacosLaunchd,
    /// Windows unprivileged user-context Scheduled Task (`KetPerUserService`).
    WindowsTask,
}

impl NativePlatform {
    /// Canonical string identifier for this platform.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxSystemd => "linux_systemd",
            Self::MacosLaunchd => "macos_launchd",
            Self::WindowsTask => "windows_task",
        }
    }

    /// Human-readable display label for CLI status and doctor output.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::LinuxSystemd => "systemd user unit",
            Self::MacosLaunchd => "macOS LaunchAgent (launchd)",
            Self::WindowsTask => "Windows user scheduled task",
        }
    }

    /// Detect the active native platform, honoring `KET_SERVICE_PLATFORM_OVERRIDE` for
    /// cross-platform test doubles.
    pub fn detect() -> Self {
        Self::detect_with_env(|k| std::env::var(k).ok())
    }

    /// Detect the active native platform using an explicit environment reader.
    pub fn detect_with_env(env_get: impl Fn(&str) -> Option<String>) -> Self {
        if let Some(raw) = env_get("KET_SERVICE_PLATFORM_OVERRIDE") {
            match raw.trim().to_ascii_lowercase().as_str() {
                "systemd" | "linux" | "linux_systemd" => return Self::LinuxSystemd,
                "launchd" | "macos" | "macos_launchd" => return Self::MacosLaunchd,
                "windows" | "windows_task" | "schtasks" => return Self::WindowsTask,
                _ => {}
            }
        }
        if cfg!(target_os = "macos") {
            Self::MacosLaunchd
        } else if cfg!(windows) {
            Self::WindowsTask
        } else {
            Self::LinuxSystemd
        }
    }
}

/// Persisted launch arguments stored with the native OS registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLaunchSpec {
    /// Path to the bundled `ket-daemon` executable.
    pub daemon_binary: PathBuf,
    /// Absolute per-user service state directory.
    pub state_dir: PathBuf,
    /// Optional `KET_HOME` inherited by the registered service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ket_home: Option<PathBuf>,
    /// Private diagnostic log path (`<state_dir>/service.log`).
    pub log_file: PathBuf,
    /// Loopback port (`0` selects an ephemeral port).
    #[serde(default)]
    pub port: u16,
    /// Idle seconds before unloading inactive workspaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_unload_secs: Option<u64>,
    /// Idle grace seconds before unloading under memory pressure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_idle_secs: Option<u64>,
    /// Optional live-byte memory pressure threshold string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_live_bytes: Option<String>,
    /// Optional maximum number of simultaneously resident workspaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_resident: Option<usize>,
    /// Refuse to auto-stop live legacy per-repository daemons.
    #[serde(default)]
    pub no_auto_stop_legacy: bool,
    /// Allow unsandboxed witnesses if OS primitives are unavailable.
    #[serde(default)]
    pub unsafe_unsandboxed_witnesses: bool,
}

impl ServiceLaunchSpec {
    /// Build the exact CLI argument vector passed to `ket-daemon`.
    pub fn daemon_args(&self) -> Vec<String> {
        let mut args = vec![
            "run".to_owned(),
            "--state-dir".to_owned(),
            self.state_dir.display().to_string(),
            "--port".to_owned(),
            self.port.to_string(),
            "--log-file".to_owned(),
            self.log_file.display().to_string(),
        ];
        if let Some(secs) = self.workspace_unload_secs {
            args.push("--workspace-unload-secs".to_owned());
            args.push(secs.to_string());
        }
        if let Some(secs) = self.pressure_idle_secs {
            args.push("--pressure-idle-secs".to_owned());
            args.push(secs.to_string());
        }
        if let Some(ref bytes) = self.pressure_live_bytes {
            args.push("--pressure-live-bytes".to_owned());
            args.push(bytes.clone());
        }
        if let Some(max_res) = self.max_resident {
            args.push("--max-resident".to_owned());
            args.push(max_res.to_string());
        }
        if self.no_auto_stop_legacy {
            args.push("--no-auto-stop-legacy".to_owned());
        }
        if self.unsafe_unsandboxed_witnesses {
            args.push("--unsafe-unsandboxed-witnesses".to_owned());
        }
        args
    }
}

/// Snapshot of the previously registered `ket-daemon` binary saved before an upgrade
/// to support rollback and safe recovery instructions if the new version fails readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviousVersionSnapshot {
    /// Previous `ket-daemon` executable path.
    pub daemon_binary: PathBuf,
    /// Previous software version string.
    pub daemon_version: String,
    /// Previous supported IPC protocol range.
    pub protocol_range: ProtocolVersionRange,
    /// Previous storage schema version.
    pub storage_schema_version: u32,
    /// Unix timestamp when the upgrade replaced this snapshot.
    pub replaced_at_unix: u64,
}

/// Persisted user-private (`0600`) service registration record stored at `<state_dir>/registration.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRegistrationRecord {
    /// Record schema version (`1`).
    pub schema_version: u32,
    /// Native OS service manager platform.
    pub platform: NativePlatform,
    /// Native OS service identifier (unit name, launchd label, or Windows task name).
    pub service_name: String,
    /// Path to the native OS unit file, `LaunchAgent` plist, or task XML file.
    pub artifact_path: PathBuf,
    /// Registered `ket-daemon` executable path.
    pub daemon_binary: PathBuf,
    /// Registered `ket-daemon` software version.
    pub daemon_version: String,
    /// Registered `ket-daemon` supported IPC protocol version range.
    pub protocol_range: ProtocolVersionRange,
    /// Registered `ket-daemon` supported workspace storage schema version.
    pub storage_schema_version: u32,
    /// Absolute per-user service state directory.
    pub state_dir: PathBuf,
    /// Private service log path.
    pub log_path: PathBuf,
    /// Persisted launch arguments used when regenerating native manager definitions.
    pub launch_spec: ServiceLaunchSpec,
    /// Whether automatic sign-in startup is enabled.
    pub enabled_at_login: bool,
    /// Unix timestamp of initial registration.
    pub registered_at_unix: u64,
    /// Unix timestamp of last registration update.
    pub updated_at_unix: u64,
    /// Optional previous version snapshot for rollback/recovery after upgrades.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<PreviousVersionSnapshot>,
}

impl ServiceRegistrationRecord {
    /// Load `<state_dir>/registration.json` if present, verifying permissions and schema.
    pub fn load_optional(state_dir: &Path) -> WorkspaceResult<Option<Self>> {
        let path = state_dir.join(SERVICE_REGISTRATION_FILE);
        refuse_symlink(&path)?;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(WorkspaceError::from_io_error(
                    "Inspect registration.json",
                    &e,
                ));
            }
            Ok(_) => {}
        }
        verify_private_file(&path)?;
        let bytes = fs::read(&path)
            .map_err(|e| WorkspaceError::from_io_error("Read registration.json", &e))?;
        let record: Self = serde_json::from_slice(&bytes).map_err(|e| {
            WorkspaceError::integrity_error(format!("Malformed registration.json: {e}"))
        })?;
        if record.schema_version != SERVICE_REGISTRATION_SCHEMA_VERSION {
            return Err(WorkspaceError::integrity_error(format!(
                "Unsupported registration.json schemaVersion {}",
                record.schema_version
            )));
        }
        Ok(Some(record))
    }

    /// Persist this registration record atomically (`0600`) inside `state_dir`.
    pub fn save(&self, state_dir: &Path) -> WorkspaceResult<()> {
        ensure_private_state_dir(state_dir)?;
        let path = state_dir.join(SERVICE_REGISTRATION_FILE);
        refuse_symlink(&path)?;
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| WorkspaceError::general(format!("Encode registration.json: {e}")))?;
        write_private(&path, &encoded, true).map_err(WorkspaceError::from_legacy_message)
    }

    /// Remove `<state_dir>/registration.json` if it exists.
    pub fn remove_if_exists(state_dir: &Path) -> WorkspaceResult<()> {
        let path = state_dir.join(SERVICE_REGISTRATION_FILE);
        refuse_symlink(&path)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(WorkspaceError::from_io_error("Remove registration.json", &e)),
        }
    }
}

/// Machine-readable version, protocol, and storage metadata reported by `ket-daemon metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonBinaryMetadata {
    /// Software version reported by `ket-daemon`.
    pub software_version: String,
    /// Inclusive IPC protocol version range supported by `ket-daemon`.
    pub protocol_range: ProtocolVersionRange,
    /// Required IPC capabilities advertised by `ket-daemon`.
    #[serde(default)]
    pub required_capabilities: BTreeSet<ServiceCapability>,
    /// Optional IPC capabilities advertised by `ket-daemon`.
    #[serde(default)]
    pub optional_capabilities: BTreeSet<ServiceCapability>,
    /// Workspace storage schema version supported by `ket-daemon`.
    pub storage_schema_version: u32,
    /// Executable path reported by `ket-daemon`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
}

impl DaemonBinaryMetadata {
    /// Convert this daemon metadata into an IPC [`NegotiationOffer`].
    pub fn to_negotiation_offer(&self) -> NegotiationOffer {
        NegotiationOffer {
            protocol_range: self.protocol_range,
            required_capabilities: self.required_capabilities.clone(),
            optional_capabilities: self.optional_capabilities.clone(),
            software_version: self.software_version.clone(),
        }
    }
}

/// Resolve the bundled `ket-daemon` executable paired with `cli_exe`.
///
/// Priority:
/// 1. Explicit `explicit_override` (`--daemon-bin`)
/// 2. `KET_DAEMON_BIN` environment variable
/// 3. Sibling `ket-daemon` (or `ket-daemon.exe` on Windows) next to `cli_exe` or its canonical target
pub fn resolve_bundled_daemon_binary(
    cli_exe: &Path,
    explicit_override: Option<&Path>,
) -> WorkspaceResult<PathBuf> {
    if let Some(path) = explicit_override {
        return validate_daemon_executable(path);
    }
    if let Some(env_bin) = std::env::var_os("KET_DAEMON_BIN").filter(|v| !v.is_empty()) {
        return validate_daemon_executable(Path::new(&env_bin));
    }

    let bin_name = format!("ket-daemon{}", std::env::consts::EXE_SUFFIX);
    let mut candidate_dirs = Vec::new();
    if let Some(parent) = cli_exe.parent() {
        candidate_dirs.push(parent.to_path_buf());
        if parent.ends_with("deps") {
            if let Some(grand) = parent.parent() {
                candidate_dirs.push(grand.to_path_buf());
            }
        }
    }
    if let Ok(canon) = cli_exe.canonicalize() {
        if let Some(parent) = canon.parent() {
            if !candidate_dirs.iter().any(|d| d == parent) {
                candidate_dirs.push(parent.to_path_buf());
            }
            if parent.ends_with("deps") {
                if let Some(grand) = parent.parent() {
                    if !candidate_dirs.iter().any(|d| d == grand) {
                        candidate_dirs.push(grand.to_path_buf());
                    }
                }
            }
        }
    }

    for dir in &candidate_dirs {
        let candidate = dir.join(&bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(WorkspaceError::missing_dependency(format!(
        "Bundled `{bin_name}` executable not found alongside `{}`",
        cli_exe.display()
    ))
    .with_next_step(
        "Reinstall Ket from a complete distribution archive containing both `ket` and `ket-daemon`, or build `cargo build -p ket-daemon`.",
    )
    .with_details(json!({
        "kind": "missing_ket_daemon_binary",
        "searchedDirs": candidate_dirs,
    })))
}

fn validate_daemon_executable(path: &Path) -> WorkspaceResult<PathBuf> {
    if !path.is_file() {
        return Err(WorkspaceError::missing_dependency(format!(
            "Configured ket-daemon executable not found: {}",
            path.display()
        ))
        .with_next_step(
            "Verify the Ket installation contains `ket-daemon` alongside `ket`, or unset KET_DAEMON_BIN.",
        )
        .with_details(json!({
            "kind": "missing_ket_daemon_binary",
            "path": path,
        })));
    }
    Ok(path.to_path_buf())
}

/// Probe `daemon_bin metadata` to verify executable integrity, protocol version range, and
/// storage schema version before registering or switching versions.
pub fn probe_daemon_binary(daemon_bin: &Path) -> WorkspaceResult<DaemonBinaryMetadata> {
    let output = Command::new(daemon_bin)
        .arg("metadata")
        .output()
        .map_err(|e| {
            WorkspaceError::service_unavailable(format!(
                "Failed to execute `{}` metadata probe: {e}",
                daemon_bin.display()
            ))
            .with_next_step("Verify `ket-daemon` permissions and reinstall matching Ket binaries.")
            .with_details(json!({
                "kind": "daemon_probe_failed",
                "daemonBinary": daemon_bin,
            }))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WorkspaceError::service_unavailable(format!(
            "`{}` metadata probe exited with {:?}: {}",
            daemon_bin.display(),
            output.status.code(),
            stderr.trim()
        ))
        .with_next_step("Verify `ket` and `ket-daemon` come from a matching Ket release.")
        .with_details(json!({
            "kind": "daemon_probe_failed",
            "daemonBinary": daemon_bin,
            "exitCode": output.status.code(),
        })));
    }
    let meta: DaemonBinaryMetadata = serde_json::from_slice(&output.stdout).map_err(|e| {
        WorkspaceError::integrity_error(format!(
            "Malformed metadata JSON from `{}`: {e}",
            daemon_bin.display()
        ))
        .with_next_step("Reinstall Ket so `ket` and `ket-daemon` are from the same release.")
    })?;
    meta.protocol_range.validate()?;
    Ok(meta)
}

/// Verify protocol and storage schema compatibility between `client_offer` and `daemon_meta`
/// before registering or performing an upgrade switch.
pub fn verify_daemon_compatibility(
    daemon_meta: &DaemonBinaryMetadata,
    client_offer: &NegotiationOffer,
) -> WorkspaceResult<NegotiatedContract> {
    if daemon_meta.storage_schema_version != WORKSPACE_STORAGE_SCHEMA_VERSION {
        return Err(WorkspaceError::service_unavailable(format!(
            "Incompatible workspace storage schema version: CLI supports schema v{}, but ket-daemon {} requires schema v{}",
            WORKSPACE_STORAGE_SCHEMA_VERSION,
            daemon_meta.software_version,
            daemon_meta.storage_schema_version
        ))
        .with_next_step("Install a matching Ket release where `ket` and `ket-daemon` share the same storage schema version.")
        .with_next_step("If upgrading failed, keep the previous version or run `ket service disable` to stay in standalone mode.")
        .with_details(json!({
            "kind": "incompatible_storage_schema",
            "clientStorageSchemaVersion": WORKSPACE_STORAGE_SCHEMA_VERSION,
            "daemonStorageSchemaVersion": daemon_meta.storage_schema_version,
            "clientSoftwareVersion": client_offer.software_version,
            "daemonSoftwareVersion": daemon_meta.software_version,
        })));
    }
    let daemon_offer = daemon_meta.to_negotiation_offer();
    negotiate_contract(client_offer, &daemon_offer)
}

/// Live registration and runtime status queried from the native OS service manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeManagerState {
    /// Active native OS platform.
    pub platform: NativePlatform,
    /// Native OS service identifier.
    pub service_name: String,
    /// Path to the native unit file, plist, or Windows task XML file.
    pub artifact_path: PathBuf,
    /// Whether the native unit/plist/XML artifact exists on disk.
    pub artifact_exists: bool,
    /// Whether the native OS service manager binary/session is reachable.
    pub manager_available: bool,
    /// Diagnostic explanation when `manager_available == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager_error: Option<String>,
    /// Whether the service is registered in the native OS service manager.
    pub registered: bool,
    /// Whether automatic startup at user sign-in is enabled.
    pub enabled_at_login: bool,
    /// Whether the native OS service manager reports the daemon as currently running.
    pub running: bool,
    /// Process ID reported by the native OS manager when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Last exit status reported by the native OS manager when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    /// Concise raw status label from the OS manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_status: Option<String>,
}

/// Structural health classification of service registration across `registration.json`
/// and the native OS service manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RegistrationHealth {
    /// Neither `registration.json` nor a native OS registration exists.
    Unregistered,
    /// `registration.json` and the native OS registration agree and are intact.
    Registered,
    /// Partial or drifted registration detected (safe repair required via `install` / `enable` / `uninstall`).
    Partial { reason: String },
}

/// Compare persisted `registration.json` with live [`NativeManagerState`] to detect partial
/// or drifted registration safely.
pub fn evaluate_registration_health(
    record: Option<&ServiceRegistrationRecord>,
    native: &NativeManagerState,
) -> RegistrationHealth {
    match (record, native.registered || native.artifact_exists) {
        (None, false) => RegistrationHealth::Unregistered,
        (None, true) => RegistrationHealth::Partial {
            reason: format!(
                "Native {} registration exists at {} without Ket registration metadata",
                native.platform.display_name(),
                native.artifact_path.display()
            ),
        },
        (Some(rec), false) => RegistrationHealth::Partial {
            reason: format!(
                "Ket registration metadata exists for {} but native registration at {} is missing",
                rec.service_name,
                native.artifact_path.display()
            ),
        },
        (Some(rec), true) => {
            if rec.platform != native.platform {
                return RegistrationHealth::Partial {
                    reason: format!(
                        "Registration metadata targets {} but host platform is {}",
                        rec.platform.as_str(),
                        native.platform.as_str()
                    ),
                };
            }
            if !native.artifact_exists {
                return RegistrationHealth::Partial {
                    reason: format!(
                        "Native registration artifact {} is missing from disk",
                        native.artifact_path.display()
                    ),
                };
            }
            if !rec.daemon_binary.is_file() {
                return RegistrationHealth::Partial {
                    reason: format!(
                        "Registered ket-daemon executable {} is missing",
                        rec.daemon_binary.display()
                    ),
                };
            }
            RegistrationHealth::Registered
        }
    }
}

/// Unified facade dispatching lifecycle actions to the selected native OS service manager.
#[derive(Debug, Clone, Copy)]
pub struct NativeServiceAdapter {
    platform: NativePlatform,
}

impl NativeServiceAdapter {
    /// Construct an adapter for the detected host platform (or `KET_SERVICE_PLATFORM_OVERRIDE`).
    pub fn detect() -> Self {
        Self {
            platform: NativePlatform::detect(),
        }
    }

    /// Construct an adapter pinned to an explicit [`NativePlatform`].
    pub const fn for_platform(platform: NativePlatform) -> Self {
        Self { platform }
    }

    /// Return the underlying [`NativePlatform`].
    pub const fn platform(self) -> NativePlatform {
        self.platform
    }

    /// Return the native OS service identifier (unit name, launchd label, or Windows task name).
    pub fn service_name(self) -> String {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::SERVICE_UNIT_NAME.to_owned(),
            NativePlatform::MacosLaunchd => launchd::LAUNCH_AGENT_LABEL.to_owned(),
            NativePlatform::WindowsTask => windows_task::resolve_task_name(),
        }
    }

    /// Resolve the unprivileged per-user registration artifact path.
    pub fn artifact_path(self, state_dir: &Path) -> WorkspaceResult<PathBuf> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::unit_file_path(),
            NativePlatform::MacosLaunchd => launchd::plist_file_path(),
            NativePlatform::WindowsTask => Ok(windows_task::task_xml_path(state_dir)),
        }
    }

    /// Register the native per-user service without enabling login startup or starting it.
    pub fn register_disabled(self, spec: &ServiceLaunchSpec) -> WorkspaceResult<PathBuf> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::register(spec, false),
            NativePlatform::MacosLaunchd => launchd::register(spec, false),
            NativePlatform::WindowsTask => windows_task::register(spec, false),
        }
    }

    /// Register (or update) the native per-user service and enable automatic login startup.
    pub fn register_and_enable(self, spec: &ServiceLaunchSpec) -> WorkspaceResult<PathBuf> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::register(spec, true),
            NativePlatform::MacosLaunchd => launchd::register(spec, true),
            NativePlatform::WindowsTask => windows_task::register(spec, true),
        }
    }

    /// Start the registered service via the native OS manager without modifying startup policy.
    pub fn start(self, spec: &ServiceLaunchSpec) -> WorkspaceResult<()> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::start(),
            NativePlatform::MacosLaunchd => launchd::start(spec),
            NativePlatform::WindowsTask => windows_task::start(),
        }
    }

    /// Stop the running service via the native OS manager without disabling startup policy.
    pub fn stop(self, state_dir: &Path) -> WorkspaceResult<()> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::stop(),
            NativePlatform::MacosLaunchd => launchd::stop(),
            NativePlatform::WindowsTask => {
                let _ = state_dir;
                windows_task::stop()
            }
        }
    }

    /// Disable automatic sign-in startup in the native OS manager while preserving registration.
    pub fn disable(self, spec: &ServiceLaunchSpec) -> WorkspaceResult<()> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::disable(),
            NativePlatform::MacosLaunchd => launchd::disable(spec),
            NativePlatform::WindowsTask => windows_task::disable(spec),
        }
    }

    /// Stop, disable startup, and completely remove the native OS service registration.
    pub fn unregister(self, state_dir: &Path) -> WorkspaceResult<()> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::unregister(),
            NativePlatform::MacosLaunchd => launchd::unregister(),
            NativePlatform::WindowsTask => windows_task::unregister(state_dir),
        }
    }

    /// Query registration, login-startup state, running status, and manager health.
    pub fn query_state(self, state_dir: &Path) -> WorkspaceResult<NativeManagerState> {
        match self.platform {
            NativePlatform::LinuxSystemd => systemd::query_state(),
            NativePlatform::MacosLaunchd => launchd::query_state(),
            NativePlatform::WindowsTask => windows_task::query_state(state_dir),
        }
    }
}

pub(crate) fn run_manager_command(
    program: &str,
    args: &[&str],
    platform: NativePlatform,
) -> WorkspaceResult<Output> {
    Command::new(program).args(args).output().map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            WorkspaceError::service_unavailable(format!(
                "Native {} manager command `{program}` is not installed or not on PATH",
                platform.display_name()
            ))
            .with_next_step(platform_unsupported_hint(platform))
            .with_next_step("Ket remains fully functional in default standalone mode.")
            .with_details(json!({
                "kind": "native_manager_unavailable",
                "platform": platform.as_str(),
                "command": program,
            }))
        } else {
            WorkspaceError::from_io_error(format!("Execute `{program}`"), &e)
        }
    })
}

pub(crate) const fn platform_unsupported_hint(platform: NativePlatform) -> &'static str {
    match platform {
        NativePlatform::LinuxSystemd => {
            "Ensure a systemd user session is active (check `systemctl --user status` and `XDG_RUNTIME_DIR`). For headless/pre-login Linux hosts, enable lingering explicitly (`loginctl enable-linger <user>`) or run `ket service start --foreground`."
        }
        NativePlatform::MacosLaunchd => {
            "macOS LaunchAgents require an interactive GUI user session (`gui/<uid>`). Run from a signed-in macOS user session or stay in standalone mode."
        }
        NativePlatform::WindowsTask => {
            "Ensure Windows Task Scheduler is enabled and `schtasks.exe` is accessible for the current user account, or stay in standalone mode."
        }
    }
}

pub(crate) fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn override_unit_dir() -> WorkspaceResult<Option<PathBuf>> {
    if let Some(raw) = std::env::var("KET_SERVICE_UNIT_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        let p = PathBuf::from(raw);
        if !p.is_absolute() {
            return Err(WorkspaceError::invalid_invocation(
                "KET_SERVICE_UNIT_DIR must be an absolute path",
            ));
        }
        return Ok(Some(p));
    }
    Ok(None)
}
