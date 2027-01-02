//! Trust-scoped, secret-free dependency environment fingerprinting and config normalization.

use ket_core::{NodeKind, SemanticGraph, SemanticNode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::Read as _,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{mpsc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant, UNIX_EPOCH},
};

const ENV_FINGERPRINT_DOMAIN: &[u8] = b"ket-dep-env-v2:";
const TRUST_SCOPE_DOMAIN: &[u8] = b"ket-dep-trust-scope-v2:";
const EMPTY_ENV_DOMAIN: &[u8] = b"ket-dep-empty-v2:";
const TOOL_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const TOOL_PROBE_MAX_OUTPUT_BYTES: usize = 4096;
const TOOL_PROBE_SMALL_BINARY_HASH_CAP: u64 = 64 * 1024;
const TOOL_PROBE_CACHE_MAX_ENTRIES: usize = 128;

const fn default_timeout_seconds() -> u64 {
    180
}

const fn default_true() -> bool {
    true
}

/// Declarative installation policy controlling resolution strictness and host fallback behavior.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyInstallPolicy {
    #[serde(default)]
    pub frozen_lockfile: bool,
    #[serde(default)]
    pub ignore_scripts: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default = "default_true")]
    pub allow_host_fallback: bool,
    #[serde(default)]
    pub require_verified_install: bool,
}

impl Default for DependencyInstallPolicy {
    fn default() -> Self {
        Self {
            frozen_lockfile: false,
            ignore_scripts: false,
            offline: false,
            allow_host_fallback: true,
            require_verified_install: false,
        }
    }
}

/// Workspace dependency management configuration persisted in `.ket/config.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyConfig {
    #[serde(default)]
    pub(super) commands: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(super) auto_update_on_check: bool,
    #[serde(default = "default_timeout_seconds")]
    pub(super) timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) providers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) flags: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(super) policy: DependencyInstallPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) trust_scope: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) env_keys: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) toolchain_overrides: BTreeMap<String, String>,
}

impl DependencyConfig {
    /// Configured per-ecosystem installer commands.
    pub const fn commands(&self) -> &BTreeMap<String, Vec<String>> {
        &self.commands
    }

    /// Whether checks automatically run dependency updates when manifests drift.
    pub const fn auto_update_on_check(&self) -> bool {
        self.auto_update_on_check
    }

    /// Configured dependency installer timeout in seconds.
    pub const fn timeout_seconds(&self) -> u64 {
        self.timeout_seconds
    }

    /// Optional explicit per-ecosystem provider names.
    pub const fn providers(&self) -> &BTreeMap<String, String> {
        &self.providers
    }

    /// Optional explicit per-ecosystem installation flags.
    pub const fn flags(&self) -> &BTreeMap<String, Vec<String>> {
        &self.flags
    }

    /// Declarative installation policy.
    pub const fn policy(&self) -> &DependencyInstallPolicy {
        &self.policy
    }

    /// Optional explicit trust scope label.
    pub fn trust_scope(&self) -> Option<&str> {
        self.trust_scope.as_deref()
    }

    /// Optional environment variable names folded into the trust-scope digest without persisting values.
    pub const fn env_keys(&self) -> &BTreeMap<String, Vec<String>> {
        &self.env_keys
    }

    /// Optional explicit toolchain version overrides per ecosystem.
    pub const fn toolchain_overrides(&self) -> &BTreeMap<String, String> {
        &self.toolchain_overrides
    }
}

/// Platform and toolchain fingerprint inputs for deterministic environment keying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintPlatformContext {
    pub os: String,
    pub arch: String,
    pub abi: String,
    pub provider_version_overrides: BTreeMap<String, String>,
    pub toolchain_version_overrides: BTreeMap<String, String>,
}

impl Default for FingerprintPlatformContext {
    fn default() -> Self {
        Self::host()
    }
}

impl FingerprintPlatformContext {
    /// Construct platform context from the current host OS, architecture, and ABI.
    pub fn host() -> Self {
        Self {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            abi: host_abi().to_owned(),
            provider_version_overrides: BTreeMap::new(),
            toolchain_version_overrides: BTreeMap::new(),
        }
    }
}

/// Secret-free summary of all inputs that contributed to an immutable environment key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FingerprintInputsSummary {
    pub ecosystem: String,
    #[serde(default)]
    pub normalized_manifest_paths: Vec<String>,
    #[serde(default)]
    pub lockfile_paths: Vec<String>,
    #[serde(default)]
    pub layout_config_paths: Vec<String>,
    #[serde(default)]
    pub workspace_layout: Vec<String>,
    pub provider_name: String,
    pub provider_version: String,
    pub toolchain_version: String,
    pub os: String,
    pub arch: String,
    pub abi: String,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub policy: DependencyInstallPolicy,
    pub trust_scope_label: String,
    pub trust_scope_digest: String,
    pub manifest_fingerprint: String,
}

/// Computed trust-scoped environment fingerprint paired with its secret-free summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputedEnvironmentFingerprint {
    pub env_fingerprint: String,
    pub manifest_fingerprint: String,
    pub inputs: FingerprintInputsSummary,
    pub is_empty: bool,
    pub has_secret_config: bool,
}

/// Content source for a manifest or layout file fed into fingerprinting.
#[derive(Clone, Debug)]
pub(super) enum ManifestFileContent<'a> {
    Bytes(&'a [u8]),
    BlobSha512(&'a [u8]),
}

/// Return the compile-time host target ABI identifier.
pub const fn host_abi() -> &'static str {
    #[cfg(target_env = "gnu")]
    {
        "gnu"
    }
    #[cfg(target_env = "musl")]
    {
        "musl"
    }
    #[cfg(target_env = "msvc")]
    {
        "msvc"
    }
    #[cfg(target_env = "sgx")]
    {
        "sgx"
    }
    #[cfg(not(any(
        target_env = "gnu",
        target_env = "musl",
        target_env = "msvc",
        target_env = "sgx"
    )))]
    {
        "unknown"
    }
}

/// Normalize a relative manifest or workspace path to canonical POSIX slash form.
pub fn normalize_manifest_path(raw: &str) -> Option<String> {
    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Classify a primary manifest or lockfile path into its dependency ecosystem.
pub(crate) fn ecosystem(path: &str) -> Option<&'static str> {
    let normalized = normalize_manifest_path(path)?;
    let name = normalized.rsplit('/').next()?;
    match name {
        "package.json"
        | "package-lock.json"
        | "pnpm-lock.yaml"
        | "bun.lock"
        | "yarn.lock"
        | "bun.lockb"
        | "npm-shrinkwrap.json" => Some("npm"),
        "Cargo.toml" | "Cargo.lock" => Some("cargo"),
        "pyproject.toml"
        | "uv.lock"
        | "poetry.lock"
        | "pdm.lock"
        | "Pipfile"
        | "Pipfile.lock" => Some("python"),
        n if n.starts_with("requirements")
            && Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")) =>
        {
            Some("python")
        }
        _ => None,
    }
}

/// Return `true` when `path` is a lockfile for its ecosystem.
pub(super) fn is_lockfile(path: &str) -> bool {
    let Some(normalized) = normalize_manifest_path(path) else {
        return false;
    };
    let Some(name) = normalized.rsplit('/').next() else {
        return false;
    };
    matches!(
        name,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "yarn.lock"
            | "bun.lockb"
            | "npm-shrinkwrap.json"
            | "Cargo.lock"
            | "uv.lock"
            | "poetry.lock"
            | "pdm.lock"
            | "Pipfile.lock"
    )
}

/// Classify ecosystem workspace-layout, toolchain, or registry configuration files.
pub(super) fn layout_config_ecosystem(path: &str) -> Option<&'static str> {
    let normalized = normalize_manifest_path(path)?;
    if normalized == ".cargo/config.toml"
        || normalized == ".cargo/config"
        || normalized.ends_with("/.cargo/config.toml")
        || normalized.ends_with("/.cargo/config")
    {
        return Some("cargo");
    }
    let name = normalized.rsplit('/').next()?;
    match name {
        "pnpm-workspace.yaml"
        | ".npmrc"
        | ".yarnrc"
        | ".yarnrc.yml"
        | ".nvmrc"
        | ".node-version"
        | "bunfig.toml" => Some("npm"),
        "rust-toolchain" | "rust-toolchain.toml" => Some("cargo"),
        ".python-version" | "uv.toml" | "pip.conf" | "poetry.toml" => Some("python"),
        _ => None,
    }
}

/// Return `true` when a layout/config file commonly carries registry credentials or auth tokens.
pub(super) fn is_secret_bearing_config(path: &str) -> bool {
    let Some(normalized) = normalize_manifest_path(path) else {
        return false;
    };
    if normalized.ends_with(".cargo/config.toml") || normalized.ends_with(".cargo/config") {
        return true;
    }
    let Some(name) = normalized.rsplit('/').next() else {
        return false;
    };
    matches!(
        name,
        ".npmrc" | ".yarnrc" | ".yarnrc.yml" | "pip.conf" | "uv.toml" | "poetry.toml"
    )
}

/// Redact URL credentials, bearer tokens, secret key-value assignments, and known secret values
/// so raw secrets are never persisted in state files, metadata, or error diagnostics.
pub fn sanitize_for_persistence(text: &str, extra_secrets: &[String]) -> String {
    let mut out = text.to_owned();
    for secret in extra_secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out = redact_url_credentials(&out);
    out = redact_auth_headers(&out);
    out = redact_key_value_secrets(&out);
    out = redact_prefixed_tokens(&out);
    out
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(rest.len());
        let url_body = &rest[..end];
        let authority_end = url_body.find('/').unwrap_or(url_body.len());
        let authority = &url_body[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else {
            out.push_str(url_body);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn redact_auth_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let remaining = &input[i..];
        let lower = remaining.to_ascii_lowercase();
        let matched = if lower.starts_with("bearer ") {
            Some("Bearer ")
        } else if lower.starts_with("basic ") {
            Some("Basic ")
        } else {
            None
        };
        if let Some(prefix) = matched {
            out.push_str(prefix);
            i += prefix.len();
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'\'' | b',' | b';' | b')')
            {
                i += 1;
            }
            out.push_str("[REDACTED]");
        } else if let Some(ch) = remaining.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_key_value_secrets(input: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "_authtoken",
        "authtoken",
        "auth_token",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "passwd",
        "secret",
        "apikey",
        "api_key",
        "private_key",
        "token",
    ];
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let rem = &input[i..];
        let mut matched_len = None;
        let rem_lower = rem.to_ascii_lowercase();
        for key in SENSITIVE_KEYS {
            if rem_lower.starts_with(key) {
                let after = &rem[key.len()..];
                if after.starts_with('=') || after.starts_with(':') {
                    matched_len = Some(key.len() + 1);
                    break;
                }
            }
        }
        if let Some(prefix_len) = matched_len {
            out.push_str(&rem[..prefix_len]);
            i += prefix_len;
            while i < input.len() && input.as_bytes()[i] == b' ' {
                out.push(' ');
                i += 1;
            }
            let quote = input.as_bytes().get(i).copied().filter(|b| *b == b'"' || *b == b'\'');
            if let Some(q) = quote {
                out.push(q as char);
                i += 1;
                while i < input.len() && input.as_bytes()[i] != q {
                    i += 1;
                }
                out.push_str("[REDACTED]");
                if i < input.len() {
                    out.push(q as char);
                    i += 1;
                }
            } else {
                while i < input.len()
                    && !input.as_bytes()[i].is_ascii_whitespace()
                    && !matches!(input.as_bytes()[i], b',' | b';' | b')' | b']' | b'}')
                {
                    i += 1;
                }
                out.push_str("[REDACTED]");
            }
        } else if let Some(ch) = rem.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_prefixed_tokens(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "github_pat_",
        "gho_",
        "ghs_",
        "ghu_",
        "npm_",
        "pypi-",
        "sk-",
        "AKIA",
    ];
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let rem = &input[i..];
        let matched = PREFIXES.iter().find(|p| rem.starts_with(*p));
        if let Some(prefix) = matched {
            let token_end = rem
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
                .unwrap_or(rem.len());
            if token_end >= prefix.len() + 6 {
                out.push_str("[REDACTED]");
                i += token_end;
                continue;
            }
        }
        if let Some(ch) = rem.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn feed_len_str(h: &mut Sha384, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn feed_manifest_content(h: &mut Sha384, content: &ManifestFileContent<'_>) {
    match content {
        ManifestFileContent::BlobSha512(digest) => {
            h.update([1u8]);
            h.update(digest);
        }
        ManifestFileContent::Bytes(bytes) => {
            h.update([0u8]);
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
    }
}

/// Use the graph's asset index, including proposed edits, never a walk of the live checkout.
/// Blob pointers already authenticate large lockfiles by content, independent of storage codec.
pub fn fingerprints(graph: &SemanticGraph) -> BTreeMap<String, String> {
    let mut files: BTreeMap<(&'static str, String), &SemanticNode> = BTreeMap::new();
    for node in graph.get_nodes_by_module("__assets__") {
        let raw_path = node.file_path.as_deref().unwrap_or(&node.name);
        if node.kind == NodeKind::Asset {
            if let Some(key) = ecosystem(raw_path) {
                if let Some(norm) = normalize_manifest_path(raw_path) {
                    files.insert((key, norm), node);
                }
            }
        }
    }
    let mut hashes = BTreeMap::new();
    for ((key, path), node) in files {
        let h = hashes.entry(key).or_insert_with(Sha384::new);
        feed_len_str(h, &path);
        if let Some(blob) = &node.blob_ref {
            h.update([1]);
            h.update(&blob.sha512);
        } else {
            h.update([0]);
            h.update((node.body.len() as u64).to_be_bytes());
            h.update(&node.body);
        }
    }
    hashes
        .into_iter()
        .map(|(k, h)| (k.to_owned(), hex::encode(h.finalize())))
        .collect()
}

fn is_shell_wrapper(program_basename: &str) -> bool {
    matches!(
        program_basename,
        "sh" | "bash" | "dash" | "zsh" | "cmd" | "cmd.exe" | "pwsh" | "powershell"
    )
}

fn command_program_basename(cmd: &[String]) -> Option<String> {
    let prog = cmd.first()?.trim();
    if prog.is_empty() {
        return None;
    }
    let base = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog);
    Some(base.to_ascii_lowercase())
}

fn resolve_provider_name(
    eco: &str,
    cfg: Option<&DependencyConfig>,
    lockfiles: &[String],
) -> String {
    if let Some(explicit) = cfg.and_then(|c| c.providers.get(eco)) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Some(base) = cfg
        .and_then(|c| c.commands.get(eco))
        .and_then(|cmd| command_program_basename(cmd))
    {
        return base;
    }
    match eco {
        "npm" => {
            if lockfiles.iter().any(|p| p.ends_with("pnpm-lock.yaml")) {
                "pnpm".to_owned()
            } else if lockfiles.iter().any(|p| p.ends_with("yarn.lock")) {
                "yarn".to_owned()
            } else if lockfiles
                .iter()
                .any(|p| p.ends_with("bun.lock") || p.ends_with("bun.lockb"))
            {
                "bun".to_owned()
            } else {
                "npm".to_owned()
            }
        }
        "cargo" => "cargo".to_owned(),
        "python" => {
            if lockfiles.iter().any(|p| p.ends_with("uv.lock")) {
                "uv".to_owned()
            } else if lockfiles.iter().any(|p| p.ends_with("poetry.lock")) {
                "poetry".to_owned()
            } else if lockfiles.iter().any(|p| p.ends_with("pdm.lock")) {
                "pdm".to_owned()
            } else {
                "python".to_owned()
            }
        }
        other => other.to_owned(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ToolProbeCacheKey {
    tool: String,
    offline: bool,
    resolved_path: Option<PathBuf>,
    canonical_path: Option<PathBuf>,
    file_len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    ctime_secs: Option<i64>,
    ctime_nanos: Option<u32>,
    ino: Option<u64>,
    dev: Option<u64>,
    small_binary_digest: Option<[u8; 48]>,
    selector_digest: [u8; 48],
}

fn is_allowed_probe_tool(tool: &str) -> bool {
    matches!(
        tool,
        "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "node"
            | "cargo"
            | "rustc"
            | "python3"
            | "python"
            | "uv"
            | "poetry"
            | "pdm"
            | "pip3"
            | "pip"
    )
}

fn filter_absolute_path_dirs(path_env: Option<&OsStr>) -> Vec<PathBuf> {
    let Some(raw) = path_env else {
        return Vec::new();
    };
    std::env::split_paths(raw)
        .filter(|dir| {
            dir.is_absolute()
                && !dir
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
        })
        .collect()
}

fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(super) fn resolve_tool_executable(tool: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if !is_allowed_probe_tool(tool) {
        return None;
    }
    for dir in filter_absolute_path_dirs(path_env) {
        let direct = dir.join(tool);
        if is_executable_regular_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            for ext in [".exe", ".cmd", ".bat", ".com"] {
                let candidate = dir.join(format!("{tool}{ext}"));
                if is_executable_regular_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn selector_env_keys_for_tool(tool: &str) -> &'static [&'static str] {
    match tool {
        "cargo" | "rustc" => &["RUSTUP_TOOLCHAIN", "RUSTUP_HOME"],
        "python" | "python3" | "pip" | "pip3" | "uv" | "poetry" | "pdm" => {
            &["VIRTUAL_ENV", "PYENV_VERSION", "UV_PYTHON"]
        }
        "node" | "npm" | "pnpm" | "yarn" | "bun" => &["NVM_BIN", "VOLTA_HOME", "COREPACK_HOME"],
        _ => &[],
    }
}

fn resolve_rustup_home_dir() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("RUSTUP_HOME") {
        let p = PathBuf::from(explicit);
        if p.is_absolute() {
            return Some(p);
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let candidate = PathBuf::from(home).join(".rustup");
    candidate.is_dir().then_some(candidate)
}

fn rustup_toolchain_installed_offline(rustup_home: &Path, requested: &str) -> bool {
    let toolchains_dir = rustup_home.join("toolchains");
    let Ok(rd) = fs::read_dir(&toolchains_dir) else {
        return true;
    };
    let mut found_any = false;
    for entry in rd.flatten() {
        found_any = true;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == requested || name_str.starts_with(&format!("{requested}-")) {
            return true;
        }
    }
    !found_any
}

fn compute_selector_digest(
    tool: &str,
    path_env: Option<&OsStr>,
    include_path_digest: bool,
) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"ket-tool-selector-v1:");
    feed_len_str(&mut h, tool);
    for key in selector_env_keys_for_tool(tool) {
        feed_len_str(&mut h, key);
        if let Some(val) = std::env::var_os(key) {
            h.update([1u8]);
            h.update(Sha384::digest(val.to_string_lossy().as_bytes()));
        } else {
            h.update([0u8]);
        }
    }
    if matches!(tool, "cargo" | "rustc") {
        if let Some(rh) = resolve_rustup_home_dir() {
            h.update([1u8]);
            h.update(Sha384::digest(rh.to_string_lossy().as_bytes()));
        } else {
            h.update([0u8]);
        }
    }
    if include_path_digest {
        let dirs = filter_absolute_path_dirs(path_env);
        h.update((dirs.len() as u64).to_be_bytes());
        for dir in dirs {
            h.update(Sha384::digest(dir.to_string_lossy().as_bytes()));
        }
    }
    h.finalize().into()
}

fn build_tool_probe_cache_key(
    tool: &str,
    offline: bool,
    path_env: Option<&OsStr>,
    resolved: Option<&Path>,
) -> ToolProbeCacheKey {
    let Some(exe) = resolved else {
        return ToolProbeCacheKey {
            tool: tool.to_owned(),
            offline,
            resolved_path: None,
            canonical_path: None,
            file_len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
            ctime_secs: None,
            ctime_nanos: None,
            ino: None,
            dev: None,
            small_binary_digest: None,
            selector_digest: compute_selector_digest(tool, path_env, true),
        };
    };
    let canonical = exe.canonicalize().ok();
    let stat_target = canonical.as_deref().unwrap_or(exe);
    let meta = fs::metadata(stat_target).ok();
    let file_len = meta.as_ref().map_or(0, fs::Metadata::len);
    let (mtime_secs, mtime_nanos) = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .map_or((0, 0), |t| match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => (-(e.duration().as_secs() as i64), e.duration().subsec_nanos()),
        });
    #[cfg(unix)]
    let (ctime_secs, ctime_nanos, ino, dev) = {
        use std::os::unix::fs::MetadataExt as _;
        meta.as_ref().map_or((None, None, None, None), |m| {
            (
                Some(m.ctime()),
                Some(m.ctime_nsec() as u32),
                Some(m.ino()),
                Some(m.dev()),
            )
        })
    };
    #[cfg(not(unix))]
    let (ctime_secs, ctime_nanos, ino, dev) = (None, None, None, None);

    let small_binary_digest = if file_len <= TOOL_PROBE_SMALL_BINARY_HASH_CAP {
        fs::read(stat_target)
            .ok()
            .map(|bytes| Sha384::digest(&bytes).into())
    } else {
        None
    };

    ToolProbeCacheKey {
        tool: tool.to_owned(),
        offline,
        resolved_path: Some(exe.to_path_buf()),
        canonical_path: canonical,
        file_len,
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
        ino,
        dev,
        small_binary_digest,
        selector_digest: compute_selector_digest(tool, path_env, false),
    }
}

fn safe_probe_cwd() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("ket-dep-probe-empty-{}", std::process::id()));
    if !dir.is_dir() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(dir)
}

fn read_bounded_pipe<R: std::io::Read>(reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = reader.take(max_bytes as u64).read_to_end(&mut out);
    out
}

pub(super) fn run_bounded_tool_probe(
    exe_path: &Path,
    tool: &str,
    path_env: Option<&OsStr>,
    offline: bool,
    timeout: Duration,
    max_output_bytes: usize,
) -> String {
    let Ok(safe_cwd) = safe_probe_cwd() else {
        return "unavailable".to_owned();
    };
    if matches!(tool, "cargo" | "rustc") && offline {
        if let (Some(rh), Some(tc)) = (
            resolve_rustup_home_dir(),
            std::env::var_os("RUSTUP_TOOLCHAIN"),
        ) {
            let tc_str = tc.to_string_lossy();
            if !tc_str.is_empty() && !rustup_toolchain_installed_offline(&rh, &tc_str) {
                return "unavailable".to_owned();
            }
        }
    }

    let safe_path_dirs = filter_absolute_path_dirs(path_env);
    let joined_path = std::env::join_paths(&safe_path_dirs).unwrap_or_else(|_| OsString::new());

    let mut cmd = Command::new(exe_path);
    cmd.arg("--version")
        .current_dir(&safe_cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", &joined_path)
        .env("HOME", &safe_cwd)
        .env("TMPDIR", &safe_cwd)
        .env("TEMP", &safe_cwd)
        .env("TMP", &safe_cwd)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("TERM", "dumb")
        .env("CI", "true")
        .env("NO_UPDATE_NOTIFIER", "1")
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .env("CARGO_HOME", &safe_cwd)
        .env("CARGO_NET_OFFLINE", "true")
        .env("NPM_CONFIG_OFFLINE", "true")
        .env("UV_OFFLINE", "1")
        .env("PIP_NO_INDEX", "1")
        .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
        .env("RUSTUP_OFFLINE", "1")
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONNOUSERSITE", "1")
        .env("PYTHONSAFEPATH", "1");

    if offline {
        cmd.env("KET_OFFLINE", "1");
    }

    if matches!(tool, "cargo" | "rustc") {
        if let Some(rh) = resolve_rustup_home_dir() {
            cmd.env("RUSTUP_HOME", rh);
        }
        if let Some(tc) = std::env::var_os("RUSTUP_TOOLCHAIN") {
            cmd.env("RUSTUP_TOOLCHAIN", tc);
        }
    }
    if matches!(
        tool,
        "python" | "python3" | "pip" | "pip3" | "uv" | "poetry" | "pdm"
    ) {
        if let Some(venv) = std::env::var_os("VIRTUAL_ENV") {
            let p = PathBuf::from(&venv);
            if p.is_absolute() {
                cmd.env("VIRTUAL_ENV", venv);
            }
        }
    }
    #[cfg(windows)]
    {
        for win_var in ["SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR"] {
            if let Some(v) = std::env::var_os(win_var) {
                cmd.env(win_var, v);
            }
        }
    }

    let Ok(mut child) = cmd.spawn() else {
        return "unavailable".to_owned();
    };
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    thread::spawn(move || {
        let data = stdout_pipe.map_or_else(Vec::new, |r| read_bounded_pipe(r, max_output_bytes));
        let _ = out_tx.send(data);
    });
    thread::spawn(move || {
        let data = stderr_pipe.map_or_else(Vec::new, |r| read_bounded_pipe(r, max_output_bytes));
        let _ = err_tx.send(data);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let drain_grace = Duration::from_millis(150);
    let stdout_bytes = out_rx.recv_timeout(drain_grace).unwrap_or_default();
    let stderr_bytes = err_rx.recv_timeout(drain_grace).unwrap_or_default();
    let Some(exit_status) = status else {
        return "unavailable".to_owned();
    };
    if !exit_status.success() {
        return "unavailable".to_owned();
    }
    let text = String::from_utf8_lossy(&stdout_bytes);
    let first = text
        .lines()
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .or_else(|| {
            let err = String::from_utf8_lossy(&stderr_bytes);
            err.lines()
                .next()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|_| "detected")
        })
        .unwrap_or("unknown");
    first.chars().take(128).collect()
}

pub(super) fn probe_tool_version_cached_in_path(
    tool: &str,
    path_env: Option<&OsStr>,
    offline: bool,
) -> String {
    static CACHE: OnceLock<Mutex<BTreeMap<ToolProbeCacheKey, String>>> = OnceLock::new();
    if is_shell_wrapper(tool) {
        return "shell".to_owned();
    }
    if !is_allowed_probe_tool(tool) {
        return "custom".to_owned();
    }
    let resolved = resolve_tool_executable(tool, path_env);
    let key = build_tool_probe_cache_key(tool, offline, path_env, resolved.as_deref());
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let cached_value = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned();
    if let Some(existing) = cached_value {
        return existing;
    }
    let probed = resolved.as_deref().map_or_else(
        || "unavailable".to_owned(),
        |exe| {
            run_bounded_tool_probe(
                exe,
                tool,
                path_env,
                offline,
                TOOL_PROBE_TIMEOUT,
                TOOL_PROBE_MAX_OUTPUT_BYTES,
            )
        },
    );
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= TOOL_PROBE_CACHE_MAX_ENTRIES {
        guard.clear();
    }
    guard.insert(key, probed.clone());
    probed
}

fn probe_tool_version_cached(tool: &str, offline: bool) -> String {
    let path_env = std::env::var_os("PATH");
    probe_tool_version_cached_in_path(tool, path_env.as_deref(), offline)
}

fn resolve_provider_version(
    eco: &str,
    provider_name: &str,
    platform: &FingerprintPlatformContext,
    offline: bool,
) -> String {
    if let Some(override_v) = platform.provider_version_overrides.get(eco) {
        return override_v.clone();
    }
    if is_shell_wrapper(provider_name) {
        return "shell".to_owned();
    }
    probe_tool_version_cached(provider_name, offline)
}

fn resolve_toolchain_version(
    eco: &str,
    cfg: Option<&DependencyConfig>,
    platform: &FingerprintPlatformContext,
    offline: bool,
) -> String {
    if let Some(override_v) = platform.toolchain_version_overrides.get(eco) {
        return override_v.clone();
    }
    if let Some(override_v) = cfg.and_then(|c| c.toolchain_overrides.get(eco)) {
        return override_v.clone();
    }
    match eco {
        "npm" => probe_tool_version_cached("node", offline),
        "cargo" => probe_tool_version_cached("rustc", offline),
        "python" => {
            let py3 = probe_tool_version_cached("python3", offline);
            if py3 == "unavailable" {
                probe_tool_version_cached("python", offline)
            } else {
                py3
            }
        }
        _ => "unknown".to_owned(),
    }
}

fn extract_relevant_flags(
    eco: &str,
    cfg: Option<&DependencyConfig>,
    extra_secrets: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut raw_flags = Vec::new();
    if let Some(explicit) = cfg.and_then(|c| c.flags.get(eco)) {
        for flag in explicit {
            let trimmed = flag.trim();
            if !trimmed.is_empty() {
                raw_flags.push(trimmed.to_owned());
            }
        }
    }
    if let Some(cmd) = cfg.and_then(|c| c.commands.get(eco)) {
        if let Some(base) = command_program_basename(cmd) {
            if !is_shell_wrapper(&base) {
                for arg in cmd.iter().skip(1) {
                    if arg.starts_with('-') {
                        raw_flags.push(arg.clone());
                    }
                }
            }
        }
    }
    raw_flags.sort();
    raw_flags.dedup();
    let sanitized: Vec<String> = raw_flags
        .iter()
        .map(|f| sanitize_for_persistence(f, extra_secrets))
        .collect();
    (raw_flags, sanitized)
}

fn standard_env_keys_for_ecosystem(eco: &str) -> &'static [&'static str] {
    match eco {
        "npm" => &[
            "NPM_CONFIG_REGISTRY",
            "npm_config_registry",
            "NPM_TOKEN",
            "NODE_AUTH_TOKEN",
            "YARN_NPM_REGISTRY_SERVER",
            "PNPM_REGISTRY",
        ],
        "cargo" => &[
            "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
            "CARGO_REGISTRY_TOKEN",
            "CARGO_NET_OFFLINE",
            "CARGO_BUILD_TARGET",
            "RUSTFLAGS",
        ],
        "python" => &[
            "PIP_INDEX_URL",
            "PIP_EXTRA_INDEX_URL",
            "UV_INDEX_URL",
            "UV_EXTRA_INDEX_URL",
            "POETRY_HTTP_BASIC_DEFAULT_USERNAME",
            "POETRY_HTTP_BASIC_DEFAULT_PASSWORD",
        ],
        _ => &[],
    }
}

fn compute_trust_scope_digest(
    eco: &str,
    trust_scope_label: &str,
    cfg: Option<&DependencyConfig>,
    layout_configs: &[(String, ManifestFileContent<'_>)],
    raw_flags: &[String],
) -> String {
    let mut h = Sha384::new();
    h.update(TRUST_SCOPE_DOMAIN);
    feed_len_str(&mut h, eco);
    feed_len_str(&mut h, trust_scope_label);

    let mut env_names: BTreeSet<String> = standard_env_keys_for_ecosystem(eco)
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if let Some(extra) = cfg.and_then(|c| c.env_keys.get(eco)) {
        for key in extra {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                env_names.insert(trimmed.to_owned());
            }
        }
    }
    h.update((env_names.len() as u64).to_be_bytes());
    for name in env_names {
        feed_len_str(&mut h, &name);
        if let Some(val) = std::env::var_os(&name) {
            h.update([1u8]);
            let val_digest = Sha384::digest(val.to_string_lossy().as_bytes());
            h.update(val_digest);
        } else {
            h.update([0u8]);
        }
    }

    let mut secret_cfgs = 0u64;
    for (path, content) in layout_configs {
        if is_secret_bearing_config(path) {
            secret_cfgs += 1;
            feed_len_str(&mut h, path);
            feed_manifest_content(&mut h, content);
        }
    }
    h.update(secret_cfgs.to_be_bytes());

    h.update((raw_flags.len() as u64).to_be_bytes());
    for flag in raw_flags {
        let flag_digest = Sha384::digest(flag.as_bytes());
        h.update(flag_digest);
    }

    hex::encode(h.finalize())
}

fn manifest_dir_of(normalized_path: &str) -> String {
    match normalized_path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_owned(),
        _ => ".".to_owned(),
    }
}

/// Compute a single trust-scoped environment fingerprint from already-collected manifest,
/// lockfile, layout, and workspace structure inputs.
#[allow(clippy::too_many_arguments)]
pub(super) fn compute_ecosystem_fingerprint(
    eco: &str,
    primary_files: &[(String, ManifestFileContent<'_>)],
    layout_configs: &[(String, ManifestFileContent<'_>)],
    extra_layout_dirs: &BTreeSet<String>,
    cfg: Option<&DependencyConfig>,
    platform: &FingerprintPlatformContext,
    trust_scope_override: Option<&str>,
    extra_secrets: &[String],
    offline: bool,
) -> ComputedEnvironmentFingerprint {
    let mut manifest_hasher = Sha384::new();
    let mut manifest_paths = Vec::with_capacity(primary_files.len());
    let mut lockfile_paths = Vec::new();
    let mut workspace_layout_set: BTreeSet<String> = extra_layout_dirs.clone();

    for (path, content) in primary_files {
        feed_len_str(&mut manifest_hasher, path);
        feed_manifest_content(&mut manifest_hasher, content);
        manifest_paths.push(path.clone());
        if is_lockfile(path) {
            lockfile_paths.push(path.clone());
        }
        workspace_layout_set.insert(manifest_dir_of(path));
    }
    let manifest_fingerprint = hex::encode(manifest_hasher.finalize());

    let mut layout_config_paths = Vec::with_capacity(layout_configs.len());
    let mut has_secret_config = false;
    for (path, _) in layout_configs {
        layout_config_paths.push(path.clone());
        workspace_layout_set.insert(manifest_dir_of(path));
        if is_secret_bearing_config(path) {
            has_secret_config = true;
        }
    }

    let workspace_layout: Vec<String> = workspace_layout_set.into_iter().collect();
    let raw_provider_name = resolve_provider_name(eco, cfg, &lockfile_paths);
    let raw_provider_version = resolve_provider_version(eco, &raw_provider_name, platform, offline);
    let raw_toolchain_version = resolve_toolchain_version(eco, cfg, platform, offline);
    let (raw_flags, sanitized_flags) = extract_relevant_flags(eco, cfg, extra_secrets);
    let policy = cfg.map_or_default(|c| c.policy.clone());
    let raw_trust_scope = trust_scope_override
        .or_else(|| cfg.and_then(DependencyConfig::trust_scope))
        .unwrap_or("workspace");
    let sanitized_trust_scope = sanitize_for_persistence(raw_trust_scope, extra_secrets);
    let trust_scope_digest =
        compute_trust_scope_digest(eco, raw_trust_scope, cfg, layout_configs, &raw_flags);

    let mut h = Sha384::new();
    h.update(ENV_FINGERPRINT_DOMAIN);
    feed_len_str(&mut h, eco);
    h.update([0u8]);
    feed_len_str(&mut h, &manifest_fingerprint);

    h.update((layout_configs.len() as u64).to_be_bytes());
    for (path, content) in layout_configs {
        feed_len_str(&mut h, path);
        feed_manifest_content(&mut h, content);
    }

    h.update((workspace_layout.len() as u64).to_be_bytes());
    for dir in &workspace_layout {
        feed_len_str(&mut h, dir);
    }

    feed_len_str(&mut h, &raw_provider_name);
    feed_len_str(&mut h, &raw_provider_version);
    feed_len_str(&mut h, &raw_toolchain_version);
    feed_len_str(&mut h, &platform.os);
    feed_len_str(&mut h, &platform.arch);
    feed_len_str(&mut h, &platform.abi);

    h.update((raw_flags.len() as u64).to_be_bytes());
    for flag in &raw_flags {
        feed_len_str(&mut h, flag);
    }

    h.update([
        u8::from(policy.frozen_lockfile),
        u8::from(policy.ignore_scripts),
    ]);
    feed_len_str(&mut h, &trust_scope_digest);

    let env_fingerprint = hex::encode(h.finalize());
    ComputedEnvironmentFingerprint {
        env_fingerprint,
        manifest_fingerprint: manifest_fingerprint.clone(),
        inputs: FingerprintInputsSummary {
            ecosystem: eco.to_owned(),
            normalized_manifest_paths: manifest_paths,
            lockfile_paths,
            layout_config_paths,
            workspace_layout,
            provider_name: sanitize_for_persistence(&raw_provider_name, extra_secrets),
            provider_version: sanitize_for_persistence(&raw_provider_version, extra_secrets),
            toolchain_version: sanitize_for_persistence(&raw_toolchain_version, extra_secrets),
            os: sanitize_for_persistence(&platform.os, extra_secrets),
            arch: sanitize_for_persistence(&platform.arch, extra_secrets),
            abi: sanitize_for_persistence(&platform.abi, extra_secrets),
            flags: sanitized_flags,
            policy,
            trust_scope_label: sanitized_trust_scope,
            trust_scope_digest,
            manifest_fingerprint,
        },
        is_empty: false,
        has_secret_config,
    }
}

/// Compute a deterministic environment fingerprint for an ecosystem whose manifests were removed.
pub(super) fn compute_empty_ecosystem_fingerprint(
    eco: &str,
    cfg: Option<&DependencyConfig>,
    platform: &FingerprintPlatformContext,
    trust_scope_override: Option<&str>,
    extra_secrets: &[String],
    offline: bool,
) -> ComputedEnvironmentFingerprint {
    let raw_provider_name = resolve_provider_name(eco, cfg, &[]);
    let raw_provider_version = resolve_provider_version(eco, &raw_provider_name, platform, offline);
    let raw_toolchain_version = resolve_toolchain_version(eco, cfg, platform, offline);
    let (raw_flags, sanitized_flags) = extract_relevant_flags(eco, cfg, extra_secrets);
    let policy = cfg.map_or_default(|c| c.policy.clone());
    let raw_trust_scope = trust_scope_override
        .or_else(|| cfg.and_then(DependencyConfig::trust_scope))
        .unwrap_or("workspace");
    let sanitized_trust_scope = sanitize_for_persistence(raw_trust_scope, extra_secrets);
    let trust_scope_digest =
        compute_trust_scope_digest(eco, raw_trust_scope, cfg, &[], &raw_flags);
    let manifest_fingerprint = hex::encode(Sha384::digest(format!("empty:{eco}")));

    let mut h = Sha384::new();
    h.update(EMPTY_ENV_DOMAIN);
    feed_len_str(&mut h, eco);
    h.update([1u8]);
    feed_len_str(&mut h, &raw_provider_name);
    feed_len_str(&mut h, &raw_provider_version);
    feed_len_str(&mut h, &raw_toolchain_version);
    feed_len_str(&mut h, &platform.os);
    feed_len_str(&mut h, &platform.arch);
    feed_len_str(&mut h, &platform.abi);
    h.update([
        u8::from(policy.frozen_lockfile),
        u8::from(policy.ignore_scripts),
    ]);
    feed_len_str(&mut h, &trust_scope_digest);

    ComputedEnvironmentFingerprint {
        env_fingerprint: hex::encode(h.finalize()),
        manifest_fingerprint: manifest_fingerprint.clone(),
        inputs: FingerprintInputsSummary {
            ecosystem: eco.to_owned(),
            normalized_manifest_paths: Vec::new(),
            lockfile_paths: Vec::new(),
            layout_config_paths: Vec::new(),
            workspace_layout: Vec::new(),
            provider_name: sanitize_for_persistence(&raw_provider_name, extra_secrets),
            provider_version: sanitize_for_persistence(&raw_provider_version, extra_secrets),
            toolchain_version: sanitize_for_persistence(&raw_toolchain_version, extra_secrets),
            os: sanitize_for_persistence(&platform.os, extra_secrets),
            arch: sanitize_for_persistence(&platform.arch, extra_secrets),
            abi: sanitize_for_persistence(&platform.abi, extra_secrets),
            flags: sanitized_flags,
            policy,
            trust_scope_label: sanitized_trust_scope,
            trust_scope_digest,
            manifest_fingerprint,
        },
        is_empty: true,
        has_secret_config: false,
    }
}

/// Compute complete trust-scoped environment fingerprints for every ecosystem present in `graph`.
pub(super) fn compute_graph_environment_fingerprints(
    graph: &SemanticGraph,
    cfg: Option<&DependencyConfig>,
    platform: &FingerprintPlatformContext,
    trust_scope_override: Option<&str>,
    extra_secrets: &[String],
    offline: bool,
) -> BTreeMap<String, ComputedEnvironmentFingerprint> {
    let mut primary_by_eco: BTreeMap<&'static str, BTreeMap<String, &SemanticNode>> =
        BTreeMap::new();
    let mut layout_by_eco: BTreeMap<&'static str, BTreeMap<String, &SemanticNode>> =
        BTreeMap::new();
    let mut cargo_rs_dirs: BTreeSet<String> = BTreeSet::new();

    for node in graph.get_nodes_by_module("__assets__") {
        if node.kind != NodeKind::Asset {
            continue;
        }
        let raw_path = node.file_path.as_deref().unwrap_or(&node.name);
        let Some(norm) = normalize_manifest_path(raw_path) else {
            continue;
        };
        if let Some(eco) = ecosystem(&norm) {
            primary_by_eco.entry(eco).or_default().insert(norm, node);
        } else if let Some(eco) = layout_config_ecosystem(&norm) {
            layout_by_eco.entry(eco).or_default().insert(norm, node);
        }
    }

    if primary_by_eco.contains_key("cargo") {
        for node in graph.nodes.values() {
            if node.language == "rs" {
                if let Some(raw_path) = node.file_path.as_deref() {
                    if let Some(norm) = normalize_manifest_path(raw_path) {
                        cargo_rs_dirs.insert(manifest_dir_of(&norm));
                    }
                }
            }
        }
    }

    let mut out = BTreeMap::new();
    for (eco, primary_map) in primary_by_eco {
        let primary_files: Vec<(String, ManifestFileContent<'_>)> = primary_map
            .into_iter()
            .map(|(path, node)| {
                let content = node.blob_ref.as_ref().map_or(
                    ManifestFileContent::Bytes(node.body.as_bytes()),
                    |blob| ManifestFileContent::BlobSha512(blob.sha512.as_bytes()),
                );
                (path, content)
            })
            .collect();
        let layout_configs: Vec<(String, ManifestFileContent<'_>)> = layout_by_eco
            .remove(eco)
            .unwrap_or_default()
            .into_iter()
            .map(|(path, node)| {
                let content = node.blob_ref.as_ref().map_or(
                    ManifestFileContent::Bytes(node.body.as_bytes()),
                    |blob| ManifestFileContent::BlobSha512(blob.sha512.as_bytes()),
                );
                (path, content)
            })
            .collect();
        let extra_dirs = if eco == "cargo" {
            &cargo_rs_dirs
        } else {
            static EMPTY: OnceLock<BTreeSet<String>> = OnceLock::new();
            EMPTY.get_or_init(BTreeSet::new)
        };
        let computed = compute_ecosystem_fingerprint(
            eco,
            &primary_files,
            &layout_configs,
            extra_dirs,
            cfg,
            platform,
            trust_scope_override,
            extra_secrets,
            offline,
        );
        out.insert(eco.to_owned(), computed);
    }
    out
}

/// Compute environment fingerprints from bounded on-disk manifest/config byte maps (used by readiness).
pub(crate) fn compute_environment_fingerprints_from_files(
    primary_by_eco: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    layout_by_eco: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    cfg: Option<&DependencyConfig>,
    offline: bool,
) -> BTreeMap<String, String> {
    let platform = FingerprintPlatformContext::host();
    let empty_dirs = BTreeSet::new();
    let effective_offline = offline
        || cfg.is_some_and(|c| c.policy.offline)
        || std::env::var_os("KET_OFFLINE").as_deref() == Some("1".as_ref());
    let mut out = BTreeMap::new();
    for (eco, files) in primary_by_eco {
        let mut sorted_primary: Vec<(String, ManifestFileContent<'_>)> = files
            .iter()
            .filter_map(|(path, bytes)| {
                normalize_manifest_path(path).map(|norm| (norm, ManifestFileContent::Bytes(bytes)))
            })
            .collect();
        sorted_primary.sort_by(|a, b| a.0.cmp(&b.0));

        let mut sorted_layout: Vec<(String, ManifestFileContent<'_>)> = layout_by_eco
            .get(eco)
            .into_iter()
            .flat_map(|v| v.iter())
            .filter_map(|(path, bytes)| {
                normalize_manifest_path(path).map(|norm| (norm, ManifestFileContent::Bytes(bytes)))
            })
            .collect();
        sorted_layout.sort_by(|a, b| a.0.cmp(&b.0));

        let computed = compute_ecosystem_fingerprint(
            eco,
            &sorted_primary,
            &sorted_layout,
            &empty_dirs,
            cfg,
            &platform,
            None,
            &[],
            effective_offline,
        );
        out.insert(eco.clone(), computed.env_fingerprint);
    }
    out
}

/// Compute environment fingerprints directly from a graph for read-only readiness inspection.
pub(crate) fn readiness_graph_environment_fingerprints(
    graph: &SemanticGraph,
    cfg: Option<&DependencyConfig>,
    offline: bool,
) -> BTreeMap<String, String> {
    let platform = FingerprintPlatformContext::host();
    let effective_offline = offline
        || cfg.is_some_and(|c| c.policy.offline)
        || std::env::var_os("KET_OFFLINE").as_deref() == Some("1".as_ref());
    compute_graph_environment_fingerprints(graph, cfg, &platform, None, &[], effective_offline)
        .into_iter()
        .map(|(eco, computed)| (eco, computed.env_fingerprint))
        .collect()
}
