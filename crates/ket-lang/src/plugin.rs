//! Signed, staged language adapters. V1 uses EOF framing and v2 uses persistent JSON lines.
pub mod resource;
mod session;

use crate::python::python_interpreter_in;
use crate::registry::{
    verify_external_plugin_digest, BoundSymbol, ExternalLanguagePluginPin, LanguageAdapter,
    LanguageBindRequest, LanguageBindResult, LanguageIngestArcs, LanguageIngestNodes,
    LanguageIngestOutput, PolyglotResourceLinkResult,
};
use crate::sandbox::{run_sandboxed_stdio_with_policy, SandboxPolicy};
use ket_core::{
    extract_contract_refs, extract_node_refs, render_node_body, Assumption, Edge, GraphOp,
    ModuleName, NodeId, NodeKind, ProjectedModule, SandboxTelemetry, SemanticGraph, SemanticNode,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

/// Resolve an executable name on the current `PATH`.
pub(crate) fn resolve_executable_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
            name.to_owned(),
        ]
    } else {
        vec![name.to_owned()]
    };
    for dir in std::env::split_paths(&path_var) {
        for candidate in &candidates {
            let full = dir.join(candidate);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

/// Resolve and verify an external canonical formatter executable (`rustfmt` or `prettier`).
///
/// Fails closed if the tool is missing, unreadable, or violates an optional `SHA-512` pin.
pub(crate) fn resolve_external_formatter_binary(
    backend_name: &str,
    pinned_version: &str,
    explicit_path: Option<&str>,
    expected_sha512: Option<&str>,
) -> Result<(PathBuf, String), String> {
    let resolved = if let Some(explicit) = explicit_path {
        let p = PathBuf::from(explicit);
        if !p.is_file() {
            return Err(format!(
                "Canonical formatter backend '{backend_name}' (pinned version '{pinned_version}') is unavailable at configured path '{}'. Ingestion and preserved export remain available.",
                p.display()
            ));
        }
        p
    } else {
        resolve_executable_on_path(backend_name).ok_or_else(|| {
            format!(
                "Canonical formatter backend '{backend_name}' (pinned version '{pinned_version}') is unavailable: '{backend_name}' was not found on PATH. Install the pinned formatter or use backend='builtin'; ingestion and preserved export remain available."
            )
        })?
    };

    let bytes = fs::read(&resolved).map_err(|e| {
        format!(
            "Failed to read canonical formatter backend '{backend_name}' at '{}': {e}",
            resolved.display()
        )
    })?;
    let actual_sha512 = crate::sha512_hex(&bytes);
    if let Some(expected) = expected_sha512 {
        if !actual_sha512.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "Canonical formatter backend '{backend_name}' digest mismatch at '{}': expected SHA-512 {expected}, got {actual_sha512}.",
                resolved.display()
            ));
        }
    }
    Ok((resolved, actual_sha512))
}

/// Versioned stdio JSON-RPC protocol identifier required from Tier-2 plugins.
pub const V2: &str = "ket.plugin/v2";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestCase {
    pub node_id: NodeId,
    pub witness: Witness,
}

pub const PLUGIN_PROTOCOL_VERSION: &str = "ket.plugin/v1";

/// Handshake capabilities declared by a Tier-2 plugin via `plugin/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalPluginCapabilities {
    pub protocol: String,
    pub id: String,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub span_indexed: bool,
    #[serde(default)]
    pub supports_verify: bool,
    #[serde(default)]
    pub supports_resources: bool,
    #[serde(default)]
    pub discover_tests: bool,
    /// Resolve declarations across files in one parse batch and include same-language bind context.
    #[serde(default)]
    pub package_context: bool,
    /// Optional compiler basename on PATH whose presence and bytes affect verification.
    #[serde(default)]
    pub verifier_executable: Option<String>,
    #[serde(default)]
    pub resource: Option<resource::Capabilities>,
    #[serde(default)]
    pub source_model: Option<String>,
    #[serde(default)]
    pub structural_merge: Option<String>,
    /// Support bounded two-pass staged ingestion (`plugin/parse_begin`, `plugin/parse_index`,
    /// `plugin/parse_emit`, `plugin/parse_finish`) with cross-file resolution.
    #[serde(default)]
    pub bounded_parse: bool,
    /// Optional test runner plugin capability block (`ket.test-runner/v1`).
    #[serde(default)]
    pub test_runner: Option<crate::test_runner::TestRunnerCapabilities>,
    /// Optional versioned canonical formatting protocol advertised by this plugin (`ket.format/v1`).
    #[serde(default)]
    pub canonical_format: Option<String>,
    /// Optional semantic package version reported by this language plugin binary.
    #[serde(default)]
    pub plugin_version: Option<String>,
}

/// Output returned by a language plugin's deterministic `plugin/format_files` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalFormatOutput {
    pub code: String,
    pub plugin_version: String,
    pub backend: String,
    pub formatter_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormatFilesEntry {
    file_path: String,
    code: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormatFilesResponse {
    protocol: String,
    #[serde(default)]
    plugin_version: Option<String>,
    backend: String,
    formatter_version: String,
    files: Vec<FormatFilesEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParseFileResponse {
    nodes: Vec<SemanticNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BindEditResponse {
    ops: Vec<GraphOp>,
    #[serde(default)]
    assumes: Vec<Assumption>,
    #[serde(default)]
    bound_symbols: Vec<BoundSymbol>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyResponse {
    ok: bool,
    #[serde(default)]
    type_errors: Vec<String>,
    #[serde(default)]
    witness_results: Vec<WitnessResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceEdgeEntry {
    from: NodeId,
    edge: Edge,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceAssumptionEntry {
    node_id: NodeId,
    assumption: Assumption,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_field_names)]
struct ExtractResourcesResponse {
    #[serde(default)]
    added_nodes: Vec<SemanticNode>,
    #[serde(default)]
    added_edges: Vec<ResourceEdgeEntry>,
    #[serde(default)]
    added_assumptions: Vec<ResourceAssumptionEntry>,
}

/// Tier-2 external language adapter communicating over versioned stdio JSON-RPC
/// inside Ket's fail-closed OS sandbox after mandatory `SHA-512` digest verification.
#[derive(Debug, Clone)]
pub struct ExternalPluginAdapter {
    pin: ExternalLanguagePluginPin,
    runtime: Option<String>,
    runtime_args: Vec<String>,
    sandbox_policy: SandboxPolicy,
    session: std::sync::Arc<session::Session>,
    capabilities: OnceLock<ExternalPluginCapabilities>,
}

impl ExternalPluginAdapter {
    /// Construct a new Tier-2 plugin adapter after verifying the pinned `SHA-512` digest.
    pub fn new(pin: ExternalLanguagePluginPin, policy: SandboxPolicy) -> Result<Self, String> {
        if pin.extensions.is_empty() {
            return Err(format!(
                "External language plugin \"{}\" must declare at least one extension",
                pin.id
            ));
        }
        Self::new_resource(pin, policy)
    }

    /// Resource pins can be selected solely by signed media types or magic bytes.
    pub fn new_resource(
        pin: ExternalLanguagePluginPin,
        policy: SandboxPolicy,
    ) -> Result<Self, String> {
        if pin.id.trim().is_empty() {
            return Err("External plugin id must be non-empty".into());
        }
        verify_external_plugin_digest(&pin)?;
        Ok(Self {
            pin,
            runtime: None,
            runtime_args: Vec::new(),
            sandbox_policy: policy,
            session: std::sync::Arc::default(),
            capabilities: OnceLock::new(),
        })
    }

    /// Explicitly configure the runtime executable and leading arguments (e.g. `python3`, `node`).
    pub fn with_runtime(mut self, runtime: impl Into<String>, args: Vec<String>) -> Self {
        self.runtime = Some(runtime.into());
        self.runtime_args = args;
        self
    }

    /// Return the immutable `SHA-512` plugin pin.
    pub const fn pin(&self) -> &ExternalLanguagePluginPin {
        &self.pin
    }

    /// Return the explicitly configured runtime executable, if any.
    pub fn runtime(&self) -> Option<&str> {
        self.runtime.as_deref()
    }

    /// Return the explicitly configured leading runtime arguments.
    pub fn runtime_args(&self) -> &[String] {
        &self.runtime_args
    }

    /// Retire this adapter's cached worker process if it is currently idle.
    pub fn retire_idle_worker(&self) -> bool {
        self.session.retire_if_idle()
    }

    /// Report whether this adapter currently has a live worker child process.
    pub fn has_live_worker(&self) -> bool {
        self.session.has_live_worker()
    }

    /// Return the effective runtime executable and leading arguments used to launch this plugin
    /// (excluding the temporary staged entry path).
    pub fn effective_runtime(&self) -> (Option<String>, Vec<String>) {
        if let Some(ref runtime) = self.runtime {
            return (Some(runtime.clone()), self.runtime_args.clone());
        }
        let entry = Path::new(&self.pin.entry_path);
        let ext = entry
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "py" => {
                let root = entry.parent().unwrap_or_else(|| Path::new("."));
                let py = python_interpreter_in(root, None, entry);
                (Some(py), vec!["-I".to_string()])
            }
            "js" | "mjs" | "cjs" => (Some("node".to_string()), Vec::new()),
            _ => (None, self.runtime_args.clone()),
        }
    }

    /// Query and validate the versioned capabilities handshake.
    pub fn capabilities(&self) -> Result<ExternalPluginCapabilities, String> {
        if let Some(caps) = self.capabilities.get() {
            return Ok(caps.clone());
        }
        let (val, _) = self.invoke_rpc("plugin/capabilities", &json!({}), None)?;
        self.accept_capabilities(val)
    }

    fn accept_capabilities(&self, val: Value) -> Result<ExternalPluginCapabilities, String> {
        let caps: ExternalPluginCapabilities = serde_json::from_value(val).map_err(|e| {
            format!(
                "Invalid plugin/capabilities response for {}: {e}",
                self.pin.id
            )
        })?;
        if caps.protocol == V2
            && (caps.id != self.pin.id
                || self
                    .pin
                    .extensions
                    .iter()
                    .any(|e| !caps.extensions.contains(e)))
        {
            return Err("Plugin handshake does not match pin".into());
        }
        if caps.protocol != PLUGIN_PROTOCOL_VERSION && caps.protocol != V2 {
            return Err(format!(
                "Unsupported plugin protocol \"{}\" for \"{}\" (expected \"{PLUGIN_PROTOCOL_VERSION}\")",
                caps.protocol, self.pin.id
            ));
        }
        let _ = self.capabilities.set(caps.clone());
        Ok(caps)
    }

    fn verify_and_read_plugin_bytes(&self) -> Result<Vec<u8>, String> {
        if self.pin.expected_sha512.len() != 128
            || !self
                .pin
                .expected_sha512
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "Plugin \"{}\" has missing or malformed SHA-512 pin (expected 128 hex chars)",
                self.pin.id
            ));
        }
        let path = Path::new(&self.pin.entry_path);
        if !path.is_file() {
            return Err(format!("Plugin entry not found: {}", self.pin.entry_path));
        }
        let bytes = fs::read(path).map_err(|e| format!("Read plugin {}: {e}", path.display()))?;
        let actual = hex::encode(Sha512::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&self.pin.expected_sha512) {
            return Err(format!(
                "Plugin \"{}\" SHA-512 mismatch (possible tampering)",
                self.pin.id
            ));
        }
        Ok(bytes)
    }

    fn resolve_invocation(&self, staged_entry: &Path) -> (String, Vec<String>) {
        let entry_str = staged_entry.to_string_lossy().into_owned();
        if let Some(ref runtime) = self.runtime {
            let mut args = self.runtime_args.clone();
            args.push(entry_str);
            return (runtime.clone(), args);
        }
        let ext = staged_entry
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "py" => {
                let root = staged_entry.parent().unwrap_or_else(|| Path::new("."));
                let py = python_interpreter_in(root, None, staged_entry);
                (py, vec!["-I".to_string(), entry_str])
            }
            "js" | "mjs" | "cjs" => ("node".to_string(), vec![entry_str]),
            _ => (entry_str, self.runtime_args.clone()),
        }
    }

    fn stage(&self) -> Result<(tempfile::TempDir, PathBuf, String, Vec<String>), String> {
        let verified_bytes = self.verify_and_read_plugin_bytes()?;
        let scratch = tempfile::tempdir()
            .map_err(|e| format!("Failed to create plugin sandbox scratch dir: {e}"))?;
        let orig_name = Path::new(&self.pin.entry_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("plugin_entry");
        let staged_entry = scratch.path().join(orig_name);
        crate::sandbox::write_staged_executable(&staged_entry, &verified_bytes, 0o700)
            .map_err(|e| format!("Failed to stage verified plugin entry: {e}"))?;

        let (program, owned_args) = self.resolve_invocation(&staged_entry);
        Ok((scratch, staged_entry, program, owned_args))
    }

    /// Return the stable plugin identity combining reported version and binary `SHA-512` pin.
    pub fn canonical_plugin_identity(&self) -> Result<String, String> {
        let caps = self.capabilities()?;
        let pkg_ver = caps.plugin_version.as_deref().unwrap_or("0.0.0");
        Ok(format!("{pkg_ver}:{}", self.pin.expected_sha512))
    }

    /// Format a complete, already-authorized rendered module inside the plugin trust boundary.
    ///
    /// Rejects plugins that do not advertise `ket.format/v1`, enforces pinned backend identity,
    /// and never allows ambient formatter configuration or project hooks.
    pub fn format_canonical_source(
        &self,
        lang: &str,
        file_path: &str,
        source: &str,
        config: &ket_core::CanonicalProjectionConfig,
        resolved_external_binary: Option<&Path>,
    ) -> Result<CanonicalFormatOutput, String> {
        config.validate()?;
        ket_core::validate_relative_path(file_path)?;
        let caps = self.capabilities()?;
        if caps.canonical_format.as_deref() != Some(ket_core::CANONICAL_FORMAT_PROTOCOL) {
            return Err(format!(
                "Language plugin '{}' does not support canonical formatting protocol '{}'. Ingestion and preserved export remain available.",
                self.pin.id,
                ket_core::CANONICAL_FORMAT_PROTOCOL
            ));
        }

        let (lang_config_val, expected_backend) = match lang {
            "rs" => (
                serde_json::to_value(&config.rust).map_err(|e| e.to_string())?,
                config.rust.backend.as_str(),
            ),
            "ts" => (
                serde_json::to_value(&config.typescript).map_err(|e| e.to_string())?,
                config.typescript.backend.as_str(),
            ),
            other => {
                return Err(format!(
                    "Canonical formatting is not supported for language '{other}'"
                ));
            }
        };

        let mut policy_override = None;
        let mut params = json!({
            "protocol": ket_core::CANONICAL_FORMAT_PROTOCOL,
            "config": lang_config_val,
            "files": [{
                "filePath": file_path,
                "source": source,
            }],
        });

        if let Some(bin_path) = resolved_external_binary {
            let mut policy = self.sandbox_policy.clone();
            if let Some(parent) = bin_path.parent() {
                policy = policy.with_extra_read_path(parent);
            }
            if let Ok(canon_bin) = fs::canonicalize(bin_path) {
                if let Some(parent) = canon_bin.parent() {
                    policy = policy.with_extra_read_path(parent);
                    if let Some(grandparent) = parent.parent() {
                        if grandparent.file_name().is_some_and(|n| n == "node_modules")
                            || parent.file_name().is_some_and(|n| n == "bin")
                        {
                            policy = policy.with_extra_read_path(grandparent);
                        }
                    }
                }
            }
            if lang == "rs" {
                let cargo_home = std::env::var_os("CARGO_HOME")
                    .map(PathBuf::from)
                    .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
                if let Some(ch) = cargo_home {
                    for mount in crate::sandbox::safe_cargo_mount_paths(&ch) {
                        policy = policy.with_extra_read_path(mount);
                    }
                }
                if let Ok(rustup_home) = std::env::var("RUSTUP_HOME") {
                    if !rustup_home.is_empty() {
                        policy = policy.with_extra_read_path(&rustup_home);
                        policy = policy.with_extra_env("RUSTUP_HOME", rustup_home);
                    }
                } else if let Ok(home) = std::env::var("HOME") {
                    let default_rustup = PathBuf::from(&home).join(".rustup");
                    if default_rustup.exists() {
                        policy = policy.with_extra_read_path(&default_rustup);
                        policy = policy.with_extra_env(
                            "RUSTUP_HOME",
                            default_rustup.to_string_lossy().into_owned(),
                        );
                    }
                }
                if let Ok(toolchain) = std::env::var("RUSTUP_TOOLCHAIN") {
                    if !toolchain.is_empty() {
                        policy = policy.with_extra_env("RUSTUP_TOOLCHAIN", toolchain);
                    }
                }
            } else if lang == "ts" {
                if let Some(node_path) = resolve_executable_on_path("node") {
                    if let Some(parent) = node_path.parent() {
                        policy = policy.with_extra_read_path(parent);
                    }
                    if let Ok(canon_node) = fs::canonicalize(&node_path) {
                        if let Some(parent) = canon_node.parent() {
                            policy = policy.with_extra_read_path(parent);
                        }
                    }
                }
            }
            params["resolvedBackendPath"] = json!(bin_path.to_string_lossy());
            policy_override = Some(policy);
        }

        let (raw_reply, _) =
            self.invoke_rpc("plugin/format_files", &params, policy_override.as_ref())?;
        let parsed: FormatFilesResponse = serde_json::from_value(raw_reply)
            .map_err(|e| format!("Invalid plugin/format_files response from '{}': {e}", self.pin.id))?;
        if parsed.protocol != ket_core::CANONICAL_FORMAT_PROTOCOL {
            return Err(format!(
                "Canonical formatter protocol mismatch from '{}': got '{}', expected '{}'",
                self.pin.id, parsed.protocol, ket_core::CANONICAL_FORMAT_PROTOCOL
            ));
        }
        if parsed.backend != expected_backend {
            return Err(format!(
                "Canonical formatter backend mismatch from '{}': got '{}', expected '{}'",
                self.pin.id, parsed.backend, expected_backend
            ));
        }
        if parsed.formatter_version.trim().is_empty() {
            return Err(format!(
                "Canonical formatter '{}' returned an empty formatterVersion",
                self.pin.id
            ));
        }
        if parsed.files.len() != 1 || parsed.files[0].file_path != file_path {
            return Err(format!(
                "Canonical formatter '{}' returned mismatched file list for '{file_path}'",
                self.pin.id
            ));
        }
        let plugin_version = format!(
            "{}:{}",
            parsed
                .plugin_version
                .as_deref()
                .or(caps.plugin_version.as_deref())
                .unwrap_or("0.0.0"),
            self.pin.expected_sha512
        );
        Ok(CanonicalFormatOutput {
            code: parsed.files.into_iter().next().expect("checked single file").code,
            plugin_version,
            backend: parsed.backend,
            formatter_version: parsed.formatter_version,
        })
    }

    /// A migration worker may propose lineage only. The host validates both ends.
    pub fn migration_lineage(
        &self,
        params: &Value,
    ) -> Result<std::collections::BTreeMap<String, BTreeSet<String>>, String> {
        if self.capabilities()?.protocol != V2 {
            return Err("Migration requires v2".into());
        }
        let (reply, _) = self.invoke_rpc("plugin/migrate", params, None)?;
        serde_json::from_value(reply).map_err(|e| e.to_string())
    }

    pub(crate) fn invoke_rpc_typed<P: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<T, String> {
        if self.capabilities.get().is_some_and(|c| c.protocol == V2) {
            return self
                .session
                .invoke_typed(self, method, params, &self.sandbox_policy)
                .map(|(res, _)| res);
        }
        let params_val = serde_json::to_value(params).map_err(|e| e.to_string())?;
        let (val, _) = self.invoke_rpc(method, &params_val, None)?;
        serde_json::from_value(val).map_err(|e| e.to_string())
    }

    pub(crate) fn invoke_rpc(
        &self,
        method: &str,
        params: &Value,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<(Value, SandboxTelemetry), String> {
        let policy = policy_override.unwrap_or(&self.sandbox_policy);
        if self.capabilities.get().is_some_and(|c| c.protocol == V2) {
            return self.session.invoke(self, method, params, policy);
        }
        let (scratch, staged_entry, program, owned_args) = self.stage()?;
        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        let executes_staged_directly = Path::new(&program) == staged_entry.as_path();

        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut payload = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        payload.push(b'\n');

        let output = run_staged_stdio_with_etxtbsy_guard(
            &program,
            &arg_refs,
            scratch.path(),
            &staged_entry,
            executes_staged_directly,
            &payload,
            policy,
        )
        .map_err(|e| format!("Failed to launch external plugin \"{}\": {e}", self.pin.id))?;

        if output.timed_out {
            return Err(format!(
                "External plugin \"{}\" timed out on {method}: {}",
                self.pin.id, output.status_desc
            ));
        }
        if !output.telemetry.violations.is_empty() {
            return Err(format!(
                "External plugin \"{}\" sandbox violation on {method}: {:?} ({})",
                self.pin.id,
                output.telemetry.violations,
                output.stderr.trim()
            ));
        }
        if !output.success {
            return Err(format!(
                "External plugin \"{}\" failed on {method} ({}): {}",
                self.pin.id,
                output.status_desc,
                output.stderr.trim()
            ));
        }

        let line = output
            .stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "External plugin \"{}\" produced empty stdout for {method} (stderr: {})",
                    self.pin.id,
                    output.stderr.trim()
                )
            })?;
        let resp: Value = serde_json::from_str(line).map_err(|e| {
            format!(
                "External plugin \"{}\" returned malformed JSON-RPC for {method}: {e}",
                self.pin.id
            )
        })?;
        if resp.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || resp["id"] != 1 {
            return Err(format!(
                "External plugin \"{}\" returned non-2.0 JSON-RPC envelope for {method}",
                self.pin.id
            ));
        }
        if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("plugin RPC error");
            return Err(format!(
                "External plugin \"{}\" rejected {method}: {msg}",
                self.pin.id
            ));
        }
        let result = resp.get("result").cloned().ok_or_else(|| {
            format!(
                "External plugin \"{}\" omitted result field for {method}",
                self.pin.id
            )
        })?;
        Ok((result, output.telemetry))
    }
    fn project_source_batch(
        &self,
        graph: &SemanticGraph,
        modules: &[&ModuleName],
    ) -> Result<Vec<ProjectedModule>, String> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct ProjectParams<'a> {
            modules: &'a [&'a ModuleName],
            nodes: &'a [&'a SemanticNode],
            max_output_bytes: usize,
        }
        let mut nodes = BTreeMap::new();
        for module in modules {
            for node in graph.get_nodes_by_module(module).into_iter().filter(|n| {
                n.language == self.pin.id
                    && !n.kind.is_polyglot_resource()
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
            }) {
                nodes.insert(&node.id, node);
                for edge in &node.edges {
                    if let Some(target) = graph.get_node(&edge.to).filter(|t| {
                        (t.language == self.pin.id || t.kind.is_polyglot_resource())
                            && !t.kind.is_secret()
                            && !t.is_opaque_scope()
                    }) {
                        nodes.insert(&target.id, target);
                    }
                }
                for span in &node.symbol_spans {
                    if let Some(id) = span.target_node_id() {
                        if let Some(target) = graph.get_node(id).filter(|t| {
                            (t.language == self.pin.id || t.kind.is_polyglot_resource())
                                && !t.kind.is_secret()
                                && !t.is_opaque_scope()
                        }) {
                            nodes.insert(&target.id, target);
                        }
                    }
                }
                if let Some(ref layout) = node.source_layout {
                    for dep in &layout.import_deps {
                        if let Some(target) = graph.get_node(&dep.node_id).filter(|t| {
                            (t.language == self.pin.id || t.kind.is_polyglot_resource())
                                && !t.kind.is_secret()
                                && !t.is_opaque_scope()
                        }) {
                            nodes.insert(&target.id, target);
                        }
                    }
                }
            }
        }
        if self.id() == "blood" && !nodes.is_empty() {
            /// Projection needs namespace directives, renamed receiver types and potential
            /// declaration collisions, including those outside the current module batch.
            fn context(n: &SemanticNode, names: &BTreeSet<&str>) -> bool {
                n.language == "blood"
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
                    && (crate::blood::bind::namespace(n)
                        || n.kind == NodeKind::Type
                        || names.contains(n.name.as_str())
                        || n.name.contains('.'))
            }
            let names = nodes.values().map(|n| n.name.as_str()).collect();
            for n in graph.nodes.values().filter(|n| context(n, &names)) {
                nodes.insert(&n.id, n);
            }
        }
        if nodes.is_empty() {
            return Ok(vec![]);
        }
        let nodes = nodes.into_values().collect::<Vec<_>>();
        let params = ProjectParams {
            modules,
            nodes: &nodes,
            max_output_bytes: self.sandbox_policy.max_output_bytes,
        };
        let mut v = if self.capabilities()?.protocol == V2 {
            let targets = modules.iter().map(|m| (*m).clone()).collect::<Vec<_>>();
            self.session.project_sources(self, &params, &targets)?
        } else {
            self.invoke_rpc("plugin/project_files", &json!(params), None)?.0
        };
        let out: Vec<ProjectedModule> =
            serde_json::from_value(v["files"].take()).map_err(|e| e.to_string())?;
        let mut seen = BTreeSet::new();
        for m in &out {
            let path = m.file_path.as_deref().unwrap_or(&m.file_name);
            if !modules.contains(&&m.module_name) || !seen.insert(path) {
                return Err("Foreign projection".into());
            }
            ket_core::validate_relative_path(path)?;
            let assigned = graph
                .get_nodes_by_module(&m.module_name)
                .into_iter()
                .filter(|n| n.language == self.pin.id)
                .collect::<Vec<_>>();
            if assigned.is_empty()
                || !assigned.iter().any(|n| {
                    let fallback = crate::official::default_path(&self.pin.id, &m.module_name);
                    let expected = n.file_path.as_deref().unwrap_or(&fallback);
                    path == expected
                        || (n.is_body_only()
                            && path == crate::contract_stub_file_path(&self.pin.id, expected))
                })
            {
                return Err(format!("Plugin returned a foreign projection path {path}"));
            }
        }
        Ok(out)
    }
    fn batch(&self, method: &str, files: &[Value]) -> Result<Vec<Value>, String> {
        if self.capabilities()?.protocol != V2 {
            return files
                .iter()
                .map(|f| self.invoke_rpc(method, f, None).map(|v| v.0))
                .collect();
        }
        let mut results = Vec::new();
        let batch_size = if method == "plugin/parse_file" && self.capabilities()?.package_context {
            files.len().max(1)
        } else {
            32
        };
        for chunk in files.chunks(batch_size) {
            let params = if method == "plugin/project_file" {
                json!({
                    "files": chunk,
                    "maxOutputBytes": self.sandbox_policy.max_output_bytes,
                })
            } else {
                json!({"files": chunk})
            };
            let (value, _) = self.invoke_rpc(&format!("{method}s"), &params, None)?;
            let items = value["files"]
                .as_array()
                .filter(|a| a.len() == chunk.len())
                .ok_or("Malformed plugin batch")?;
            results.extend_from_slice(items);
        }
        Ok(results)
    }
}

fn run_staged_stdio_with_etxtbsy_guard(
    program: &str,
    args: &[&str],
    cwd: &Path,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] staged_entry: &Path,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] executes_staged_directly: bool,
    payload: &[u8],
    policy: &SandboxPolicy,
) -> std::io::Result<crate::sandbox::WitnessExecOutput> {
    #[cfg(target_os = "linux")]
    {
        if !executes_staged_directly {
            return run_sandboxed_stdio_with_policy(program, args, cwd, payload, policy);
        }
        let start = Instant::now();
        let mut retry_idx = 0usize;
        loop {
            let effective_policy;
            let active_policy = if retry_idx == 0 {
                policy
            } else {
                let remaining = policy.timeout.saturating_sub(start.elapsed());
                effective_policy = SandboxPolicy {
                    timeout: remaining,
                    ..policy.clone()
                };
                &effective_policy
            };
            match run_sandboxed_stdio_with_policy(program, args, cwd, payload, active_policy) {
                Ok(output)
                    if !output.success
                        && !output.timed_out
                        && output.telemetry.violations.is_empty()
                        && crate::sandbox::is_linux_launcher_etxtbsy(
                            staged_entry,
                            output.exit_code,
                            &output.stdout,
                            &output.stderr,
                        ) =>
                {
                    let Some(&delay_ms) = crate::sandbox::LINUX_ETXTBSY_BACKOFFS_MS.get(retry_idx)
                    else {
                        return Ok(output);
                    };
                    retry_idx += 1;
                    let remaining = policy.timeout.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        return Ok(output);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms).min(remaining));
                }
                Ok(output) => return Ok(output),
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    let Some(&delay_ms) = crate::sandbox::LINUX_ETXTBSY_BACKOFFS_MS.get(retry_idx)
                    else {
                        return Err(err);
                    };
                    retry_idx += 1;
                    let remaining = policy.timeout.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        return Err(err);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms).min(remaining));
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        run_sandboxed_stdio_with_policy(program, args, cwd, payload, policy)
    }
}

fn rel_posix(root: &Path, abs: &Path) -> String {
    abs.strip_prefix(root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(crate) fn file_to_plugin_module(root: &Path, abs: &Path, extensions: &[String]) -> ModuleName {
    let rel = rel_posix(root, abs);
    let mut stripped = rel.as_str();
    for ext in extensions {
        let dot_ext = if ext.starts_with('.') {
            ext.clone()
        } else {
            format!(".{ext}")
        };
        if let Some(s) = stripped.strip_suffix(&dot_ext) {
            stripped = s;
            break;
        }
    }
    stripped
        .strip_prefix("src/")
        .unwrap_or(stripped)
        .replace('/', "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn extract_code_identifiers(code: &str, lang_id: &str) -> BTreeSet<String> {
    let allow_dollar = matches!(lang_id, "ts" | "svelte");
    let is_start = |c: char| c.is_alphabetic() || c == '_' || (allow_dollar && c == '$');
    let is_cont = |c: char| c.is_alphanumeric() || c == '_' || (allow_dollar && c == '$');
    let mut idents = BTreeSet::new();
    let mut chars = code.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if is_start(ch) {
            let mut end = start + ch.len_utf8();
            while let Some(&(idx, next_ch)) = chars.peek() {
                if is_cont(next_ch) {
                    end = idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            if end - start <= 128 {
                let ident = &code[start..end];
                idents.insert(ident.to_owned());
                if lang_id == "rs" && ident == "r" {
                    if let Some(&(hash_idx, '#')) = chars.peek() {
                        let rest = &code[hash_idx + 1..];
                        let mut raw_len = 0usize;
                        let mut raw_chars = rest.chars();
                        if let Some(first) = raw_chars.next().filter(|&c| is_start(c)) {
                            raw_len += first.len_utf8();
                            for next in raw_chars {
                                if is_cont(next) {
                                    raw_len += next.len_utf8();
                                } else {
                                    break;
                                }
                            }
                            if raw_len > 0 && raw_len + 2 <= 128 {
                                idents.insert(format!("r#{}", &rest[..raw_len]));
                            }
                        }
                    }
                }
            }
        }
    }
    idents
}

fn deterministic_id_prefixes(lang_id: &str) -> &'static [&'static str] {
    match lang_id {
        "ts" => &["fn", "ty", "const", "cls"],
        "svelte" => &["sv_fn", "sv_ty", "sv_const", "sv_cls"],
        "py" => &["py_fn", "py_cls", "py_const", "py_stmt"],
        "rs" => &["rs_fn", "rs_ty", "rs_const", "rs_impl"],
        _ => &[],
    }
}

fn is_visible_bind_node(node: &SemanticNode, lang_id: &str) -> bool {
    (node.language == lang_id || node.kind.is_polyglot_resource())
        && !node.kind.is_secret()
        && !node.is_opaque_scope()
}

fn should_probe_deterministic_candidates(
    graph: &SemanticGraph,
    lang_id: &str,
    input: &LanguageBindRequest,
) -> bool {
    !deterministic_id_prefixes(lang_id).is_empty()
        && input.target_node_id.as_deref().is_none_or(|tid| {
            !graph
                .get_node(tid)
                .is_some_and(|n| is_visible_bind_node(n, lang_id))
        })
}

fn collect_occupied_deterministic_candidates_for_name(
    graph: &SemanticGraph,
    lang_id: &str,
    module: &str,
    name: &str,
    prefixes: &[&str],
    mut selected: Option<&mut BTreeMap<NodeId, SemanticNode>>,
    reserved_hidden_ids: &mut BTreeSet<NodeId>,
) -> bool {
    let mut added_any = false;
    for prefix in prefixes {
        let mut attempt: u64 = 0;
        loop {
            let candidate =
                SemanticGraph::deterministic_id_candidate(prefix, module, name, attempt);
            if let Some(occupant) = graph.get_node(&candidate) {
                if is_visible_bind_node(occupant, lang_id) {
                    if let Some(selected_map) = selected.as_deref_mut() {
                        if !selected_map.contains_key(&occupant.id) {
                            selected_map.insert(occupant.id.clone(), occupant.clone());
                            added_any = true;
                        }
                    }
                } else if session::is_visible_tombstone_id(&occupant.id)
                    && !graph.is_tombstoned(&occupant.id)
                    && reserved_hidden_ids.insert(occupant.id.clone())
                {
                    added_any = true;
                }
            } else if !graph.is_tombstoned(&candidate) {
                break;
            }
            let Some(next_attempt) = attempt.checked_add(1) else {
                break;
            };
            attempt = next_attempt;
        }
    }
    added_any
}

fn python_import_module_names(code: &str) -> Vec<String> {
    let mut modules = Vec::new();
    for line in code.lines() {
        let trimmed = line.trim();
        let spec = if let Some(rest) = trimmed.strip_prefix("from ") {
            rest.split_once(" import ").map(|(s, _)| s.trim())
        } else {
            trimmed.strip_prefix("import ").map(str::trim)
        };
        if let Some(spec) = spec {
            let norm = spec.trim_start_matches('.').replace('.', "__");
            if !norm.is_empty() {
                modules.push(norm);
            }
        }
    }
    modules
}

fn include_node_with_direct_refs(
    graph: &SemanticGraph,
    node: &SemanticNode,
    selected: &mut BTreeMap<NodeId, SemanticNode>,
) {
    if node.kind.is_secret() || node.is_opaque_scope() || selected.contains_key(&node.id) {
        return;
    }
    selected.insert(node.id.clone(), node.clone());
    for ref_id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
        if let Some(target) = graph.get_node(&ref_id) {
            if !target.kind.is_secret() && !target.is_opaque_scope() {
                selected
                    .entry(target.id.clone())
                    .or_insert_with(|| target.clone());
            }
        }
    }
    for ref_id in extract_node_refs(node) {
        if let Some(target) = graph.get_node(&ref_id) {
            if !target.kind.is_secret() && !target.is_opaque_scope() {
                selected
                    .entry(target.id.clone())
                    .or_insert_with(|| target.clone());
            }
        }
    }
    for edge in &node.edges {
        if !edge.to.starts_with("effect:") {
            if let Some(target) = graph.get_node(&edge.to) {
                if !target.kind.is_secret() && !target.is_opaque_scope() {
                    selected
                        .entry(target.id.clone())
                        .or_insert_with(|| target.clone());
                }
            }
        }
    }
}

fn build_minimal_bind_subgraph(
    graph: &SemanticGraph,
    lang_id: &str,
    input: &LanguageBindRequest,
) -> SemanticGraph {
    let mut selected: BTreeMap<NodeId, SemanticNode> = BTreeMap::new();

    if let Some(tid) = input.target_node_id.as_deref() {
        if let Some(node) = graph.get_node(tid) {
            include_node_with_direct_refs(graph, node, &mut selected);
        }
    }

    if let Some(sibling) = graph
        .get_nodes_by_module(&input.module)
        .into_iter()
        .find(|n| n.language == lang_id && !n.kind.is_secret() && !n.is_opaque_scope())
    {
        selected
            .entry(sibling.id.clone())
            .or_insert_with(|| sibling.clone());
    }

    let idents = extract_code_identifiers(&input.code, lang_id);
    for ident in &idents {
        let candidates = graph.find_by_name(ident);
        if candidates.is_empty() {
            continue;
        }
        let mut added_fallback = false;
        for cand in candidates {
            if cand.kind.is_secret() || cand.is_opaque_scope() {
                continue;
            }
            if cand.kind == NodeKind::TauriCommand && matches!(lang_id, "ts" | "svelte") {
                selected
                    .entry(cand.id.clone())
                    .or_insert_with(|| cand.clone());
                continue;
            }
            let lang_match = match lang_id {
                "ts" => cand.language == "ts" && cand.kind != NodeKind::Asset,
                "svelte" => {
                    (cand.language == "svelte" || cand.language == "ts")
                        && cand.kind != NodeKind::Statement
                }
                _ => cand.language == lang_id,
            };
            if !lang_match {
                continue;
            }
            let rust_mod_hint = lang_id == "rs"
                && (idents.contains(cand.module.as_str())
                    || cand
                        .module
                        .rsplit_once("__src__")
                        .is_some_and(|(_, tail)| idents.contains(tail)));
            if cand.module == input.module || rust_mod_hint {
                include_node_with_direct_refs(graph, cand, &mut selected);
            } else if !added_fallback {
                selected
                    .entry(cand.id.clone())
                    .or_insert_with(|| cand.clone());
                added_fallback = true;
            }
        }
    }

    if lang_id == "py" {
        for norm in python_import_module_names(&input.code) {
            if let Some(first) = graph
                .get_nodes_by_module(&norm)
                .into_iter()
                .find(|n| !n.kind.is_secret() && !n.is_opaque_scope())
            {
                selected
                    .entry(first.id.clone())
                    .or_insert_with(|| first.clone());
            }
        }
    }

    let mut reserved_hidden_ids = BTreeSet::new();
    let prefixes = deterministic_id_prefixes(lang_id);
    if should_probe_deterministic_candidates(graph, lang_id, input) {
        for ident in &idents {
            collect_occupied_deterministic_candidates_for_name(
                graph,
                lang_id,
                &input.module,
                ident,
                prefixes,
                Some(&mut selected),
                &mut reserved_hidden_ids,
            );
        }
    }

    for res in graph.polyglot_resource_nodes() {
        if !res.kind.is_secret() && !res.is_opaque_scope() {
            selected
                .entry(res.id.clone())
                .or_insert_with(|| res.clone());
        }
    }

    let mut subgraph = SemanticGraph::new(selected.into_values());
    subgraph.copy_tombstones_from(graph);
    for id in reserved_hidden_ids {
        subgraph.mark_tombstone(&id);
    }
    subgraph
}

fn prepare_bind_graph<'a>(
    graph: &'a SemanticGraph,
    lang_id: &str,
    input: &LanguageBindRequest,
) -> (std::borrow::Cow<'a, SemanticGraph>, bool) {
    if graph.nodes.len() > 256 && matches!(lang_id, "py" | "ts" | "rs" | "svelte") {
        return (
            std::borrow::Cow::Owned(build_minimal_bind_subgraph(graph, lang_id, input)),
            true,
        );
    }

    if !should_probe_deterministic_candidates(graph, lang_id, input)
        || graph.nodes.values().all(|n| is_visible_bind_node(n, lang_id))
    {
        return (std::borrow::Cow::Borrowed(graph), false);
    }

    let idents = extract_code_identifiers(&input.code, lang_id);
    let prefixes = deterministic_id_prefixes(lang_id);
    let mut reserved_hidden_ids = BTreeSet::new();
    for ident in &idents {
        collect_occupied_deterministic_candidates_for_name(
            graph,
            lang_id,
            &input.module,
            ident,
            prefixes,
            None,
            &mut reserved_hidden_ids,
        );
    }
    if reserved_hidden_ids.is_empty() {
        return (std::borrow::Cow::Borrowed(graph), false);
    }
    let mut effective = graph.clone();
    for id in reserved_hidden_ids {
        effective.mark_tombstone(&id);
    }
    (std::borrow::Cow::Owned(effective), false)
}

#[cfg(test)]
fn plan_staged_parse_chunks(
    file_sizes: &[u64],
    max_chunk_files: usize,
    max_chunk_bytes: usize,
) -> Vec<(usize, usize)> {
    plan_staged_parse_chunks_with_oversized(
        file_sizes,
        max_chunk_files,
        max_chunk_bytes,
        max_chunk_bytes,
    )
}

fn plan_staged_parse_chunks_with_oversized(
    file_sizes: &[u64],
    max_chunk_files: usize,
    max_chunk_bytes: usize,
    oversized_file_bytes: usize,
) -> Vec<(usize, usize)> {
    /// A single `parse_files` response builds a full JSON tree before decoding
    /// nodes. Use typed pages for medium batches, keeping the configured plan
    /// unchanged for imports that already require staging.
    const INLINE_SOURCE_LIMIT: u64 = 512 * 1024;
    let stage_medium = file_sizes.len() > 1
        && file_sizes.len() <= max_chunk_files
        && file_sizes.iter().all(|&size| size < oversized_file_bytes as u64)
        && {
            let bytes = file_sizes.iter().copied().fold(0u64, u64::saturating_add);
            bytes > INLINE_SOURCE_LIMIT && bytes <= max_chunk_bytes as u64
        };
    let max_chunk_files = if stage_medium {
        max_chunk_files.min(128)
    } else {
        max_chunk_files
    };
    let mut chunk_ranges = Vec::new();
    let mut total_source_bytes = 0u64;
    let mut has_oversized = false;
    let mut chunk_start = 0usize;
    let mut chunk_bytes = 0usize;
    let effective_oversized = oversized_file_bytes.max(1);
    for (idx, &sz) in file_sizes.iter().enumerate() {
        total_source_bytes = total_source_bytes.saturating_add(sz);
        let sz_usize = usize::try_from(sz).unwrap_or(usize::MAX);
        if sz_usize >= effective_oversized {
            has_oversized = true;
            if idx > chunk_start {
                chunk_ranges.push((chunk_start, idx));
            }
            chunk_ranges.push((idx, idx + 1));
            chunk_start = idx + 1;
            chunk_bytes = 0;
            continue;
        }
        if idx > chunk_start
            && (idx - chunk_start >= max_chunk_files
                || chunk_bytes.saturating_add(sz_usize) > max_chunk_bytes)
        {
            chunk_ranges.push((chunk_start, idx));
            chunk_start = idx;
            chunk_bytes = 0;
        }
        chunk_bytes = chunk_bytes.saturating_add(sz_usize);
    }
    if chunk_start < file_sizes.len()
        && (stage_medium
            || has_oversized
            || file_sizes.len() > max_chunk_files
            || total_source_bytes > max_chunk_bytes as u64)
    {
        chunk_ranges.push((chunk_start, file_sizes.len()));
    }
    chunk_ranges
}

impl ExternalPluginAdapter {
    fn ingest_files_streaming<F>(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
        mut on_node: F,
    ) -> Result<(usize, Vec<ModuleName>), String>
    where
        F: FnMut(SemanticNode),
    {
        let budget = ket_core::IngestBudgetConfig::from_env();
        let gate = ket_core::ByteBudgetGate::new(budget.max_inflight_bytes);
        let (edges, modules, _) = self.ingest_files_streaming_inner(
            source_dir,
            files,
            false,
            &budget,
            &gate,
            None,
            &mut |node| {
                on_node(node);
                Ok(())
            },
        )?;
        Ok((edges, modules))
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_files_streaming_inner(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
        skip_non_text: bool,
        budget: &ket_core::IngestBudgetConfig,
        gate: &ket_core::ByteBudgetGate,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        on_node: &mut dyn FnMut(SemanticNode) -> Result<(), String>,
    ) -> Result<(usize, Vec<ModuleName>, usize), String> {
        type ChunkEntry = (usize, String, String);
        type ChunkMetaSlot = std::sync::Mutex<Option<Vec<ChunkEntry>>>;
        type SubPart = (Vec<ChunkEntry>, Vec<String>, String);

        let caps = self.capabilities()?;
        let model = caps.source_model.as_deref() == Some("ket.source/v1");
        let mut total_edges = 0usize;
        let mut modules = BTreeSet::new();
        let mut interner = ket_core::ScopedNodeInterner::new();
        let mut seen_ids: std::collections::HashMap<ket_core::SharedStr, usize> =
            std::collections::HashMap::with_capacity(files.len() * 4);

        let module_for = |abs: &Path, rel: &str| {
            if model {
                crate::official::module(&self.pin.id, rel)
                    .unwrap_or_else(|| file_to_plugin_module(source_dir, abs, &self.pin.extensions))
            } else {
                file_to_plugin_module(source_dir, abs, &self.pin.extensions)
            }
        };

        let mut accept_typed_results =
            |entries: &[(usize, String, String)],
             results: Vec<Vec<SemanticNode>>|
             -> Result<(), String> {
                if entries.len() != results.len() {
                    return Err("Malformed source batch".into());
                }
                for ((global_idx, rel, module), file_nodes) in entries.iter().zip(results) {
                    let shared_lang = interner.intern_language(&self.pin.id);
                    let shared_rel = interner.intern_file_path(rel);
                    let shared_mod = interner.intern_module(module);
                    let mut file_imports: Option<ket_core::SharedExternalImports> = None;
                    for mut node in file_nodes {
                        if node.language.is_empty() || node.language == shared_lang {
                            node.language = shared_lang.clone();
                        }
                        if node.file_path.is_none()
                            || node.file_path.as_deref() == Some(shared_rel.as_str())
                        {
                            node.file_path = Some(shared_rel.clone());
                        }
                        if node.module.is_empty() || node.module == shared_mod {
                            node.module = shared_mod.clone();
                        }
                        if caps.protocol == V2
                            && (node.language != self.pin.id
                                || node.file_path.as_deref() != Some(rel.as_str())
                                || node.module != *module)
                        {
                            return Err(format!(
                                "Plugin returned a foreign declaration '{}' while parsing '{}' (language='{}', filePath={:?}, module='{}', expected module='{}')",
                                node.id, rel, node.language, node.file_path, node.module, module
                            ));
                        }
                        if !node.external_imports.is_empty() {
                            if let Some(ref prev) = file_imports {
                                if prev.as_slice() == node.external_imports.as_slice() {
                                    node.external_imports = prev.clone();
                                } else {
                                    let shared_list =
                                        interner.intern_external_imports(&node.external_imports);
                                    node.external_imports = shared_list.clone();
                                    file_imports = Some(shared_list);
                                }
                            } else {
                                let shared_list =
                                    interner.intern_external_imports(&node.external_imports);
                                node.external_imports = shared_list.clone();
                                file_imports = Some(shared_list);
                            }
                        }
                        interner.intern_node(&mut node);
                        let shared_id = interner.intern_node_id(&node.id);
                        if let Some(prev_idx) = seen_ids.insert(shared_id, *global_idx) {
                            let prev_file = rel_posix(source_dir, &files[prev_idx]);
                            return Err(format!(
                                "Ambiguous duplicate declaration identity '{}' in '{}' (conflicts with '{}')",
                                node.id, rel, prev_file
                            ));
                        }
                        if !modules.contains(&node.module) {
                            modules.insert(node.module.clone());
                        }
                        total_edges += node.edges.len();
                        node.compact();
                        on_node(node)?;
                    }
                }
                Ok(())
            };

        let max_parse_bytes = budget.max_parse_file_bytes;
        let read_source = |abs: &Path| -> Result<Option<String>, String> {
            if skip_non_text {
                let len = fs::metadata(abs)
                    .map_err(|e| format!("{}: {e}", abs.display()))?
                    .len();
                if len > max_parse_bytes {
                    tracing::info!(
                        target: "ket.telemetry",
                        event = "ingest_oversized_source_offload",
                        language = %self.pin.id,
                        byte_len = len,
                        max_parse_file_bytes = max_parse_bytes,
                    );
                    return Ok(None);
                }
                let bytes = fs::read(abs).map_err(|e| format!("{}: {e}", abs.display()))?;
                if bytes.contains(&0) {
                    return Ok(None);
                }
                Ok(String::from_utf8(bytes).ok())
            } else {
                fs::read_to_string(abs)
                    .map(Some)
                    .map_err(|e| format!("{}: {e}", abs.display()))
            }
        };

        let config = if model && self.pin.id == "ts" {
            source_dir.ancestors().take(4).find_map(|d| {
                let path = d.join("tsconfig.json");
                if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                    return None;
                }
                fs::read_to_string(path)
                    .ok()
                    .map(|text| json!({"text":text,"root":rel_posix(d,source_dir)}))
            })
        } else {
            None
        };

        let (chunk_ranges, chunk_byte_estimates): (Vec<(usize, usize)>, Vec<usize>) =
            if model && caps.bounded_parse && !files.is_empty() {
                let sizes: Vec<u64> = if files.len() >= 128 {
                    let workers = budget.effective_workers(files.len());
                    let stride = files.len().div_ceil(workers);
                    let parts: Vec<Result<Vec<u64>, String>> = std::thread::scope(|scope| {
                        let mut handles = Vec::new();
                        for chunk in files.chunks(stride) {
                            handles.push(scope.spawn(move || {
                                chunk
                                    .iter()
                                    .map(|abs| {
                                        fs::metadata(abs)
                                            .map(|m| m.len())
                                            .map_err(|e| format!("{}: {e}", abs.display()))
                                    })
                                    .collect::<Result<Vec<_>, _>>()
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("metadata worker"))
                            .collect()
                    });
                    let mut combined = Vec::with_capacity(files.len());
                    for part in parts {
                        combined.extend(part?);
                    }
                    combined
                } else {
                    files
                        .iter()
                        .map(|abs| {
                            fs::metadata(abs)
                                .map(|m| m.len())
                                .map_err(|e| format!("{}: {e}", abs.display()))
                        })
                        .collect::<Result<Vec<_>, _>>()?
                };

                let ranges = plan_staged_parse_chunks_with_oversized(
                    &sizes,
                    budget.max_chunk_files,
                    budget.max_chunk_source_bytes,
                    budget.oversized_source_file_bytes,
                );
                let estimates = ranges
                    .iter()
                    .map(|&(s, e)| {
                        let sum: u64 = sizes[s..e].iter().copied().sum();
                        usize::try_from(sum.saturating_mul(2)).unwrap_or(usize::MAX).max(4096)
                    })
                    .collect();
                (ranges, estimates)
            } else {
                (Vec::new(), Vec::new())
            };

        let use_staged = model && caps.bounded_parse && !chunk_ranges.is_empty();

        let mut ingested_file_count = 0usize;
        if use_staged {
            let config_val = config.unwrap_or(Value::Null);
            let filtered_meta: Vec<ChunkMetaSlot> = (0..chunk_ranges.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();

            let chunk_ranges_ref = &chunk_ranges;
            let filtered_meta_ref = &filtered_meta;
            let read_source_ref = &read_source;
            let module_for_ref = &module_for;
            let _ = self.session.parse_staged_with_budget(
                self,
                &config_val,
                &self.sandbox_policy,
                chunk_ranges.len(),
                &chunk_byte_estimates,
                budget,
                gate,
                cancel,
                |chunk_idx| {
                    let (start, end) = chunk_ranges_ref[chunk_idx];
                    let slice = &files[start..end];
                    let read_workers = budget.effective_workers(slice.len());
                    let (kept_entries, paths, params_json) = if slice.len() >= 16 && read_workers > 1 {
                        let stride = slice.len().div_ceil(read_workers);
                        let parts: Vec<Result<SubPart, String>> = std::thread::scope(|scope| {
                            let mut handles = Vec::new();
                            for (chunk_i, sub_files) in slice.chunks(stride).enumerate() {
                                let base_idx = start + chunk_i * stride;
                                handles.push(scope.spawn(move || {
                                    let mut entries = Vec::with_capacity(sub_files.len());
                                    let mut sub_paths = Vec::with_capacity(sub_files.len());
                                    let mut frag = Vec::with_capacity(sub_files.len() * 512);
                                    for (rel_off, abs) in sub_files.iter().enumerate() {
                                        if let Some(src) = read_source_ref(abs)? {
                                            let rel = rel_posix(source_dir, abs);
                                            let module = module_for_ref(abs, &rel);
                                            if !frag.is_empty() {
                                                frag.push(b',');
                                            }
                                            serde_json::to_writer(
                                                &mut frag,
                                                &session::StagedFilePayload {
                                                    file_path: rel.as_str(),
                                                    module: module.as_str(),
                                                    source: src.as_str(),
                                                },
                                            )
                                            .map_err(|e| e.to_string())?;
                                            sub_paths.push(rel.clone());
                                            entries.push((base_idx + rel_off, rel, module));
                                        }
                                    }
                                    let frag_str =
                                        String::from_utf8(frag).map_err(|e| e.to_string())?;
                                    Ok::<_, String>((entries, sub_paths, frag_str))
                                }));
                            }
                            handles
                                .into_iter()
                                .map(|h| h.join().expect("chunk reader worker"))
                                .collect()
                        });
                        let mut kept_entries = Vec::with_capacity(slice.len());
                        let mut paths = Vec::with_capacity(slice.len());
                        let mut frags = Vec::with_capacity(parts.len());
                        let mut total_frag_len = 16usize;
                        for part in parts {
                            let (e, p, f) = part?;
                            kept_entries.extend(e);
                            paths.extend(p);
                            if !f.is_empty() {
                                total_frag_len += f.len() + 1;
                                frags.push(f);
                            }
                        }
                        let params_json = if frags.is_empty() {
                            String::new()
                        } else {
                            let mut out = String::with_capacity(total_frag_len);
                            out.push_str("{\"files\":[");
                            for (i, f) in frags.into_iter().enumerate() {
                                if i > 0 {
                                    out.push(',');
                                }
                                out.push_str(&f);
                            }
                            out.push_str("]}");
                            out
                        };
                        (kept_entries, paths, params_json)
                    } else {
                        let mut kept_entries = Vec::with_capacity(slice.len());
                        let mut kept_pairs = Vec::with_capacity(slice.len());
                        let mut kept_sources = Vec::with_capacity(slice.len());
                        for (rel_off, abs) in slice.iter().enumerate() {
                            if let Some(src) = read_source_ref(abs)? {
                                let rel = rel_posix(source_dir, abs);
                                let module = module_for_ref(abs, &rel);
                                kept_entries.push((start + rel_off, rel.clone(), module.clone()));
                                kept_pairs.push((rel, module));
                                kept_sources.push(src);
                            }
                        }
                        let paths = kept_pairs.iter().map(|(rel, _)| rel.clone()).collect();
                        let params_json = if kept_pairs.is_empty() {
                            String::new()
                        } else {
                            session::serialize_staged_chunk_params(&kept_pairs, &kept_sources)?
                        };
                        (kept_entries, paths, params_json)
                    };
                    *filtered_meta_ref[chunk_idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(kept_entries);
                    Ok((paths, params_json))
                },
                |chunk_idx, parsed| {
                    let entries = filtered_meta_ref[chunk_idx]
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                        .unwrap_or_default();
                    ingested_file_count += entries.len();
                    if entries.is_empty() && parsed.is_empty() {
                        return Ok(());
                    }
                    accept_typed_results(&entries, parsed)
                },
            )?;
        } else {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("Ingestion cancelled before file read".into());
            }
            let mut entries = Vec::with_capacity(files.len());
            let mut requests = Vec::with_capacity(files.len());
            let mut total_bytes = 0usize;
            for (global_idx, abs) in files.iter().enumerate() {
                if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                    return Err("Ingestion cancelled during file read".into());
                }
                let Some(source) = read_source(abs)? else {
                    continue;
                };
                total_bytes = total_bytes.saturating_add(source.len());
                let rel = rel_posix(source_dir, abs);
                let module = module_for(abs, &rel);
                entries.push((global_idx, rel.clone(), module.clone()));
                requests.push(json!({"filePath":rel,"module":module,"source":source}));
            }
            ingested_file_count = entries.len();
            if entries.is_empty() {
                return Ok((0, Vec::new(), 0));
            }
            let _permit = gate.acquire(total_bytes.max(1), cancel)?;
            let results = if model {
                let (mut v, _) = self.invoke_rpc(
                    "plugin/parse_files",
                    &json!({
                        "files": requests,
                        "config": config,
                        "maxOutputBytes": self.sandbox_policy.max_output_bytes,
                    }),
                    None,
                )?;
                let items = v["files"]
                    .as_array_mut()
                    .filter(|a| a.len() == requests.len())
                    .ok_or("Malformed source batch")?;
                std::mem::take(items)
            } else {
                self.batch("plugin/parse_file", &requests)?
            };
            let mut typed_results = Vec::with_capacity(results.len());
            for ((_, rel, _), res_val) in entries.iter().zip(results) {
                let parsed: ParseFileResponse = serde_json::from_value(res_val).map_err(|e| {
                    format!(
                        "Invalid plugin/parse_file response from \"{}\" for '{}': {e}",
                        self.pin.id, rel
                    )
                })?;
                typed_results.push(parsed.nodes);
            }
            accept_typed_results(&entries, typed_results)?;
        }

        Ok((
            total_edges,
            modules.into_iter().map(|m| m.as_str().to_owned()).collect(),
            ingested_file_count,
        ))
    }
    fn send_bind_edit(
        &self,
        caps: &ExternalPluginCapabilities,
        request: &Value,
        effective_graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<BindEditResponse, String> {
        let (res_val, _) =
            if caps.protocol == V2 && caps.source_model.as_deref() == Some("ket.source/v1") {
                self.session.exchange(
                    self,
                    "plugin/bind_edit",
                    request,
                    &self.sandbox_policy,
                    Some(effective_graph),
                )?
            } else {
                let mut req = request.clone();
                let context_nodes: Vec<_> = effective_graph
                    .nodes
                    .values()
                    .filter(|n| {
                        !n.kind.is_secret()
                            && !n.is_opaque_scope()
                            && (((caps.protocol != V2 || caps.package_context)
                                && n.language == self.pin.id)
                                || n.module == input.module
                                || input.target_node_id.as_deref() == Some(n.id.as_str())
                                || n.kind.is_polyglot_resource())
                    })
                    .collect();
                req["nodes"] = json!(context_nodes);
                if effective_graph.has_tombstones() {
                    let tombstones: Vec<String> = effective_graph
                        .tombstone_ids()
                        .into_iter()
                        .filter(|id| session::is_visible_tombstone_id(id))
                        .collect();
                    if !tombstones.is_empty() {
                        req["tombstones"] = json!(tombstones);
                    }
                }
                self.invoke_rpc("plugin/bind_edit", &req, None)?
            };
        serde_json::from_value(res_val).map_err(|e| {
            format!(
                "Invalid plugin/bind_edit response from \"{}\": {e}",
                self.pin.id
            )
        })
    }
}

impl LanguageAdapter for ExternalPluginAdapter {
    fn source_worker(self: std::sync::Arc<Self>) -> Option<std::sync::Arc<Self>> {
        Some(self)
    }
    fn propose_merge(
        &self,
        base: &str,
        writers: &[&str],
    ) -> Result<Option<crate::source_merge::Proposal>, String> {
        let caps = self.capabilities()?;
        if caps.protocol != V2 || caps.structural_merge.as_deref() != Some("ket.merge/v1") {
            return Ok(None);
        }
        let (v, _) = self.invoke_rpc(
            "plugin/merge",
            &json!({"protocol":"ket.merge/v1","base":base,"variants":writers}),
            None,
        )?;
        serde_json::from_value(v)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    fn discover_tests(&self, graph: &SemanticGraph) -> Result<Vec<TestCase>, String> {
        let caps = self.capabilities()?;
        if self.id() == "blood" && caps.source_model.as_deref() == Some("ket.source/v1") {
            return crate::BloodLanguageAdapter.discover_tests(graph);
        }
        if caps.protocol != V2 || !caps.discover_tests {
            return Ok(vec![]);
        }
        let nodes = graph
            .nodes
            .values()
            .filter(|n| n.language == self.pin.id && !n.kind.is_secret() && !n.is_opaque_scope())
            .collect::<Vec<_>>();
        let (v, _) = self.invoke_rpc("plugin/discover_tests", &json!({"nodes":nodes}), None)?;
        let cases: Vec<TestCase> =
            serde_json::from_value(v["cases"].clone()).map_err(|e| e.to_string())?;
        let mut ids = BTreeSet::new();
        for case in &cases {
            if graph
                .get_node(&case.node_id)
                .is_none_or(|n| n.language != self.pin.id)
                || !case.witness.id.starts_with(&format!("{}:", self.pin.id))
                || !ids.insert(&case.witness.id)
            {
                return Err("Invalid plugin test identity".into());
            }
        }
        Ok(cases)
    }

    fn id(&self) -> &str {
        &self.pin.id
    }

    fn extensions(&self) -> Vec<&str> {
        self.pin.extensions.iter().map(String::as_str).collect()
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let out = self.ingest_files_arcs(source_dir, files)?;
        let count = out.nodes.len();
        let graph = SemanticGraph::from_arcs(out.nodes).with_project_root(source_dir);
        if graph.nodes.len() != count {
            return Err("Ambiguous duplicate declaration identity".into());
        }
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            graph,
            files_ingested: out.files_ingested,
            assets_ingested: out.assets_ingested,
            edges_resolved: out.edges_resolved,
            modules: out.modules,
        })
    }

    fn ingest_files_nodes(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestNodes, String> {
        let mut nodes = Vec::new();
        let (edges_resolved, modules) =
            self.ingest_files_streaming(source_dir, files, |node| nodes.push(node))?;
        Ok(LanguageIngestNodes {
            nodes,
            files_ingested: files.len(),
            assets_ingested: 0,
            edges_resolved,
            modules,
        })
    }

    fn ingest_files_arcs(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestArcs, String> {
        let mut nodes = Vec::new();
        let (edges_resolved, modules) = self.ingest_files_streaming(source_dir, files, |node| {
            nodes.push(std::sync::Arc::new(node));
        })?;
        Ok(LanguageIngestArcs {
            nodes,
            files_ingested: files.len(),
            assets_ingested: 0,
            edges_resolved,
            modules,
        })
    }

    fn ingest_candidate_files_arcs(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
    ) -> Result<LanguageIngestArcs, String> {
        let budget = ket_core::IngestBudgetConfig::from_env();
        let gate = ket_core::ByteBudgetGate::new(budget.max_inflight_bytes);
        let mut nodes = Vec::new();
        let (edges_resolved, modules, files_ingested) = self.ingest_files_streaming_inner(
            source_dir,
            files,
            true,
            &budget,
            &gate,
            None,
            &mut |node| {
                nodes.push(std::sync::Arc::new(node));
                Ok(())
            },
        )?;
        Ok(LanguageIngestArcs {
            nodes,
            files_ingested,
            assets_ingested: 0,
            edges_resolved,
            modules,
        })
    }

    fn ingest_files_streaming_with_budget(
        &self,
        source_dir: &Path,
        files: &[PathBuf],
        skip_non_text: bool,
        budget: &ket_core::IngestBudgetConfig,
        gate: &ket_core::ByteBudgetGate,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        on_node: &mut dyn FnMut(SemanticNode) -> Result<(), String>,
    ) -> Result<crate::registry::LanguageIngestStreamStats, String> {
        let (edges_resolved, modules, files_ingested) = self.ingest_files_streaming_inner(
            source_dir,
            files,
            skip_non_text,
            budget,
            gate,
            cancel,
            on_node,
        )?;
        Ok(crate::registry::LanguageIngestStreamStats {
            files_ingested,
            assets_ingested: 0,
            edges_resolved,
            modules,
        })
    }

    fn has_resource_extractor(&self) -> bool {
        self.id() == "blood"
            || self
                .capabilities()
                .is_ok_and(|caps| caps.supports_resources)
    }

    fn retire_idle_worker(&self) -> bool {
        Self::retire_idle_worker(self)
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        self.bind_edit_for_path(graph, input, None)
    }

    fn bind_edit_for_path(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
        file_path: Option<&str>,
    ) -> Result<LanguageBindResult, String> {
        let caps = self.capabilities()?;
        let mut request = json!({
            "module": input.module,
            "code": input.code,
            "targetNodeId": input.target_node_id,
            "behaviorTags": input.behavior_tags
        });
        if let Some(fp) = file_path {
            request["filePath"] = json!(fp);
        }
        let (mut effective_graph, is_minimal) = prepare_bind_graph(graph, &self.pin.id, input);

        let mut bound = self.send_bind_edit(&caps, &request, &effective_graph, input)?;

        for _ in 0..4 {
            let mut added_nodes: BTreeMap<NodeId, SemanticNode> = BTreeMap::new();
            let mut added_reserved_ids: BTreeSet<NodeId> = BTreeSet::new();
            for op in &bound.ops {
                let GraphOp::AddNode { node } = op else {
                    continue;
                };
                if !graph.nodes.contains_key(&node.id) {
                    continue;
                }
                if let Some(occupant) = graph.get_node(&node.id) {
                    if is_visible_bind_node(occupant, &self.pin.id) {
                        if is_minimal && !effective_graph.nodes.contains_key(&occupant.id) {
                            added_nodes
                                .entry(occupant.id.clone())
                                .or_insert_with(|| occupant.clone());
                        }
                    } else if session::is_visible_tombstone_id(&occupant.id)
                        && !effective_graph.is_tombstoned(&occupant.id)
                    {
                        added_reserved_ids.insert(occupant.id.clone());
                    }
                }
                let prefix_owned = node
                    .id
                    .rsplit_once('_')
                    .map(|(prefix, _)| prefix.to_owned());
                let prefixes: Vec<&str> = match prefix_owned.as_deref() {
                    Some(p) if !p.is_empty() => vec![p],
                    _ => deterministic_id_prefixes(&self.pin.id).to_vec(),
                };
                let mut probed_nodes = BTreeMap::new();
                let mut probed_reserved = BTreeSet::new();
                collect_occupied_deterministic_candidates_for_name(
                    graph,
                    &self.pin.id,
                    &input.module,
                    &node.name,
                    &prefixes,
                    is_minimal.then_some(&mut probed_nodes),
                    &mut probed_reserved,
                );
                for (id, occupant) in probed_nodes {
                    if !effective_graph.nodes.contains_key(&id) {
                        added_nodes.entry(id).or_insert(occupant);
                    }
                }
                for id in probed_reserved {
                    if !effective_graph.is_tombstoned(&id) {
                        added_reserved_ids.insert(id);
                    }
                }
            }
            if added_nodes.is_empty() && added_reserved_ids.is_empty() {
                break;
            }
            let effective = effective_graph.to_mut();
            for (_, occupant) in added_nodes {
                effective.upsert_node(occupant);
            }
            for id in added_reserved_ids {
                effective.mark_tombstone(&id);
            }
            bound = self.send_bind_edit(&caps, &request, effective, input)?;
        }

        Ok(LanguageBindResult {
            ops: bound.ops,
            assumes: bound.assumes,
            bound_symbols: bound.bound_symbols,
        })
    }

    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
        let modules: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
        self.project_modules(graph, &modules)
    }

    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let caps = self.capabilities()?;
        if caps.source_model.as_deref() == Some("ket.source/v1") {
            let max_batch_bytes =
                (self.sandbox_policy.max_output_bytes / 4).clamp(1024, 512 * 1024);
            let mut projected = Vec::new();
            let mut batch: Vec<&ModuleName> = Vec::new();
            let mut batch_bytes = 0usize;
            for module in modules {
                let mod_bytes: usize = graph
                    .get_nodes_by_module(module)
                    .into_iter()
                    .filter(|n| n.language == self.pin.id && !n.is_opaque_scope())
                    .map(|n| {
                        n.body.len()
                            + n.source_layout.as_ref().map_or(0, |l| {
                                l.prefix.len()
                                    + l.suffix.len()
                                    + l.file_header.as_ref().map_or(0, String::len)
                                    + l.header_sep.as_deref().map_or(0, str::len)
                                    + l.file_suffix.as_deref().map_or(0, str::len)
                            })
                    })
                    .sum();
                if !batch.is_empty()
                    && (batch.len() >= 32
                        || batch_bytes.saturating_add(mod_bytes) > max_batch_bytes)
                {
                    projected.extend(self.project_source_batch(graph, &batch)?);
                    batch.clear();
                    batch_bytes = 0;
                }
                batch.push(module);
                batch_bytes = batch_bytes.saturating_add(mod_bytes);
            }
            if !batch.is_empty() {
                projected.extend(self.project_source_batch(graph, &batch)?);
            }
            return Ok(projected);
        }
        let mut requests = Vec::new();
        for module in modules {
            let mod_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| {
                    n.language == self.pin.id
                        && !n.kind.is_polyglot_resource()
                        && !n.kind.is_secret()
                        && !n.is_opaque_scope()
                })
                .collect();
            if mod_nodes.is_empty() {
                continue;
            }
            let default_ext = self.pin.extensions.first().map_or(".txt", String::as_str);
            for (file_path, group_nodes) in
                crate::registry::group_module_nodes_by_path(&mod_nodes, || {
                    format!("{module}{default_ext}")
                })
            {
                let ordered_nodes = graph.order_module_nodes(&group_nodes);
                let mut rendered_bodies = BTreeMap::new();
                for n in &ordered_nodes {
                    rendered_bodies.insert(n.id.clone(), render_node_body(n, graph)?);
                }
                requests.push(json!({"module":module,"filePath":file_path,"nodes":ordered_nodes,"renderedBodies":rendered_bodies}));
            }
        }
        let mut out = vec![];
        for (request, res_val) in requests
            .iter()
            .zip(self.batch("plugin/project_file", &requests)?)
        {
            let projected: ProjectedModule = serde_json::from_value(res_val).map_err(|e| {
                format!(
                    "Invalid plugin/project_file response from \"{}\": {e}",
                    self.pin.id
                )
            })?;
            if caps.protocol == V2
                && (request["module"] != projected.module_name
                    || request["filePath"]
                        != projected
                            .file_path
                            .as_deref()
                            .unwrap_or(&projected.file_name))
            {
                return Err("Plugin returned a foreign projection".into());
            }
            out.push(projected);
        }
        Ok(out)
    }

    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        if self.id() == "ts"
            && self.capabilities()?.source_model.as_deref() == Some("ket.source/v1")
        {
            let _scope = crate::official::Scope::single(self.clone());
            return crate::TypeScriptLanguageAdapter.export_to_dir(graph, out_dir);
        }
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest = crate::files::write_output_file(
                out_dir,
                m.file_path.as_deref().unwrap_or(&m.file_name),
                &m.code,
            )?;
            written.push(dest.to_string_lossy().into_owned());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(graph, witnesses, &self.sandbox_policy)
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        if self.capabilities()?.source_model.as_deref() == Some("ket.source/v1") {
            if let Some(host) = crate::official::host(self.id()) {
                let _scope = crate::official::Scope::single(self.clone());
                return host.verify_with_sandbox(graph, witnesses, policy);
            }
        }
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if projected.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: proj_ms,
                    total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }
        let files: Vec<Value> = projected
            .iter()
            .map(|m| {
                json!({
                    "moduleName": m.module_name,
                    "filePath": m.file_path.as_deref().unwrap_or(&m.file_name),
                    "code": m.code,
                })
            })
            .collect();
        let t_check = Instant::now();
        let (res_val, telemetry) = self.invoke_rpc(
            "plugin/verify",
            &json!({
                "files": files,
                "witnesses": witnesses,
            }),
            Some(policy),
        )?;
        let verify_ms = t_check.elapsed().as_secs_f64() * 1000.0;
        let parsed: VerifyResponse = serde_json::from_value(res_val).map_err(|e| {
            format!(
                "Invalid plugin/verify response from \"{}\": {e}",
                self.pin.id
            )
        })?;
        let witness_results: Vec<WitnessResult> = parsed
            .witness_results
            .into_iter()
            .map(|mut wr| {
                wr.sandbox = Some(telemetry.clone());
                wr
            })
            .collect();
        let mut type_errors = parsed.type_errors;
        let ok = parsed.ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
        if !ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed) {
            type_errors.push(format!(
                "External plugin \"{}\" reported verification failure (ok: false) without diagnostics",
                self.pin.id
            ));
        }
        Ok(VerificationResult {
            ok,
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: verify_ms,
                witnesses_ms: 0.0,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox: Some(telemetry),
        })
    }

    fn extract_resources(
        &self,
        graph: &SemanticGraph,
    ) -> Result<PolyglotResourceLinkResult, String> {
        let caps = self.capabilities()?;
        if self.id() == "blood" && caps.source_model.as_deref() == Some("ket.source/v1") {
            return crate::BloodLanguageAdapter.extract_resources(graph);
        }
        if !caps.supports_resources {
            return Ok(PolyglotResourceLinkResult::default());
        }
        let nodes: Vec<&SemanticNode> = graph
            .nodes
            .values()
            .filter(|n| is_visible_bind_node(n, &self.pin.id))
            .collect();
        let (res_val, _) =
            self.invoke_rpc("plugin/extract_resources", &json!({ "nodes": nodes }), None)?;
        let parsed: ExtractResourcesResponse = serde_json::from_value(res_val).map_err(|e| {
            format!(
                "Invalid plugin/extract_resources response from \"{}\": {e}",
                self.pin.id
            )
        })?;
        Ok(PolyglotResourceLinkResult {
            added_nodes: parsed.added_nodes,
            added_edges: parsed
                .added_edges
                .into_iter()
                .map(|e| (e.from, e.edge))
                .collect(),
            added_assumptions: parsed
                .added_assumptions
                .into_iter()
                .map(|a| (a.node_id, a.assumption))
                .collect(),
        })
    }

    fn verifier_fingerprint_identity(&self) -> Option<String> {
        self.verifier_fingerprint_identity_checked().ok().flatten()
    }

    fn verifier_fingerprint_identity_checked(
        &self,
    ) -> Result<Option<String>, ket_core::EvidenceReason> {
        let (effective_rt, effective_args) = self.effective_runtime();
        let mut h = sha2::Sha256::new();
        let feed = |hasher: &mut sha2::Sha256, s: &str| {
            hasher.update((s.len() as u64).to_be_bytes());
            hasher.update(s.as_bytes());
        };
        h.update(b"ket-ext-plugin-fp-v2:");
        feed(
            &mut h,
            self.capabilities
                .get()
                .map_or(PLUGIN_PROTOCOL_VERSION, |caps| caps.protocol.as_str()),
        );
        if let Some(tool) = self
            .capabilities
            .get()
            .and_then(|c| c.verifier_executable.as_deref())
        {
            feed(&mut h, tool);
            let tool_digest = crate::cache::compiler_digest(tool)
                .ok_or(ket_core::EvidenceReason::UnknownInput)?;
            feed(&mut h, &tool_digest);
        }
        feed(&mut h, &self.pin.id);
        feed(&mut h, &self.pin.expected_sha512.to_ascii_lowercase());
        let mut exts: Vec<String> = self
            .pin
            .extensions
            .iter()
            .map(|e| e.to_ascii_lowercase())
            .collect();
        exts.sort();
        h.update((exts.len() as u64).to_be_bytes());
        for ext in &exts {
            feed(&mut h, ext);
        }
        h.update([u8::from(self.runtime.is_some())]);
        if let Some(ref rt) = effective_rt {
            h.update([1u8]);
            feed(&mut h, rt);
            let tool_fp = crate::cache::probe_tool_fingerprint_checked(rt, &["--version"], None)?;
            feed(&mut h, &tool_fp);
        } else {
            h.update([0u8]);
        }
        h.update((effective_args.len() as u64).to_be_bytes());
        for arg in &effective_args {
            feed(&mut h, arg);
        }
        Ok(Some(hex::encode(h.finalize())))
    }
}

/// Exercise a single-declaration fixture under the mandatory sandbox.
pub fn conformance(entry: &Path, fixture: Option<&Path>) -> Result<(), String> {
    let mut adapter = ExternalPluginAdapter::new(
        ExternalLanguagePluginPin {
            id: "probe".into(),
            extensions: vec![".probe".into()],
            entry_path: entry.display().to_string(),
            expected_sha512: crate::sha512_hex(&fs::read(entry).map_err(|e| e.to_string())?),
        },
        SandboxPolicy::default(),
    )?;
    let (reply, telemetry) = adapter.invoke_rpc("plugin/capabilities", &json!({}), None)?;
    let caps: ExternalPluginCapabilities =
        serde_json::from_value(reply.clone()).map_err(|e| e.to_string())?;
    if caps.resource.is_some() {
        adapter.pin.id.clone_from(&caps.id);
        adapter.pin.extensions.clone_from(&caps.extensions);
        return resource::conformance(adapter, fixture, &reply);
    }
    if caps.test_runner.is_some() {
        adapter.pin.id.clone_from(&caps.id);
        adapter.pin.extensions.clone_from(&caps.extensions);
        return crate::test_runner::conformance_external_test_runner(adapter, fixture);
    }
    if !caps.span_indexed || !telemetry.violations.is_empty() {
        return Err("Expected sandboxed span indexing".into());
    }
    adapter.pin.id = caps.id;
    adapter.pin.extensions = caps.extensions;
    let caps = adapter.capabilities()?;
    let ext = caps.extensions.first().ok_or("Missing file extension")?;
    let source = if let Some(path) = fixture {
        fs::read_to_string(path).map_err(|e| e.to_string())?
    } else {
        reply["fixture"]
            .as_str()
            .ok_or("Provide --fixture with a single declaration")?
            .to_string()
    };
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let path = crate::files::write_output_file(dir.path(), &format!("example{ext}"), &source)?;
    let mut graph = adapter
        .ingest_files(dir.path(), std::slice::from_ref(&path))?
        .graph;
    if adapter.ingest_files(dir.path(), &[path])?.graph != graph {
        return Err("Nondeterministic language identities or interpretation".into());
    }
    let node = graph.nodes.values().next().ok_or("No declaration")?.clone();
    if graph.nodes.len() != 1
        || !node.is_span_indexed()
        || node.name.is_empty()
        || adapter
            .project(&graph)?
            .first()
            .is_none_or(|m| m.code != source)
    {
        return Err("Lossless projection failed".into());
    }
    let request = LanguageBindRequest {
        module: node.module.as_str().to_owned(),
        code: source,
        target_node_id: None,
        behavior_tags: vec![],
    };
    let bound = adapter.bind_edit(&SemanticGraph::default(), &request)?;
    if !matches!(bound.ops.as_slice(),[GraphOp::AddNode{node:n}] if n.name==node.name && n.body==node.body && n.symbol_spans==node.symbol_spans)
    {
        return Err("Bind/parse mismatch".into());
    }
    graph.apply_op(&GraphOp::RenameSymbol {
        node_id: node.id,
        new_name: "ketRenamed".into(),
    })?;
    if !adapter
        .project(&graph)?
        .iter()
        .any(|m| m.code.contains("ketRenamed"))
    {
        return Err("Span rename failed".into());
    }
    println!("{} {} passed", caps.id, caps.protocol);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_minimal_bind_subgraph, extract_code_identifiers, plan_staged_parse_chunks,
        prepare_bind_graph, session,
    };
    use crate::registry::LanguageBindRequest;
    use ket_core::{
        ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeKind,
        SemanticGraph, SemanticNode, SharedStr, OPAQUE_SCOPE_LANGUAGE, OPAQUE_SCOPE_MODULE,
        SECRET_ENVELOPE_ALGORITHM,
    };
    use serde_json::json;
    use std::borrow::Cow;

    fn make_test_node(id: &str, module: &str, name: &str, lang: &str) -> SemanticNode {
        SemanticNode {
            id: id.to_owned(),
            module: SharedStr::new(module),
            kind: NodeKind::Function,
            name: name.to_owned(),
            language: SharedStr::new(lang),
            file_path: Some(SharedStr::from(format!("{module}.{lang}"))),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("fn {name}()"),
                behavior_tags: Vec::new(),
                signature_spans: Vec::new(),
            },
            body: format!("export function {name}() {{ return 1; }}"),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn make_opaque_test_node(id: &str, module: &str, name: &str, lang: &str) -> SemanticNode {
        let envelope = EncryptedEnvValue {
            version: 1,
            algorithm: SECRET_ENVELOPE_ALGORITHM.to_owned(),
            workspace_id: "ws-test".to_owned(),
            node_id: id.to_owned(),
            patch_id: "p_1_alice".to_owned(),
            scope_id: "scope-vault-alpha".to_owned(),
            dek_epoch: 1,
            contract_hash: "TOP_SECRET_CONTRACT_HASH".to_owned(),
            author: "alice".to_owned(),
            nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext_b64: "TOP_SECRET_CIPHERTEXT".to_owned(),
            envelope_sha512: "deadbeef".repeat(16),
            signature: None,
            updated_at_unix: 1,
        };
        let conf = ConfidentialityEnvelope {
            mode: ConfidentialityMode::OpaqueScope,
            scope_id: "scope-vault-alpha".to_owned(),
            envelope,
        };
        SemanticNode {
            id: id.to_owned(),
            module: SharedStr::new(module),
            kind: NodeKind::Statement,
            name: name.to_owned(),
            language: SharedStr::new(lang),
            file_path: Some(SharedStr::new("TOP_SECRET_PATH.ts")),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: "TOP_SECRET_CONTRACT".to_owned(),
                behavior_tags: vec!["opaque_scope".to_owned()],
                signature_spans: Vec::new(),
            },
            body: "TOP_SECRET_BODY".to_owned(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: Some(Box::new(conf)),
            source_layout: None,
        }
    }

    #[test]
    fn opaque_scope_id_reservation_preserves_confidentiality_and_bounds_payloads() {
        let id0 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 0);
        let id1 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 1);
        let id2 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 2);
        let id3 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 3);
        let id4 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 4);

        let build_fixture = |visible_bulk: usize| -> SemanticGraph {
            let mut nodes = Vec::new();
            for i in 0..visible_bulk {
                nodes.push(make_test_node(
                    &format!("fn_000_bulk_{i:03}"),
                    "m",
                    &format!("bulk_{i:03}"),
                    "ts",
                ));
            }
            nodes.push(make_opaque_test_node(
                &id0,
                OPAQUE_SCOPE_MODULE,
                "TOP_SECRET_NAME_0",
                OPAQUE_SCOPE_LANGUAGE,
            ));
            nodes.push(make_test_node(&id1, "m", "renamed_visible_g", "ts"));
            nodes.push(make_opaque_test_node(
                &id2,
                "TOP_SECRET_MODULE",
                "TOP_SECRET_NAME_2",
                "ts",
            ));
            nodes.push(make_test_node(&id3, "m", "deleted_g", "ts"));
            for i in 0..30 {
                let unrelated_det = SemanticGraph::deterministic_id_candidate(
                    "fn",
                    "m",
                    &format!("unrelated_secret_{i}"),
                    0,
                );
                nodes.push(make_opaque_test_node(
                    &unrelated_det,
                    OPAQUE_SCOPE_MODULE,
                    &format!("TOP_SECRET_UNRELATED_DET_{i}"),
                    OPAQUE_SCOPE_LANGUAGE,
                ));
                nodes.push(make_opaque_test_node(
                    &format!("opaque_{i:024x}"),
                    OPAQUE_SCOPE_MODULE,
                    &format!("TOP_SECRET_UNRELATED_OPQ_{i}"),
                    OPAQUE_SCOPE_LANGUAGE,
                ));
            }
            let mut graph = SemanticGraph::new(nodes);
            assert!(graph.remove_node(&id3));
            graph
        };

        let canaries = [
            "TOP_SECRET_NAME",
            "TOP_SECRET_BODY",
            "TOP_SECRET_CONTRACT",
            "TOP_SECRET_MODULE",
            "TOP_SECRET_PATH",
            "TOP_SECRET_CIPHERTEXT",
            "scope-vault-alpha",
            "opaque_",
            OPAQUE_SCOPE_MODULE,
        ];

        let assert_no_leaks = |payload: &serde_json::Value, ctx: &str| {
            let wire = serde_json::to_string(payload).unwrap();
            for canary in canaries {
                assert!(
                    !wire.contains(canary),
                    "{ctx}: leaked confidential token '{canary}' in payload: {wire}"
                );
            }
        };

        let create_g = LanguageBindRequest {
            module: "m".into(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: "export function g() { return 2; }".into(),
        };
        let create_k = LanguageBindRequest {
            module: "m".into(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: "export function k() { return 3; }".into(),
        };

        for (label, visible_bulk, expect_minimal) in [("full", 5usize, false), ("minimal", 270usize, true)] {
            let graph = build_fixture(visible_bulk);
            assert_eq!(graph.nodes.len() > 256, expect_minimal);

            let (eff_g, is_minimal) = prepare_bind_graph(&graph, "ts", &create_g);
            assert_eq!(is_minimal, expect_minimal, "{label}: mode mismatch");

            let mut init_params = json!({});
            session::populate_bind_graph_params(&mut init_params, "ts", None, &eff_g);
            assert_no_leaks(&init_params, &format!("{label} initial"));

            let sent_nodes: Vec<SemanticNode> =
                serde_json::from_value(init_params["nodes"].clone()).unwrap();
            assert!(sent_nodes.iter().all(|n| !n.is_opaque_scope() && !n.kind.is_secret()));
            if expect_minimal {
                assert!(
                    sent_nodes.len() <= 4,
                    "{label}: expected bounded minimal nodes, got {}",
                    sent_nodes.len()
                );
            } else {
                assert_eq!(
                    sent_nodes.len(),
                    visible_bulk + 1,
                    "{label}: full bind must send only visible nodes"
                );
            }

            let sent_tombstones: Vec<String> =
                serde_json::from_value(init_params["tombstones"].clone()).unwrap();
            let mut expected_tombstones = vec![id0.clone(), id2.clone(), id3.clone()];
            expected_tombstones.sort();
            assert_eq!(
                sent_tombstones, expected_tombstones,
                "{label}: must reserve only colliding opaque IDs plus existing real tombstones"
            );

            let mut worker_mirror = SemanticGraph::new(sent_nodes);
            for tid in &sent_tombstones {
                worker_mirror.mark_tombstone(tid);
            }
            assert_eq!(
                worker_mirror.allocate_deterministic_id("fn", "m", "g"),
                id4,
                "{label}: worker mirror must allocate attempt 4"
            );
            assert_eq!(
                worker_mirror.allocate_deterministic_id("fn", "m", "g"),
                graph.allocate_deterministic_id("fn", "m", "g")
            );

            let (eff_k, _) = prepare_bind_graph(&graph, "ts", &create_k);
            if !expect_minimal {
                assert!(
                    matches!(eff_k, Cow::Borrowed(_)),
                    "full bind without colliding hidden IDs should borrow graph without cloning"
                );
            }
            let mut delta_params = json!({});
            session::populate_bind_graph_params(
                &mut delta_params,
                "ts",
                Some(&eff_g),
                &eff_k,
            );
            assert_no_leaks(&delta_params, &format!("{label} warm delta"));
            assert!(
                delta_params.get("addTombstones").is_none(),
                "{label}: unrelated bind must not add opaque tombstones"
            );
            let removed_tombstones: Vec<String> =
                serde_json::from_value(delta_params["removeTombstones"].clone()).unwrap();
            let mut expected_removed = vec![id0.clone(), id2.clone()];
            expected_removed.sort();
            assert_eq!(
                removed_tombstones, expected_removed,
                "{label}: warm delta must clear transient opaque reservations"
            );

            let target_opaque = LanguageBindRequest {
                module: "m".into(),
                target_node_id: Some(id0.clone()),
                behavior_tags: Vec::new(),
                code: "export function g() { return 9; }".into(),
            };
            let (eff_target_opaque, _) = prepare_bind_graph(&graph, "ts", &target_opaque);
            let mut target_params = json!({});
            session::populate_bind_graph_params(&mut target_params, "ts", None, &eff_target_opaque);
            assert_no_leaks(&target_params, &format!("{label} target opaque"));
            let target_tombstones: Vec<String> =
                serde_json::from_value(target_params["tombstones"].clone()).unwrap();
            assert_eq!(target_tombstones, expected_tombstones);
        }
    }

    #[test]
    fn build_minimal_bind_subgraph_includes_renamed_deterministic_occupants_and_stays_bounded() {
        let mut nodes = Vec::new();
        for i in 0..300 {
            nodes.push(make_test_node(
                &format!("fn_000_bulk_{i:03}"),
                "m",
                &format!("bulk_{i:03}"),
                "ts",
            ));
        }

        let id0 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 0);
        let id1 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 1);
        let id_dollar = SemanticGraph::deterministic_id_candidate("fn", "m", "$g", 0);
        nodes.push(make_test_node(&id0, "m", "h1", "ts"));
        nodes.push(make_test_node(&id1, "other_mod", "h2", "ts"));
        nodes.push(make_test_node(&id_dollar, "m", "h_dollar", "ts"));

        let graph = SemanticGraph::new(nodes);
        assert!(graph.nodes.len() > 256);

        let create_g = LanguageBindRequest {
            module: "m".into(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: "export function g() { return 2; }".into(),
        };
        let sub_g = build_minimal_bind_subgraph(&graph, "ts", &create_g);
        assert!(
            sub_g.nodes.len() <= 4,
            "minimal bind subgraph should remain bounded, got {} nodes",
            sub_g.nodes.len()
        );
        assert!(sub_g.get_node(&id0).is_some());
        assert!(sub_g.get_node(&id1).is_some());
        assert_eq!(
            sub_g.allocate_deterministic_id("fn", "m", "g"),
            graph.allocate_deterministic_id("fn", "m", "g")
        );

        let create_dollar = LanguageBindRequest {
            module: "m".into(),
            target_node_id: None,
            behavior_tags: Vec::new(),
            code: "export function $g() { return 3; }".into(),
        };
        let sub_dollar = build_minimal_bind_subgraph(&graph, "ts", &create_dollar);
        assert!(sub_dollar.get_node(&id_dollar).is_some());
        assert_eq!(
            sub_dollar.allocate_deterministic_id("fn", "m", "$g"),
            graph.allocate_deterministic_id("fn", "m", "$g")
        );

        let edit_existing = LanguageBindRequest {
            module: "m".into(),
            target_node_id: Some("fn_000_bulk_000".into()),
            behavior_tags: Vec::new(),
            code: "export function bulk_000() { return g(); }".into(),
        };
        let sub_edit = build_minimal_bind_subgraph(&graph, "ts", &edit_existing);
        assert!(sub_edit.nodes.len() <= 2);
        assert!(sub_edit.get_node(&id0).is_none());
        assert!(sub_edit.get_node(&id1).is_none());

        let mut tombstoned_chain = graph;
        assert!(tombstoned_chain.remove_node(&id0));
        let sub_tomb = build_minimal_bind_subgraph(&tombstoned_chain, "ts", &create_g);
        assert!(
            sub_tomb.get_node(&id1).is_some(),
            "probing must advance past tombstoned attempt 0 to include live occupant at attempt 1"
        );
        assert_eq!(
            sub_tomb.allocate_deterministic_id("fn", "m", "g"),
            tombstoned_chain.allocate_deterministic_id("fn", "m", "g")
        );

        let rs_idents = extract_code_identifiers("pub fn r#type() -> usize { 1 }", "rs");
        assert!(rs_idents.contains("r#type"));
    }

    #[test]
    fn medium_source_batches_use_typed_pages_within_the_existing_budget() {
        let plan = |sizes: &[u64]| plan_staged_parse_chunks(sizes, 512, 4 * 1024 * 1024);
        assert!(plan(&[256 * 1024; 2]).is_empty());
        assert_eq!(plan(&[256 * 1024, 256 * 1024 + 1]), [(0, 2)]);
        assert_eq!(plan(&[4096; 129]), [(0, 128), (128, 129)]);
        assert_eq!(plan(&[4096; 513]), [(0, 512), (512, 513)]);
        assert_eq!(plan(&[1, 5 * 1024 * 1024, 1]), [(0, 1), (1, 2), (2, 3)]);
    }

    #[test]
    fn plan_staged_parse_chunks_enforces_byte_budget_above_file_count_limit() {
        let small = vec![1_024u64; 100];
        assert!(plan_staged_parse_chunks(&small, 512, 4 * 1024 * 1024).is_empty());

        let mut mixed = vec![1_024u64; 600];
        for sz in &mut mixed[10..20] {
            *sz = 1_500_000;
        }
        mixed[25] = 6 * 1024 * 1024;
        let ranges = plan_staged_parse_chunks(&mixed, 512, 4 * 1024 * 1024);
        assert!(!ranges.is_empty());
        assert_eq!(ranges.first().unwrap().0, 0);
        assert_eq!(ranges.last().unwrap().1, mixed.len());
        for pair in ranges.windows(2) {
            assert_eq!(pair[0].1, pair[1].0);
        }
        for &(start, end) in &ranges {
            let count = end - start;
            let bytes: u64 = mixed[start..end].iter().sum();
            assert!((1..=512).contains(&count), "invalid chunk count {count}");
            if count > 1 {
                assert!(
                    bytes <= 4 * 1024 * 1024,
                    "multi-file chunk exceeded byte cap: {bytes}"
                );
            }
        }
        assert!(ranges.contains(&(25, 26)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_staged_stdio_etxtbsy_guard_recovers_and_never_retries_executed_plugin() {
        use super::run_staged_stdio_with_etxtbsy_guard;
        use crate::sandbox::{write_staged_executable, SandboxPolicy};
        use std::fs::OpenOptions;
        use std::time::{Duration, Instant};

        let scratch = tempfile::tempdir().unwrap();
        let staged = scratch.path().join("ket-lang-probe");
        write_staged_executable(&staged, b"#!/bin/sh\nexit 0\n", 0o700).unwrap();
        let program = staged.to_string_lossy().into_owned();

        let transient_writer = OpenOptions::new().write(true).open(&staged).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            drop(transient_writer);
        });
        let output = run_staged_stdio_with_etxtbsy_guard(
            &program,
            &[],
            scratch.path(),
            &staged,
            true,
            b"",
            &SandboxPolicy::for_timeout(Duration::from_secs(5)),
        )
        .unwrap();
        releaser.join().unwrap();
        assert!(
            output.success,
            "transient staged ETXTBSY should recover cleanly: {} ({})",
            output.status_desc,
            output.stderr
        );

        let persistent_writer = OpenOptions::new().write(true).open(&staged).unwrap();
        let started = Instant::now();
        let blocked = run_staged_stdio_with_etxtbsy_guard(
            &program,
            &[],
            scratch.path(),
            &staged,
            true,
            b"",
            &SandboxPolicy::for_timeout(Duration::from_millis(45)),
        )
        .unwrap();
        assert!(!blocked.success);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "persistent ETXTBSY must respect the policy timeout"
        );
        drop(persistent_writer);

        let marker = scratch.path().join("runs.log");
        let run_once = scratch.path().join("run-once-plugin");
        let script = format!(
            "#!/bin/sh\necho ran >> \"{}\"\necho \"Text file busy\" >&2\nexit 126\n",
            marker.display()
        );
        write_staged_executable(&run_once, script.as_bytes(), 0o700).unwrap();
        let run_once_prog = run_once.to_string_lossy().into_owned();
        let failed = run_staged_stdio_with_etxtbsy_guard(
            &run_once_prog,
            &[],
            scratch.path(),
            &run_once,
            true,
            b"",
            &SandboxPolicy::for_timeout(Duration::from_secs(5)),
        )
        .unwrap();
        assert!(!failed.success);
        assert_eq!(failed.exit_code, Some(126));
        let run_count = std::fs::read_to_string(&marker)
            .unwrap()
            .lines()
            .count();
        assert_eq!(
            run_count, 1,
            "a plugin that already started executing must never be retried"
        );
    }
}
