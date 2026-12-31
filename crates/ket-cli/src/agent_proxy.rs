mod dispatch;

use crate::{daily, parse_profile, KetWorkspaceServer};
use dispatch::{
    run_dispatch_loop, DispatchConfig, OutboundHub, ProxyTransport, DEFAULT_MAX_CONCURRENT_READS,
    DEFAULT_MAX_OUTBOUND_BYTES, DEFAULT_MAX_OUTBOUND_MESSAGES, DEFAULT_MAX_QUEUED_REQUESTS,
    DEFAULT_MAX_REQUEST_BYTES, DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_SLOW_CLIENT_TIMEOUT_MS,
    DEFAULT_TEARDOWN_GRACE_MS,
};
use ket_agent::{
    fetch_ca_public_key, AgentClient, AgentSigner, CertRenewalConfig, CertRenewer,
    CommandCertRenewer, DelegatedCaRenewer, HostedCaRenewer, OidcTokenSource,
};
use ket_core::PhaseTimings;
use ket_crypto::{canonical_cert_payload, ActorKeyPair, ShortLivedCert, SignedCrl};
use ket_daemon::server::{DaemonClient, ForegroundMcpSession};
use ket_daemon::service_ipc::{CanonicalStoreIdentity, ServiceModePolicy};
use ket_daemon::user_service::{
    resolve_local_store_identity, CallerSigner, UserServiceClient,
};
use ket_daemon::SystemClock;
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Execution backend selected for foreground stdio MCP sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum McpBackend {
    Embedded,
    Auto,
    Service,
}

fn parse_backend(raw: &str) -> Result<McpBackend, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "embedded" | "foreground" | "standalone" => Ok(McpBackend::Embedded),
        "auto" => Ok(McpBackend::Auto),
        "service" | "daemon" => Ok(McpBackend::Service),
        other => Err(format!(
            "Invalid --backend '{other}': expected embedded, auto, or service"
        )),
    }
}

fn resolve_backend(
    explicit: Option<&str>,
    default: McpBackend,
    repo_root: Option<&Path>,
) -> Result<(McpBackend, ServiceModePolicy), String> {
    let policy = crate::service::effective_service_mode(repo_root, None)?;
    if let Some(raw) = explicit {
        return Ok((parse_backend(raw)?, policy));
    }
    if policy == ServiceModePolicy::Enabled {
        return Ok((McpBackend::Service, policy));
    }
    if let Ok(env_val) = std::env::var("KET_SERVICE_MODE") {
        if !env_val.trim().is_empty() {
            return Ok((parse_backend(&env_val)?, policy));
        }
    }
    Ok((default, policy))
}

#[derive(clap::Args)]
pub(super) struct Options {
    #[arg(long)]
    goal: Option<String>,
    /// Explicit loopback daemon origin. Omit to run foreground stdio or delegate to an active daemon.
    #[arg(long)]
    daemon: Option<String>,
    /// Backend selection: `embedded` (in-process stdio only), `auto` (use active daemon if already running, else embedded), or `service` (require active daemon)
    #[arg(long, value_parser = ["embedded", "foreground", "standalone", "auto", "service", "daemon"])]
    backend: Option<String>,
    /// Workspace source directory for embedded foreground execution (defaults to current workspace)
    #[arg(long)]
    src: Option<PathBuf>,
    /// Optional separate `.ket` store directory for embedded foreground execution
    #[arg(long)]
    store: Option<PathBuf>,
    /// MCP tool profile for embedded foreground execution (`agent` or `full`)
    #[arg(long, value_parser = ["agent", "full"])]
    profile: Option<String>,
    /// Optional total evictable workspace cache byte budget for embedded foreground execution (e.g. `16MiB`)
    #[arg(long)]
    cache_budget_bytes: Option<String>,
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    /// Optional local or orchestrator command invoked to renew expiring certificates
    #[arg(long)]
    renew_cmd: Option<String>,
    /// Optional hosted ket-server CA base URL for /v1/ca/issue or /v1/ca/delegate
    #[arg(long)]
    ca_url: Option<String>,
    /// Hosted CA organization ID for /v1/ca/issue (inferred from cert allowedRepos when omitted)
    #[arg(long)]
    ca_org: Option<String>,
    /// Hosted CA repository name for /v1/ca/issue (inferred from cert allowedRepos when omitted)
    #[arg(long)]
    ca_repo: Option<String>,
    /// Register renewed sub-delegated certificates minted by --renew-cmd via POST /v1/ca/delegate
    #[arg(long)]
    ca_delegate: bool,
    /// Path to a file containing a fresh OIDC/workload-identity JWT for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_file: Option<PathBuf>,
    /// Environment variable holding a fresh OIDC/workload-identity JWT for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_env: Option<String>,
    /// Command that prints a fresh OIDC/workload-identity JWT to stdout for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_cmd: Option<String>,
    /// Pinned CA ML-DSA-87 public key JSON file used to verify renewed certificates locally
    #[arg(long)]
    ca_pubkey_file: Option<PathBuf>,
    /// Optional signed CRL JSON file loaded at startup for local revocation checks
    #[arg(long)]
    crl_file: Option<PathBuf>,
    /// Optional requested certificate TTL in seconds for hosted CA renewals
    #[arg(long)]
    renew_ttl_secs: Option<u64>,
    /// Fraction of TTL remaining when proactive background renewal begins (default 0.20)
    #[arg(long, default_value_t = 0.20)]
    renew_margin_ratio: f64,
    /// Maximum safety margin in seconds before expiry for proactive renewal (default 300)
    #[arg(long, default_value_t = 300)]
    renew_margin_secs: u64,
    /// Maximum overlapping independent read requests per client (default 4; 1 forces serialized order)
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_READS)]
    max_concurrent_reads: usize,
    /// Force strict serialized request-response dispatch for MCP hosts that do not accept out-of-order replies
    #[arg(long)]
    serialized: bool,
    /// Maximum pending stdio requests buffered before rejecting excess calls with backpressure (-32029)
    #[arg(long, default_value_t = DEFAULT_MAX_QUEUED_REQUESTS)]
    max_queued_requests: usize,
    /// Maximum outbound JSON-RPC frames buffered before applying slow-client backpressure
    #[arg(long, default_value_t = DEFAULT_MAX_OUTBOUND_MESSAGES)]
    max_outbound_messages: usize,
    /// Maximum inbound JSON-RPC request frame size in bytes (default 16 MiB)
    #[arg(long, default_value_t = DEFAULT_MAX_REQUEST_BYTES)]
    max_request_bytes: usize,
    /// Maximum outbound buffered response bytes before applying slow-client backpressure (default 32 MiB)
    #[arg(long, default_value_t = DEFAULT_MAX_OUTBOUND_BYTES)]
    max_outbound_bytes: usize,
    /// Per-request timeout in milliseconds before returning -32001 and cancelling upstream work
    #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS)]
    request_timeout_ms: u64,
    /// Maximum time in milliseconds to wait for a stalled stdout client before closing cleanly
    #[arg(long, default_value_t = DEFAULT_SLOW_CLIENT_TIMEOUT_MS)]
    slow_client_timeout_ms: u64,
}

#[derive(clap::Args)]
pub(super) struct ServeOptions {
    #[arg(default_value = ".")]
    src_dir: PathBuf,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long, value_parser = ["agent", "full"])]
    profile: Option<String>,
    /// Backend selection: `embedded` (default, in-process stdio only), `auto` (delegate to active daemon when signed), or `service` (require active daemon)
    #[arg(long, value_parser = ["embedded", "foreground", "standalone", "auto", "service", "daemon"])]
    backend: Option<String>,
    /// Optional explicit loopback daemon origin for delegated execution
    #[arg(long)]
    daemon: Option<String>,
    /// Optional bound Goal identifier for locally signed edits and resolutions
    #[arg(long)]
    goal: Option<String>,
    /// Optional short-lived ML-DSA-87 certificate for locally signed foreground stdio MCP
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Optional ML-DSA-87 private key matching `--cert` for locally signed foreground stdio MCP
    #[arg(long)]
    key: Option<PathBuf>,
    /// Optional local or orchestrator command invoked to renew expiring certificates
    #[arg(long)]
    renew_cmd: Option<String>,
    /// Optional hosted ket-server CA base URL for /v1/ca/issue or /v1/ca/delegate
    #[arg(long)]
    ca_url: Option<String>,
    /// Hosted CA organization ID for /v1/ca/issue
    #[arg(long)]
    ca_org: Option<String>,
    /// Hosted CA repository name for /v1/ca/issue
    #[arg(long)]
    ca_repo: Option<String>,
    /// Register renewed sub-delegated certificates minted by --renew-cmd via POST /v1/ca/delegate
    #[arg(long)]
    ca_delegate: bool,
    /// Path to a file containing a fresh OIDC/workload-identity JWT for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_file: Option<PathBuf>,
    /// Environment variable holding a fresh OIDC/workload-identity JWT for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_env: Option<String>,
    /// Command that prints a fresh OIDC/workload-identity JWT to stdout for /v1/ca/issue renewal
    #[arg(long)]
    oidc_token_cmd: Option<String>,
    /// Pinned CA ML-DSA-87 public key JSON file used to verify renewed certificates locally
    #[arg(long)]
    ca_pubkey_file: Option<PathBuf>,
    /// Optional signed CRL JSON file loaded at startup for local revocation checks
    #[arg(long)]
    crl_file: Option<PathBuf>,
    /// Optional requested certificate TTL in seconds for hosted CA renewals
    #[arg(long)]
    renew_ttl_secs: Option<u64>,
    /// Fraction of TTL remaining when proactive background renewal begins (default 0.20)
    #[arg(long, default_value_t = 0.20)]
    renew_margin_ratio: f64,
    /// Maximum safety margin in seconds before expiry for proactive renewal (default 300)
    #[arg(long, default_value_t = 300)]
    renew_margin_secs: u64,
    /// Optional total evictable workspace cache byte budget (e.g. `16MiB` or `4194304`)
    #[arg(long)]
    cache_budget_bytes: Option<String>,
    /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
    #[arg(long)]
    unsafe_unsandboxed_witnesses: bool,
    /// Maximum overlapping independent read requests per client (default 4; 1 forces serialized order)
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_READS)]
    max_concurrent_reads: usize,
    /// Force strict serialized request-response dispatch for MCP hosts that do not accept out-of-order replies
    #[arg(long)]
    serialized: bool,
    /// Maximum pending stdio requests buffered before rejecting excess calls with backpressure (-32029)
    #[arg(long, default_value_t = DEFAULT_MAX_QUEUED_REQUESTS)]
    max_queued_requests: usize,
    /// Maximum outbound JSON-RPC frames buffered before applying slow-client backpressure
    #[arg(long, default_value_t = DEFAULT_MAX_OUTBOUND_MESSAGES)]
    max_outbound_messages: usize,
    /// Maximum inbound JSON-RPC request frame size in bytes (default 16 MiB)
    #[arg(long, default_value_t = DEFAULT_MAX_REQUEST_BYTES)]
    max_request_bytes: usize,
    /// Maximum outbound buffered response bytes before applying slow-client backpressure (default 32 MiB)
    #[arg(long, default_value_t = DEFAULT_MAX_OUTBOUND_BYTES)]
    max_outbound_bytes: usize,
    /// Per-request timeout in milliseconds before returning -32001 and cancelling upstream work
    #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS)]
    request_timeout_ms: u64,
    /// Maximum time in milliseconds to wait for a stalled stdout client before closing cleanly
    #[arg(long, default_value_t = DEFAULT_SLOW_CLIENT_TIMEOUT_MS)]
    slow_client_timeout_ms: u64,
}

fn verify_cert_sig(ca_pub: &ActorKeyPair, cert: &ShortLivedCert) -> bool {
    if cert.issuer_id != ca_pub.actor_id {
        return false;
    }
    let Some(sig) = cert.issuer_signature.as_deref() else {
        return false;
    };
    let Ok(payload) = canonical_cert_payload(cert) else {
        return false;
    };
    ca_pub.verify_bytes(&payload, sig)
}

fn discover_workspace_ca_pubkey(cert: &ShortLivedCert, start: &Path) -> Option<ActorKeyPair> {
    let root = super::find_ket_workspace_root(start)?;
    let raw = fs::read(root.join(".ket/config.json")).ok()?;
    let parsed: Value = serde_json::from_slice(&raw).ok()?;
    let b64 = parsed
        .pointer("/trustedCaKeys")
        .and_then(Value::as_object)
        .and_then(|map| map.get(&cert.issuer_id))
        .and_then(Value::as_str)
        .or_else(|| {
            parsed
                .pointer("/publicKeys")
                .and_then(Value::as_object)
                .and_then(|map| map.get(&cert.issuer_id))
                .and_then(Value::as_str)
        })?;
    let candidate = ActorKeyPair {
        actor_id: cert.issuer_id.clone(),
        algorithm: "ML-DSA-87".to_owned(),
        public_key_b64: b64.to_owned(),
        private_key_b64: None,
    };
    if candidate.validate_public().is_err() {
        return None;
    }
    if cert.issuer_cert_id.is_none() && !verify_cert_sig(&candidate, cert) {
        return None;
    }
    Some(candidate)
}

type ConfiguredRenewal = (Arc<dyn CertRenewer>, CertRenewalConfig);

struct RenewalInputs<'a> {
    renew_cmd: Option<&'a str>,
    ca_url: Option<&'a str>,
    ca_org: Option<&'a str>,
    ca_repo: Option<&'a str>,
    ca_delegate: bool,
    oidc_token_file: Option<&'a Path>,
    oidc_token_env: Option<&'a str>,
    oidc_token_cmd: Option<&'a str>,
    ca_pubkey_file: Option<&'a Path>,
    crl_file: Option<&'a Path>,
    renew_ttl_secs: Option<u64>,
    renew_margin_ratio: f64,
    renew_margin_secs: u64,
    workspace_hint: &'a Path,
}

impl RenewalInputs<'_> {
    const fn has_any(&self) -> bool {
        self.renew_cmd.is_some()
            || self.ca_url.is_some()
            || self.ca_org.is_some()
            || self.ca_repo.is_some()
            || self.ca_delegate
            || self.oidc_token_file.is_some()
            || self.oidc_token_env.is_some()
            || self.oidc_token_cmd.is_some()
            || self.ca_pubkey_file.is_some()
            || self.crl_file.is_some()
            || self.renew_ttl_secs.is_some()
    }

    fn build(&self, initial_cert: &ShortLivedCert) -> Result<Option<ConfiguredRenewal>, String> {
        let oidc_sources = usize::from(self.oidc_token_file.is_some())
            + usize::from(self.oidc_token_env.is_some())
            + usize::from(self.oidc_token_cmd.is_some());
        if oidc_sources > 1 {
            return Err(
                "Specify at most one of --oidc-token-file, --oidc-token-env, or --oidc-token-cmd"
                    .into(),
            );
        }
        if oidc_sources > 0 && self.ca_url.is_none() {
            return Err("--oidc-token-* requires --ca-url".into());
        }
        if self.ca_delegate && (self.ca_url.is_none() || self.renew_cmd.is_none()) {
            return Err("--ca-delegate requires both --ca-url and --renew-cmd".into());
        }
        if self.renew_cmd.is_none() && self.ca_url.is_none() {
            return Ok(None);
        }

        if !self.renew_margin_ratio.is_finite()
            || self.renew_margin_ratio <= 0.0
            || self.renew_margin_ratio > 0.90
        {
            return Err("--renew-margin-ratio must be in (0.0, 0.90]".into());
        }
        if self.renew_margin_secs == 0 {
            return Err("--renew-margin-secs must be at least 1".into());
        }

        let mut config = CertRenewalConfig::default().with_margin(
            self.renew_margin_ratio,
            Duration::from_secs(self.renew_margin_secs),
        );

        if let Some(ca_pk_path) = self.ca_pubkey_file {
            let raw = fs::read(ca_pk_path)
                .map_err(|e| format!("Failed to read {}: {e}", ca_pk_path.display()))?;
            let ca_pk: ActorKeyPair = serde_json::from_slice(&raw)
                .map_err(|_| "Invalid --ca-pubkey-file JSON".to_owned())?;
            ca_pk.validate_public()?;
            config = config.with_trusted_ca(&ca_pk);
        } else if let Some(ca_url) = self.ca_url {
            if let Ok(ca_pk) = fetch_ca_public_key(ca_url) {
                if initial_cert.issuer_cert_id.is_some() || verify_cert_sig(&ca_pk, initial_cert) {
                    config = config.with_trusted_ca(&ca_pk);
                }
            }
        } else if let Some(ca_pk) = discover_workspace_ca_pubkey(initial_cert, self.workspace_hint)
        {
            config = config.with_trusted_ca(&ca_pk);
        }

        if let Some(crl_path) = self.crl_file {
            let raw = fs::read(crl_path)
                .map_err(|e| format!("Failed to read {}: {e}", crl_path.display()))?;
            let crl: SignedCrl =
                serde_json::from_slice(&raw).map_err(|_| "Invalid --crl-file JSON".to_owned())?;
            config = config.with_initial_crl(crl);
        }

        let renewer: Arc<dyn CertRenewer> = match (self.renew_cmd, self.ca_url) {
            (Some(cmd), Some(ca_url)) if self.ca_delegate || oidc_sources == 0 => {
                let inner = Arc::new(CommandCertRenewer::from_command_line(cmd)?);
                Arc::new(DelegatedCaRenewer::new(ca_url, inner)?)
            }
            (Some(cmd), None) => Arc::new(CommandCertRenewer::from_command_line(cmd)?),
            (None | Some(_), Some(ca_url)) => {
                let token_source = if let Some(path) = self.oidc_token_file {
                    OidcTokenSource::File(path.to_path_buf())
                } else if let Some(var) = self.oidc_token_env {
                    OidcTokenSource::EnvVar(var.to_owned())
                } else if let Some(cmd) = self.oidc_token_cmd {
                    OidcTokenSource::from_command_line(cmd)?
                } else {
                    OidcTokenSource::EnvVar("KET_OIDC_TOKEN".to_owned())
                };
                Arc::new(
                    HostedCaRenewer::new(ca_url, token_source)?
                        .with_org_repo(
                            self.ca_org.map(str::to_owned),
                            self.ca_repo.map(str::to_owned),
                        )
                        .with_ttl_secs(self.renew_ttl_secs),
                )
            }
            (None, None) => return Ok(None),
        };

        Ok(Some((renewer, config)))
    }
}

fn build_explicit_signer(
    key_path: &Path,
    cert_path: &Path,
    renewal: &RenewalInputs<'_>,
) -> Result<AgentSigner, String> {
    let key: ActorKeyPair =
        serde_json::from_slice(&fs::read(key_path).map_err(|e| e.to_string())?)
            .map_err(|_| "Invalid agent key file")?;
    let cert: ShortLivedCert =
        serde_json::from_slice(&fs::read(cert_path).map_err(|e| e.to_string())?)
            .map_err(|_| "Invalid agent certificate file")?;
    let configured = renewal.build(&cert)?;
    let mut signer = AgentSigner::new(key, cert)?;
    if let Some((renewer, config)) = configured {
        signer = signer.with_cert_renewal(renewer, config);
    }
    Ok(signer)
}

/// In-process foreground stdio transport wrapping [`ForegroundMcpSession`] with optional
/// local [`AgentSigner`] signing, read tracking, and certificate rotation.
struct ForegroundSessionTransport {
    session: Arc<ForegroundMcpSession>,
    signer: Option<Arc<AgentSigner>>,
}

impl ForegroundSessionTransport {
    fn new(session: Arc<ForegroundMcpSession>, signer: Option<AgentSigner>) -> Arc<Self> {
        Arc::new(Self {
            session,
            signer: signer.map(Arc::new),
        })
    }
}

impl ProxyTransport for ForegroundSessionTransport {
    fn request(
        &self,
        request: Value,
        timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok((
                json!({
                    "jsonrpc": "2.0",
                    "id": request["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }),
                PhaseTimings::default(),
            ));
        }
        let Some(ref signer) = self.signer else {
            return self.session.request_with_control(request, timeout, cancelled);
        };
        let mut inner_timings = PhaseTimings::default();
        let session = Arc::clone(&self.session);
        let (resp, mut signer_timings) = signer.forward_with_timings(request, |msg| {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }));
            }
            let (reply, t) = session.request_with_control(msg.clone(), timeout, cancelled)?;
            inner_timings.add_assign(&t);
            Ok(reply)
        })?;
        signer_timings.add_assign(&inner_timings);
        Ok((resp, signer_timings))
    }

    fn send_notification(&self, notification: &Value) -> Result<(), String> {
        self.session.handle_notification(notification);
        Ok(())
    }

    fn current_cert_id(&self) -> String {
        self.signer
            .as_ref()
            .map_or_else(String::new, |s| s.current_cert().cert_id)
    }

    fn needs_renewal_now(&self) -> bool {
        self.signer
            .as_ref()
            .is_some_and(|s| s.needs_renewal_now())
    }

    fn ensure_fresh_cert(&self) -> Result<String, String> {
        match &self.signer {
            Some(signer) => signer.ensure_fresh_cert().map(|c| c.cert_id),
            None => Ok(String::new()),
        }
    }

    fn terminal_renewal_error(&self) -> Option<String> {
        self.signer
            .as_ref()
            .and_then(|s| s.terminal_renewal_error())
            .map(|err| err.format_diagnostic())
    }

    fn clear_cache(&self) {
        if let Some(ref signer) = self.signer {
            signer.clear_cache();
        }
    }

    fn close_session(&self) {
        self.session.close();
    }
}

fn open_foreground_workspace(
    src: &Path,
    store: Option<PathBuf>,
    profile: Option<&str>,
    cache_budget_bytes: Option<&str>,
    unsafe_unsandboxed_witnesses: bool,
) -> Result<KetWorkspaceServer, String> {
    let mut flag_overrides = Vec::new();
    if let Some(p) = profile {
        flag_overrides.push((
            "mcp.profile".to_string(),
            "--profile".to_string(),
            ket_core::ConfigValue::String(p.to_owned()),
        ));
    }
    if let Some(raw_budget) = cache_budget_bytes {
        let bytes = ket_core::parse_byte_size_str(raw_budget).ok_or_else(|| {
            format!("Invalid --cache-budget-bytes value '{raw_budget}'")
        })?;
        flag_overrides.push((
            "cache.totalBudgetBytes".to_string(),
            "--cache-budget-bytes".to_string(),
            ket_core::ConfigValue::U64(bytes),
        ));
    }
    if unsafe_unsandboxed_witnesses {
        flag_overrides.push((
            "sandbox.allowUnsandboxed".to_string(),
            "--unsafe-unsandboxed-witnesses".to_string(),
            ket_core::ConfigValue::Bool(true),
        ));
    }
    let cfg_paths = ket_core::ConfigPaths::discover(Some(store.as_deref().unwrap_or(src)), None, |k| {
        std::env::var(k).ok()
    });
    let resolved_cfg = ket_core::resolve_config_strict(&cfg_paths, &flag_overrides)?;
    let effective_profile = resolved_cfg
        .value("mcp.profile")
        .and_then(ket_core::ConfigValue::as_str)
        .unwrap_or("full");
    let effective_unsandboxed = resolved_cfg
        .value("sandbox.allowUnsandboxed")
        .and_then(ket_core::ConfigValue::as_bool)
        .unwrap_or(false);
    ket_daemon::workspace::use_genesis_worker_process()?;
    ket_daemon::workspace::set_genesis_worker_unsafe_unsandboxed(effective_unsandboxed);
    let mut ws = KetWorkspaceServer::new(src, store, parse_profile(effective_profile))?
        .with_unsafe_unsandboxed_witnesses(effective_unsandboxed);
    ws.set_config_flag_overrides(flag_overrides);
    if let Some(setting) = resolved_cfg.get("cache.totalBudgetBytes") {
        if setting.effective_scope != ket_core::ConfigScope::Default {
            if let Some(bytes) = setting
                .effective_value
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
            {
                ws.set_cache_budgets(
                    ket_core::WorkspaceCacheBudgets::from_total_memory_bytes(bytes),
                );
            }
        }
    }
    Ok(ws)
}

fn resolve_daemon_token(
    explicit_daemon: Option<&str>,
    discovered: Option<&DaemonClient>,
    store_root: &Path,
) -> Result<(String, String), String> {
    let daemon = explicit_daemon
        .or_else(|| discovered.map(DaemonClient::addr))
        .ok_or("Missing daemon address")?;
    let origin = daemon.trim_end_matches('/').trim_end_matches("/mcp");
    let token = if let Some(client) = discovered {
        client
            .token_for(origin)
            .ok_or("Daemon origin mismatch")?
            .to_owned()
    } else if let Ok(token) = std::env::var("KET_DAEMON_TOKEN") {
        token
    } else {
        DaemonClient::discover(store_root)?
            .and_then(|client| client.token_for(origin).map(String::from))
            .ok_or("Set KET_DAEMON_TOKEN or run in the matching daemon workspace")?
    };
    Ok((daemon.to_owned(), token))
}

fn run_delegated_daemon(
    daemon: &str,
    token: &str,
    signer: AgentSigner,
    dispatch_cfg: &DispatchConfig,
) -> Result<(), String> {
    let outbound = OutboundHub::new(
        dispatch_cfg.max_outbound_messages,
        dispatch_cfg.max_outbound_bytes,
    );
    let outbound_for_sse = Arc::clone(&outbound);
    let client = Arc::new(
        AgentClient::new(daemon, token, signer, move |message| {
            outbound_for_sse.send_notification(&message);
        })?
        .with_request_timeout(dispatch_cfg.request_timeout),
    );
    run_dispatch_loop(
        || io::stdin().lock(),
        io::stdout(),
        &client,
        &outbound,
        dispatch_cfg,
    )
}

/// Authenticated per-user service transport (`#408` / `#410`) preserving strictly client-side
/// [`AgentSigner`] signing and per-request ML-DSA-87 certificate `PoP`.
struct UserServiceMcpTransport {
    client: UserServiceClient,
    store: CanonicalStoreIdentity,
    signer: Arc<AgentSigner>,
    clock: SystemClock,
}

impl UserServiceMcpTransport {
    fn new(
        client: UserServiceClient,
        store: CanonicalStoreIdentity,
        signer: AgentSigner,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            store,
            signer: Arc::new(signer),
            clock: SystemClock::new(),
        })
    }
}

impl ProxyTransport for UserServiceMcpTransport {
    fn request(
        &self,
        request: Value,
        _timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok((
                json!({
                    "jsonrpc": "2.0",
                    "id": request["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }),
                PhaseTimings::default(),
            ));
        }
        let signer = Arc::clone(&self.signer);
        let store = self.store.clone();
        let (resp, timings) = self.signer.forward_with_timings(request, |msg| {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": { "code": -32800, "message": "Request cancelled" }
                }));
            }
            let caller_signer = CallerSigner::agent(
                signer.signing_key().clone(),
                signer.current_cert(),
            )
            .map_err(crate::cli_contract::map_workspace_err)?;
            self.client
                .call_mcp_rpc(&store, &caller_signer, None, msg.clone(), &self.clock)
                .map_err(crate::cli_contract::map_workspace_err)
        })?;
        Ok((resp, timings))
    }

    fn send_notification(&self, _notification: &Value) -> Result<(), String> {
        Ok(())
    }

    fn current_cert_id(&self) -> String {
        self.signer.current_cert().cert_id
    }

    fn needs_renewal_now(&self) -> bool {
        self.signer.needs_renewal_now()
    }

    fn ensure_fresh_cert(&self) -> Result<String, String> {
        self.signer.ensure_fresh_cert().map(|cert| cert.cert_id)
    }

    fn terminal_renewal_error(&self) -> Option<String> {
        self.signer
            .terminal_renewal_error()
            .map(|err| err.format_diagnostic())
    }

    fn clear_cache(&self) {
        self.signer.clear_cache();
    }

    fn close_session(&self) {}
}

fn run_per_user_service_mcp(
    store_root: &Path,
    signer: AgentSigner,
    dispatch_cfg: &DispatchConfig,
) -> Result<(), String> {
    let store = resolve_local_store_identity(store_root)
        .map_err(crate::cli_contract::map_workspace_err)?;
    let caller_signer = CallerSigner::agent(signer.signing_key().clone(), signer.current_cert())
        .map_err(crate::cli_contract::map_workspace_err)?;
    let client = crate::service::connect_service_for_signer(&caller_signer, None)?;
    let outbound = OutboundHub::new(
        dispatch_cfg.max_outbound_messages,
        dispatch_cfg.max_outbound_bytes,
    );
    let transport = UserServiceMcpTransport::new(client, store, signer);
    run_dispatch_loop(
        || io::stdin().lock(),
        io::stdout(),
        &transport,
        &outbound,
        dispatch_cfg,
    )
}

fn run_foreground_stdio(
    ws: KetWorkspaceServer,
    signer: Option<AgentSigner>,
    dispatch_cfg: &DispatchConfig,
) -> Result<(), String> {
    let outbound = OutboundHub::new(
        dispatch_cfg.max_outbound_messages,
        dispatch_cfg.max_outbound_bytes,
    );
    let session = Arc::new(ForegroundMcpSession::new(ws)?);
    let outbound_for_notifs = Arc::clone(&outbound);
    session.set_notification_sink(move |message| {
        outbound_for_notifs.send_notification(&message);
    });
    let transport = ForegroundSessionTransport::new(session, signer);
    run_dispatch_loop(
        || io::stdin().lock(),
        io::stdout(),
        &transport,
        &outbound,
        dispatch_cfg,
    )
}

struct DispatchArgs<'a> {
    serialized: bool,
    max_concurrent_reads: usize,
    max_queued_requests: usize,
    max_outbound_messages: usize,
    max_request_bytes: usize,
    max_outbound_bytes: usize,
    request_timeout_ms: u64,
    slow_client_timeout_ms: u64,
    goal: Option<String>,
    timings_env: &'a str,
}

impl DispatchArgs<'_> {
    fn build(self) -> Result<DispatchConfig, String> {
        let env_serialized = std::env::var("KET_PROXY_SERIALIZED")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
        let effective_reads = if self.serialized || env_serialized {
            1
        } else {
            self.max_concurrent_reads
        };
        let cfg = DispatchConfig {
            max_concurrent_reads: effective_reads,
            max_queued_requests: self.max_queued_requests,
            max_outbound_messages: self.max_outbound_messages,
            max_request_bytes: self.max_request_bytes,
            max_outbound_bytes: self.max_outbound_bytes,
            request_timeout: Duration::from_millis(self.request_timeout_ms),
            slow_client_timeout: Duration::from_millis(self.slow_client_timeout_ms),
            teardown_grace: Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS),
            goal: self.goal,
            timings_log: std::env::var_os(self.timings_env).map(PathBuf::from),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

impl Options {
    fn resolve_workspace_paths(&self) -> Result<(PathBuf, Option<PathBuf>, PathBuf), String> {
        let (src, store, _, _) =
            daily::resolve_workspace_context(self.src.clone(), self.store.clone())?;
        let root = store.clone().unwrap_or_else(|| src.clone());
        Ok((src, store, root))
    }

    pub(super) fn run(self) -> Result<(), String> {
        let dispatch_cfg = DispatchArgs {
            serialized: self.serialized,
            max_concurrent_reads: self.max_concurrent_reads,
            max_queued_requests: self.max_queued_requests,
            max_outbound_messages: self.max_outbound_messages,
            max_request_bytes: self.max_request_bytes,
            max_outbound_bytes: self.max_outbound_bytes,
            request_timeout_ms: self.request_timeout_ms,
            slow_client_timeout_ms: self.slow_client_timeout_ms,
            goal: self.goal.clone(),
            timings_env: "KET_BENCH_PROXY_TIMINGS_LOG",
        }
        .build()?;
        let (backend, service_policy) = resolve_backend(
            self.backend.as_deref(),
            McpBackend::Auto,
            self.store.as_deref().or(self.src.as_deref()),
        )?;
        if self.daemon.is_some() && backend == McpBackend::Embedded {
            return Err("--daemon cannot be combined with --backend embedded".into());
        }
        if service_policy == ServiceModePolicy::Enabled && self.daemon.is_some() {
            return Err(crate::cli_contract::map_workspace_err(
                ket_daemon::WorkspaceError::conflict(
                    "`--daemon` cannot be used with `ket agent-proxy` while per-user service mode is enabled",
                )
                .with_next_step("Omit `--daemon` to route through the per-user service, or run `ket service disable` first."),
            ));
        }
        if service_policy == ServiceModePolicy::Enabled && backend != McpBackend::Service {
            return Err(crate::cli_contract::map_workspace_err(
                ket_daemon::WorkspaceError::service_unavailable(
                    "Per-user service mode is enabled; refusing embedded/auto fallback for `ket agent-proxy`",
                )
                .with_next_step("Use `--backend service` or run `ket service disable` to restore standalone mode."),
            ));
        }

        let workspace_hint = self.src.as_deref().unwrap_or_else(|| Path::new("."));
        let renewal = RenewalInputs {
            renew_cmd: self.renew_cmd.as_deref(),
            ca_url: self.ca_url.as_deref(),
            ca_org: self.ca_org.as_deref(),
            ca_repo: self.ca_repo.as_deref(),
            ca_delegate: self.ca_delegate,
            oidc_token_file: self.oidc_token_file.as_deref(),
            oidc_token_env: self.oidc_token_env.as_deref(),
            oidc_token_cmd: self.oidc_token_cmd.as_deref(),
            ca_pubkey_file: self.ca_pubkey_file.as_deref(),
            crl_file: self.crl_file.as_deref(),
            renew_ttl_secs: self.renew_ttl_secs,
            renew_margin_ratio: self.renew_margin_ratio,
            renew_margin_secs: self.renew_margin_secs,
            workspace_hint,
        };
        let signer = match (&self.key, &self.cert) {
            (None, None) if self.daemon.is_none() && !renewal.has_any() => {
                crate::onboarding::agent_signer(self.renew_margin_ratio, self.renew_margin_secs)?
            }
            (Some(key), Some(cert)) => build_explicit_signer(key, cert, &renewal)?,
            _ => return Err("Specify both --cert and --key or use the workspace login".into()),
        };

        if let Some(ref explicit_daemon) = self.daemon {
            let store_root = self
                .store
                .as_deref()
                .or(self.src.as_deref())
                .unwrap_or_else(|| Path::new("."));
            let (daemon_url, token) =
                resolve_daemon_token(Some(explicit_daemon), None, store_root)?;
            return run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg);
        }

        let (src, store, root) = self.resolve_workspace_paths()?;
        match backend {
            McpBackend::Embedded => {
                let ws = open_foreground_workspace(
                    &src,
                    store,
                    self.profile.as_deref(),
                    self.cache_budget_bytes.as_deref(),
                    self.unsafe_unsandboxed_witnesses,
                )?;
                run_foreground_stdio(ws, Some(signer), &dispatch_cfg)
            }
            McpBackend::Auto => {
                if let Some(active) = crate::daemon::active_owner(&root)? {
                    let (daemon_url, token) = resolve_daemon_token(None, Some(&active), &root)?;
                    return run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg);
                }
                let ws = open_foreground_workspace(
                    &src,
                    store,
                    self.profile.as_deref(),
                    self.cache_budget_bytes.as_deref(),
                    self.unsafe_unsandboxed_witnesses,
                )?;
                run_foreground_stdio(ws, Some(signer), &dispatch_cfg)
            }
            McpBackend::Service => {
                if service_policy == ServiceModePolicy::Enabled {
                    return run_per_user_service_mcp(&root, signer, &dispatch_cfg);
                }
                let active = crate::daemon::active_owner(&root)?.ok_or_else(|| {
                    "No active workspace daemon/service found for --backend service. Start one explicitly with `ket service enable` or `ket daemon start`, or use `--backend embedded` / `--backend auto`."
                        .to_owned()
                })?;
                let (daemon_url, token) = resolve_daemon_token(None, Some(&active), &root)?;
                run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg)
            }
        }
    }
}

impl ServeOptions {
    pub(super) fn run(self) -> Result<(), String> {
        ket_core::startup_profile_mark_epoch();
        let dispatch_cfg = DispatchArgs {
            serialized: self.serialized,
            max_concurrent_reads: self.max_concurrent_reads,
            max_queued_requests: self.max_queued_requests,
            max_outbound_messages: self.max_outbound_messages,
            max_request_bytes: self.max_request_bytes,
            max_outbound_bytes: self.max_outbound_bytes,
            request_timeout_ms: self.request_timeout_ms,
            slow_client_timeout_ms: self.slow_client_timeout_ms,
            goal: self.goal.clone(),
            timings_env: "KET_BENCH_STDIO_TIMINGS_LOG",
        }
        .build()?;
        let store_root = self
            .store
            .clone()
            .unwrap_or_else(|| self.src_dir.clone());
        let (backend, service_policy) = resolve_backend(
            self.backend.as_deref(),
            McpBackend::Embedded,
            Some(&store_root),
        )?;
        if self.daemon.is_some() && backend == McpBackend::Embedded {
            return Err("--daemon cannot be combined with --backend embedded".into());
        }
        if service_policy == ServiceModePolicy::Enabled && self.daemon.is_some() {
            return Err(crate::cli_contract::map_workspace_err(
                ket_daemon::WorkspaceError::conflict(
                    "`--daemon` cannot be used with `ket serve` while per-user service mode is enabled",
                )
                .with_next_step("Omit `--daemon` to route through the per-user service, or run `ket service disable` first."),
            ));
        }
        if service_policy == ServiceModePolicy::Enabled && backend != McpBackend::Service {
            return Err(crate::cli_contract::map_workspace_err(
                ket_daemon::WorkspaceError::service_unavailable(
                    "Per-user service mode is enabled; refusing embedded/auto fallback for `ket serve`",
                )
                .with_next_step("Pass `--cert` and `--key` with `--backend service`, or run `ket service disable` to restore standalone mode."),
            ));
        }

        let renewal = RenewalInputs {
            renew_cmd: self.renew_cmd.as_deref(),
            ca_url: self.ca_url.as_deref(),
            ca_org: self.ca_org.as_deref(),
            ca_repo: self.ca_repo.as_deref(),
            ca_delegate: self.ca_delegate,
            oidc_token_file: self.oidc_token_file.as_deref(),
            oidc_token_env: self.oidc_token_env.as_deref(),
            oidc_token_cmd: self.oidc_token_cmd.as_deref(),
            ca_pubkey_file: self.ca_pubkey_file.as_deref(),
            crl_file: self.crl_file.as_deref(),
            renew_ttl_secs: self.renew_ttl_secs,
            renew_margin_ratio: self.renew_margin_ratio,
            renew_margin_secs: self.renew_margin_secs,
            workspace_hint: &self.src_dir,
        };
        let signer = match (&self.key, &self.cert) {
            (Some(key), Some(cert)) => Some(build_explicit_signer(key, cert, &renewal)?),
            (None, None) => {
                if renewal.has_any() {
                    return Err("Certificate renewal flags require --cert and --key".into());
                }
                None
            }
            _ => return Err("Specify both --cert and --key for locally signed foreground MCP".into()),
        };

        if let Some(ref explicit_daemon) = self.daemon {
            let signer = signer.ok_or_else(|| {
                "Delegating `ket serve --daemon` to an HTTP daemon requires --cert and --key (or use `ket serve` without `--daemon` for direct foreground stdio)."
                    .to_owned()
            })?;
            let (daemon_url, token) =
                resolve_daemon_token(Some(explicit_daemon), None, &store_root)?;
            return run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg);
        }

        match backend {
            McpBackend::Embedded => {
                let ws = open_foreground_workspace(
                    &self.src_dir,
                    self.store,
                    self.profile.as_deref(),
                    self.cache_budget_bytes.as_deref(),
                    self.unsafe_unsandboxed_witnesses,
                )?;
                run_foreground_stdio(ws, signer, &dispatch_cfg)
            }
            McpBackend::Auto => {
                if let Some(active) = crate::daemon::active_owner(&store_root)? {
                    if let Some(signer) = signer {
                        let (daemon_url, token) =
                            resolve_daemon_token(None, Some(&active), &store_root)?;
                        return run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg);
                    }
                }
                let ws = open_foreground_workspace(
                    &self.src_dir,
                    self.store,
                    self.profile.as_deref(),
                    self.cache_budget_bytes.as_deref(),
                    self.unsafe_unsandboxed_witnesses,
                )?;
                run_foreground_stdio(ws, signer, &dispatch_cfg)
            }
            McpBackend::Service => {
                let signer = signer.ok_or_else(|| {
                    "Delegating `ket serve --backend service` requires --cert and --key; use `--backend embedded` for direct unsigned foreground stdio."
                        .to_owned()
                })?;
                if service_policy == ServiceModePolicy::Enabled {
                    return run_per_user_service_mcp(&store_root, signer, &dispatch_cfg);
                }
                let active = crate::daemon::active_owner(&store_root)?.ok_or_else(|| {
                    "No active workspace daemon/service found for --backend service. Start one explicitly with `ket service enable` or `ket daemon start`, or use `--backend embedded` / `--backend auto`."
                        .to_owned()
                })?;
                let (daemon_url, token) = resolve_daemon_token(None, Some(&active), &store_root)?;
                run_delegated_daemon(&daemon_url, &token, signer, &dispatch_cfg)
            }
        }
    }
}
