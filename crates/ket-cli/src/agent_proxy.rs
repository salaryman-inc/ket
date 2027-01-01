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
use ket_daemon::service_ipc::{
    CanonicalStoreIdentity, ResumeSubscriptionResponse, ServiceModePolicy,
    DEFAULT_RESUME_WAIT_TIMEOUT_MS,
};
use ket_daemon::user_service::{
    resolve_local_store_identity, CallerSigner, SubscriberCancelSignal, UserServiceClient,
};
use ket_daemon::server::LifecycleClock;
use ket_daemon::{SystemClock, WorkspaceErrorCode};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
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

fn is_safe_reconnect_mcp_request(msg: &Value) -> bool {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or_default();
    if matches!(
        method,
        "initialize"
            | "ping"
            | "tools/list"
            | "prompts/list"
            | "prompts/get"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "resources/subscribe"
            | "resources/unsubscribe"
    ) {
        return true;
    }
    if method != "tools/call" {
        return false;
    }
    let args = msg.pointer("/params/arguments").unwrap_or(&Value::Null);
    if args.get("prepareOnly").and_then(Value::as_bool) == Some(true)
        || args.get("reconcileOnly").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let tool = msg
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    matches!(
        tool,
        "ket_status"
            | "ket_explore"
            | "ket_list_nodes"
            | "ket_search"
            | "ket_read"
            | "ket_changes"
            | "ket_diff"
            | "ket_story"
            | "ket_releases"
            | "ket_tracks"
            | "ket_track_show"
            | "ket_metrics"
            | "ket_config"
            | "ket_check"
            | "ket_migration_status"
            | "ket_proposal_inspect"
    )
}

fn decode_uri_component_for_match(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn service_event_matches_uri(uri: &str, event: &Value) -> bool {
    let payload = event.get("payload").unwrap_or(&Value::Null);
    if payload.get("isGlobalReset").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    let event_kind = event
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.starts_with("mcp.") && !s.starts_with("lens.land."))
        .or_else(|| payload.get("eventKind").and_then(Value::as_str))
        .unwrap_or("frontier.advanced");
    if event_kind == "security.excision"
        || event_kind == "security.access_changed"
        || event_kind.starts_with("crl.")
        || event_kind == "stream.reset"
    {
        return true;
    }
    if let Some(node_id) = uri.strip_prefix("ket://node/") {
        if let Some(nodes) = payload.get("affectedNodes").and_then(Value::as_array) {
            if !nodes.is_empty() {
                return nodes.iter().any(|n| n.as_str() == Some(node_id));
            }
        }
        return event_kind.starts_with("frontier.")
            || event_kind.starts_with("symbol.")
            || event_kind.starts_with("dependency.")
            || event_kind.starts_with("superposition");
    }
    if let Some(sym_raw) = uri.strip_prefix("ket://symbol/") {
        let sym = decode_uri_component_for_match(sym_raw);
        if let Some(syms) = payload.get("affectedSymbols").and_then(Value::as_array) {
            if !syms.is_empty() {
                return syms.iter().any(|s| s.as_str() == Some(sym.as_str()));
            }
        }
        if let Some(nodes) = payload.get("affectedNodes").and_then(Value::as_array) {
            if nodes.iter().any(|n| n.as_str() == Some(sym.as_str())) {
                return true;
            }
        }
        if let Some((module, _)) = sym.split_once("::") {
            if let Some(mods) = payload.get("affectedModules").and_then(Value::as_array) {
                if !mods.is_empty() {
                    return mods.iter().any(|m| m.as_str() == Some(module));
                }
            }
        }
        return event_kind.starts_with("frontier.")
            || event_kind.starts_with("symbol.")
            || event_kind.starts_with("dependency.")
            || event_kind.starts_with("superposition");
    }
    if let Some(goal_raw) = uri.strip_prefix("ket://goal/") {
        let goal_id = decode_uri_component_for_match(goal_raw);
        return event.get("goalId").and_then(Value::as_str) == Some(goal_id.as_str())
            || payload.get("goalId").and_then(Value::as_str) == Some(goal_id.as_str())
            || payload
                .get("goalIds")
                .and_then(Value::as_array)
                .is_some_and(|ids| ids.iter().any(|g| g.as_str() == Some(goal_id.as_str())));
    }
    if let Some(track_raw) = uri.strip_prefix("ket://track/") {
        let track = decode_uri_component_for_match(track_raw);
        if let Some(tracks) = payload.get("affectedTracks").and_then(Value::as_array) {
            if !tracks.is_empty() {
                return tracks.iter().any(|t| t.as_str() == Some(track.as_str()));
            }
        }
        if payload.get("baseTrack").and_then(Value::as_str) == Some(track.as_str())
            || payload.get("toTrack").and_then(Value::as_str) == Some(track.as_str())
        {
            return true;
        }
        return event_kind == "tracks"
            || event_kind.starts_with("track.")
            || event_kind.starts_with("proposal.");
    }
    match uri {
        "ket://frontier" => {
            event_kind.starts_with("frontier.") || event_kind.starts_with("symbol.")
        }
        "ket://superpositions" => event_kind.starts_with("superposition"),
        "ket://tracks" => {
            event_kind == "tracks"
                || event_kind.starts_with("track.")
                || event_kind.starts_with("proposal.")
        }
        "ket://goals" => event_kind == "goal.updated" || event_kind.starts_with("frontier."),
        "ket://releases" => event_kind.starts_with("release."),
        "ket://drafts" => {
            event_kind.starts_with("frontier.") || event_kind.starts_with("superposition")
        }
        _ => true,
    }
}

type ServiceConnector =
    Arc<dyn Fn(&CallerSigner) -> Result<UserServiceClient, String> + Send + Sync>;

const SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const SUBSCRIPTION_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(2);
const LEGACY_SUBSCRIPTION_FALLBACK_INTERVAL: Duration = Duration::from_millis(250);

/// Authenticated per-user service transport (`#408` / `#410` / `#411` / `#521`) preserving strictly
/// client-side [`AgentSigner`] signing, per-request ML-DSA-87 certificate `PoP`, authenticated
/// bounded blocking resource notifications over bound cursors, immediate cancellation, timeouts,
/// and safe reconnect.
struct UserServiceMcpTransport {
    client: Mutex<Option<UserServiceClient>>,
    connector: ServiceConnector,
    store: CanonicalStoreIdentity,
    signer: Arc<AgentSigner>,
    subscriptions: Arc<Mutex<BTreeSet<String>>>,
    cancelled_ids: Mutex<HashSet<String>>,
    closed: Arc<AtomicBool>,
    active_wait_cancel: Arc<Mutex<Option<SubscriberCancelSignal>>>,
    watcher_wake: Arc<(Mutex<bool>, Condvar)>,
    watcher_handle: Mutex<Option<JoinHandle<()>>>,
    clock: SystemClock,
}

impl UserServiceMcpTransport {
    fn new(
        client: UserServiceClient,
        store: CanonicalStoreIdentity,
        signer: AgentSigner,
        outbound: Arc<OutboundHub>,
    ) -> Result<Arc<Self>, String> {
        let connector: ServiceConnector =
            Arc::new(|caller| crate::service::connect_service_for_signer(caller, None));
        Self::new_with_connector(client, connector, store, signer, outbound)
    }

    fn new_with_connector(
        client: UserServiceClient,
        connector: ServiceConnector,
        store: CanonicalStoreIdentity,
        signer: AgentSigner,
        outbound: Arc<OutboundHub>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_connector_and_wait_ms(
            client,
            connector,
            store,
            signer,
            outbound,
            DEFAULT_RESUME_WAIT_TIMEOUT_MS,
        )
    }

    fn new_with_connector_and_wait_ms(
        client: UserServiceClient,
        connector: ServiceConnector,
        store: CanonicalStoreIdentity,
        signer: AgentSigner,
        outbound: Arc<OutboundHub>,
        wait_timeout_ms: u64,
    ) -> Result<Arc<Self>, String> {
        let signer = Arc::new(signer);
        let subscriptions = Arc::new(Mutex::new(BTreeSet::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let active_wait_cancel = Arc::new(Mutex::new(None));
        let watcher_wake = Arc::new((Mutex::new(false), Condvar::new()));
        let handle = Self::spawn_subscription_watcher(
            store.clone(),
            Arc::clone(&signer),
            Arc::clone(&connector),
            outbound,
            Arc::clone(&subscriptions),
            Arc::clone(&closed),
            Arc::clone(&active_wait_cancel),
            Arc::clone(&watcher_wake),
            wait_timeout_ms,
        )?;
        Ok(Arc::new(Self {
            client: Mutex::new(Some(client)),
            connector,
            store,
            signer,
            subscriptions,
            cancelled_ids: Mutex::new(HashSet::new()),
            closed,
            active_wait_cancel,
            watcher_wake,
            watcher_handle: Mutex::new(Some(handle)),
            clock: SystemClock::new(),
        }))
    }

    fn cancel_active_subscription_wait(&self) {
        if let Some(cancel) = self
            .active_wait_cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            cancel.cancel();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_subscription_watcher(
        store: CanonicalStoreIdentity,
        signer: Arc<AgentSigner>,
        connector: ServiceConnector,
        outbound: Arc<OutboundHub>,
        subscriptions: Arc<Mutex<BTreeSet<String>>>,
        closed: Arc<AtomicBool>,
        active_wait_cancel: Arc<Mutex<Option<SubscriberCancelSignal>>>,
        watcher_wake: Arc<(Mutex<bool>, Condvar)>,
        wait_timeout_ms: u64,
    ) -> Result<JoinHandle<()>, String> {
        thread::Builder::new()
            .name("ket-svc-mcp-sub".to_owned())
            .spawn(move || {
                let clock = SystemClock::new();
                let mut sub_client: Option<UserServiceClient> = None;
                let mut cursor_token: Option<String> = None;
                let mut retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                let mut retried_cert_renewal = false;
                loop {
                    if closed.load(Ordering::SeqCst) {
                        return;
                    }
                    let has_subs = !subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty();
                    if !has_subs {
                        let (lock, cvar) = &*watcher_wake;
                        let mut guard = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while !*guard
                            && !closed.load(Ordering::SeqCst)
                            && subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_empty()
                        {
                            guard = cvar
                                .wait(guard)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        if *guard || closed.load(Ordering::SeqCst) {
                            return;
                        }
                        retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                        continue;
                    }

                    if signer.needs_renewal_now() {
                        let _ = signer.ensure_fresh_cert();
                    }
                    let active_cert = signer.current_cert();
                    let Ok(caller_signer) = CallerSigner::agent(
                        signer.signing_key().clone(),
                        active_cert.clone(),
                    ) else {
                        return;
                    };

                    if sub_client.is_none() {
                        if let Ok(c) = connector(&caller_signer) {
                            sub_client = Some(c);
                            retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                        } else {
                            Self::wait_poll_interval(&watcher_wake, &closed, retry_backoff);
                            retry_backoff =
                                (retry_backoff.saturating_mul(2)).min(SUBSCRIPTION_RECONNECT_MAX_BACKOFF);
                            continue;
                        }
                    }

                    let Some(ref client) = sub_client else {
                        continue;
                    };
                    let token = match cursor_token.clone() {
                        Some(tok) => tok,
                        None => match client.subscribe(&store, &caller_signer, None, &clock) {
                            Ok(sub) => {
                                cursor_token = Some(sub.cursor_token.clone());
                                retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                                sub.cursor_token
                            }
                            Err(err) if err.code == WorkspaceErrorCode::PermissionDenied => {
                                if !retried_cert_renewal
                                    && signer.needs_renewal_now()
                                    && signer.ensure_fresh_cert().is_ok()
                                {
                                    retried_cert_renewal = true;
                                    continue;
                                }
                                return;
                            }
                            Err(_) => {
                                sub_client = None;
                                Self::wait_poll_interval(&watcher_wake, &closed, retry_backoff);
                                retry_backoff = (retry_backoff.saturating_mul(2))
                                    .min(SUBSCRIPTION_RECONNECT_MAX_BACKOFF);
                                continue;
                            }
                        },
                    };

                    let blocking_supported =
                        wait_timeout_ms > 0 && client.supports_blocking_subscription_delivery();
                    let requested_wait_ms = if blocking_supported {
                        let now_unix = clock.now_unix_secs();
                        let cert_remaining_ms = active_cert
                            .not_after
                            .saturating_sub(now_unix)
                            .saturating_add(1)
                            .saturating_mul(1000);
                        Some(wait_timeout_ms.min(cert_remaining_ms.max(100)))
                    } else {
                        None
                    };

                    let call_cancel = SubscriberCancelSignal::new();
                    {
                        let mut slot = active_wait_cancel
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if closed.load(Ordering::SeqCst)
                            || subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_empty()
                        {
                            call_cancel.cancel();
                        }
                        *slot = Some(call_cancel.clone());
                    }

                    let resume_result = client.resume_subscription_blocking(
                        &store,
                        &caller_signer,
                        token,
                        None,
                        None,
                        None,
                        requested_wait_ms,
                        &clock,
                        Some(&call_cancel),
                    );

                    {
                        let mut slot = active_wait_cancel
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *slot = None;
                    }

                    match resume_result {
                        Ok(ResumeSubscriptionResponse::Replay {
                            events,
                            next_cursor_token,
                            next_cursor,
                            has_more,
                            ..
                        }) => {
                            retried_cert_renewal = false;
                            retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                            cursor_token = Some(next_cursor_token);
                            if !events.is_empty() {
                                let active_subs: BTreeSet<String> = subscriptions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .clone();
                                let mut counts: std::collections::BTreeMap<String, usize> =
                                    std::collections::BTreeMap::new();
                                for ev in &events {
                                    for uri in &active_subs {
                                        if service_event_matches_uri(uri, ev) {
                                            *counts.entry(uri.clone()).or_insert(0) += 1;
                                        }
                                    }
                                }
                                for (uri, count) in counts {
                                    let mut params = json!({
                                        "uri": uri,
                                        "cursorSeq": next_cursor.seq,
                                        "streamEpoch": next_cursor.stream_epoch,
                                    });
                                    if count > 1 {
                                        params["coalescedCount"] = json!(count);
                                    }
                                    outbound.send_notification(&json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/resources/updated",
                                        "params": params,
                                    }));
                                }
                            }
                            if has_more || blocking_supported {
                                continue;
                            }
                        }
                        Ok(ResumeSubscriptionResponse::ResetRequired {
                            reason,
                            fresh_cursor_token,
                            fresh_cursor,
                            ..
                        }) => {
                            retried_cert_renewal = false;
                            retry_backoff = SUBSCRIPTION_RECONNECT_INITIAL_BACKOFF;
                            cursor_token = Some(fresh_cursor_token);
                            let active_subs: BTreeSet<String> = subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone();
                            let reason_str = serde_json::to_value(reason)
                                .ok()
                                .and_then(|v| {
                                    v.get("kind")
                                        .and_then(Value::as_str)
                                        .or_else(|| v.as_str())
                                        .map(str::to_owned)
                                })
                                .unwrap_or_else(|| "reset_required".to_owned());
                            for uri in &active_subs {
                                outbound.send_notification(&json!({
                                    "jsonrpc": "2.0",
                                    "method": "notifications/resources/updated",
                                    "params": {
                                        "uri": uri,
                                        "cursorSeq": fresh_cursor.seq,
                                        "streamEpoch": fresh_cursor.stream_epoch,
                                        "stale": true,
                                        "resetRequired": true,
                                        "reason": reason_str,
                                    }
                                }));
                            }
                            if blocking_supported {
                                continue;
                            }
                        }
                        Err(err) if err.code == WorkspaceErrorCode::PermissionDenied => {
                            if !retried_cert_renewal
                                && signer.needs_renewal_now()
                                && signer.ensure_fresh_cert().is_ok()
                            {
                                retried_cert_renewal = true;
                                continue;
                            }
                            return;
                        }
                        Err(_) => {
                            if closed.load(Ordering::SeqCst) {
                                return;
                            }
                            let still_subscribed = !subscriptions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_empty();
                            if !still_subscribed {
                                continue;
                            }
                            sub_client = None;
                            Self::wait_poll_interval(&watcher_wake, &closed, retry_backoff);
                            retry_backoff = (retry_backoff.saturating_mul(2))
                                .min(SUBSCRIPTION_RECONNECT_MAX_BACKOFF);
                            continue;
                        }
                    }

                    Self::wait_poll_interval(
                        &watcher_wake,
                        &closed,
                        LEGACY_SUBSCRIPTION_FALLBACK_INTERVAL,
                    );
                }
            })
            .map_err(|e| format!("Failed to spawn per-user service MCP subscription watcher: {e}"))
    }

    fn wait_poll_interval(
        wake: &(Mutex<bool>, Condvar),
        closed: &AtomicBool,
        interval: Duration,
    ) {
        let (lock, cvar) = wake;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard || closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = cvar
            .wait_timeout(guard, interval)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }

    fn request_id_cancelled(&self, id: &Value) -> bool {
        let Some(key) = serde_json::to_string(id).ok().filter(|_| id.is_string() || id.is_number()) else {
            return false;
        };
        self.cancelled_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&key)
    }

    fn dispatch_with_safe_reconnect(
        &self,
        caller_signer: &CallerSigner,
        msg: &Value,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let req_id = msg
            .pointer("/params/arguments/operationId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let safe_read = is_safe_reconnect_mcp_request(msg);
        let max_attempts = if safe_read { 2 } else { 1 };
        let mut last_err: Option<ket_daemon::WorkspaceError> = None;

        for _attempt in 0..max_attempts {
            let result = {
                let mut guard = self
                    .client
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some((self.connector)(caller_signer)?);
                }
                let client = guard.as_ref().unwrap();
                client.call_mcp_rpc_with_timeout(
                    &self.store,
                    caller_signer,
                    req_id.clone(),
                    msg.clone(),
                    &self.clock,
                    timeout,
                )
            };
            match result {
                Ok(val) => return Ok(val),
                Err(err)
                    if matches!(
                        err.code,
                        WorkspaceErrorCode::ServiceUnavailable | WorkspaceErrorCode::StaleState
                    ) =>
                {
                    *self
                        .client
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    last_err = Some(err);
                }
                Err(err) => return Err(crate::cli_contract::map_workspace_err(err)),
            }
        }
        Err(crate::cli_contract::map_workspace_err(
            last_err.unwrap_or_else(|| {
                ket_daemon::WorkspaceError::service_unavailable("Per-user service unavailable")
            }),
        ))
    }
}

impl Drop for UserServiceMcpTransport {
    fn drop(&mut self) {
        self.close_session();
    }
}

impl ProxyTransport for UserServiceMcpTransport {
    fn request(
        &self,
        request: Value,
        timeout: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Value, PhaseTimings), String> {
        let req_id = request.get("id").cloned().unwrap_or(Value::Null);
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
            || self.request_id_cancelled(&req_id)
        {
            return Ok((
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32800, "message": "Request cancelled" }
                }),
                PhaseTimings::default(),
            ));
        }
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let sub_uri = if matches!(method.as_str(), "resources/subscribe" | "resources/unsubscribe") {
            request
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .map(str::to_owned)
        } else {
            None
        };
        let signer = Arc::clone(&self.signer);
        let (resp, timings) = self.signer.forward_with_timings(request, |msg| {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
                || self.request_id_cancelled(&msg["id"])
            {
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
            self.dispatch_with_safe_reconnect(&caller_signer, msg, timeout)
        })?;
        if resp.get("error").is_none() {
            if let Some(uri) = sub_uri {
                if method == "resources/subscribe" {
                    self.subscriptions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(uri);
                    let (_, cvar) = &*self.watcher_wake;
                    cvar.notify_all();
                } else if method == "resources/unsubscribe" {
                    let now_empty = {
                        let mut subs = self
                            .subscriptions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        subs.remove(&uri);
                        subs.is_empty()
                    };
                    if now_empty {
                        self.cancel_active_subscription_wait();
                    }
                }
            }
        }
        Ok((resp, timings))
    }

    fn send_notification(&self, notification: &Value) -> Result<(), String> {
        if notification.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
            if let Some(req_id) = notification.pointer("/params/requestId") {
                if req_id.is_string() || req_id.is_number() {
                    if let Ok(key) = serde_json::to_string(req_id) {
                        let mut guard = self
                            .cancelled_ids
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.len() >= 1024 {
                            guard.clear();
                        }
                        guard.insert(key);
                    }
                }
            }
        }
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

    fn close_session(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel_active_subscription_wait();
        {
            let (lock, cvar) = &*self.watcher_wake;
            *lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            cvar.notify_all();
        }
        let watcher = self
            .watcher_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = watcher {
            let _ = handle.join();
        }
    }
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
    let signer = signer.with_expected_workspace_id(&store.workspace_id);
    let transport = UserServiceMcpTransport::new(client, store, signer, Arc::clone(&outbound))?;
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
    let ws_id = ws.workspace_id();
    let signer = signer.map(|s| s.with_expected_workspace_id(ws_id));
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

#[cfg(test)]
mod tests {
    use super::*;
    use ket_crypto::{sign_cert, CapabilityPolicy, CertScope};
    use ket_daemon::server::LifecycleClock;
    use ket_daemon::service_ipc::{
        AgentAccessRequest, AuthenticatedRequestContext, BoundServiceRequest, BoundedWaitPolicy,
        CallerCredential, NegotiationOffer, NonceReplayWindow, ReconcileReceiptRequest,
        ReconciliationOutcome, ResumeSubscriptionRequest, ResumeSubscriptionResponse,
        ServerOperationPolicy, ServiceIpcHandler, ServiceIpcServer, ServiceModePolicy,
        VerifiedCallerAuthority,
    };
    use ket_daemon::user_service::{
        connect_or_select_user_service, UserServiceBackend, UserServiceConfig, UserServiceHandler,
        UserServiceServer,
    };
    use ket_daemon::{WorkspaceError, WorkspaceResult};
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct McpFaultHandler {
        inner: Arc<UserServiceHandler>,
        drop_first_mutating_edit: bool,
        mutating_edit_submits: Arc<AtomicUsize>,
        reconcile_only_calls: Arc<AtomicUsize>,
        resume_subscription_calls: Arc<AtomicUsize>,
        dropped_once: AtomicBool,
    }

    impl McpFaultHandler {
        fn new(inner: Arc<UserServiceHandler>, drop_first_mutating_edit: bool) -> Self {
            Self {
                inner,
                drop_first_mutating_edit,
                mutating_edit_submits: Arc::new(AtomicUsize::new(0)),
                reconcile_only_calls: Arc::new(AtomicUsize::new(0)),
                resume_subscription_calls: Arc::new(AtomicUsize::new(0)),
                dropped_once: AtomicBool::new(false),
            }
        }
    }

    impl ServiceIpcHandler for McpFaultHandler {
        fn resolve_store(
            &self,
            binding: &ket_daemon::service_ipc::StoreRequestBinding,
        ) -> WorkspaceResult<CanonicalStoreIdentity> {
            self.inner.resolve_store(binding)
        }

        fn classify_operation(
            &self,
            store: &CanonicalStoreIdentity,
            request: &BoundServiceRequest<Value>,
        ) -> WorkspaceResult<ServerOperationPolicy> {
            self.inner.classify_operation(store, request)
        }

        fn verify_caller(
            &self,
            store: &CanonicalStoreIdentity,
            credential: &CallerCredential,
            access: &AgentAccessRequest,
            method: &str,
            body: &[u8],
            clock: &dyn LifecycleClock,
            replay_window: &NonceReplayWindow,
        ) -> WorkspaceResult<VerifiedCallerAuthority> {
            self.inner
                .verify_caller(store, credential, access, method, body, clock, replay_window)
        }

        fn handle_request(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &BoundServiceRequest<Value>,
        ) -> WorkspaceResult<Value> {
            let args = request.payload.pointer("/params/arguments");
            let is_reconcile_only = args
                .and_then(|a| a.get("reconcileOnly"))
                .and_then(Value::as_bool)
                == Some(true);
            let is_mutating_edit = ctx.operation_policy.mutates_state
                && request.payload.pointer("/params/name").and_then(Value::as_str)
                    == Some("ket_edit");
            if is_reconcile_only {
                self.reconcile_only_calls.fetch_add(1, Ordering::SeqCst);
            } else if is_mutating_edit {
                self.mutating_edit_submits.fetch_add(1, Ordering::SeqCst);
            }
            let resp = self.inner.handle_request(ctx, request)?;
            if is_mutating_edit
                && self.drop_first_mutating_edit
                && !self.dropped_once.swap(true, Ordering::SeqCst)
            {
                return Err(WorkspaceError::service_unavailable(
                    "Simulated mid-write transport drop after ket_edit commit",
                ));
            }
            Ok(resp)
        }

        fn reconcile_receipt(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ReconcileReceiptRequest,
        ) -> WorkspaceResult<ReconciliationOutcome> {
            self.inner.reconcile_receipt(ctx, request)
        }

        fn resume_subscription(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ResumeSubscriptionRequest,
            cursor_mac_key: &[u8; 32],
        ) -> WorkspaceResult<ResumeSubscriptionResponse> {
            self.resume_subscription_calls
                .fetch_add(1, Ordering::SeqCst);
            self.inner.resume_subscription(ctx, request, cursor_mac_key)
        }
    }

    fn start_mcp_fault_server(
        state_dir: &Path,
        backing_dir: &Path,
        drop_first_mutating_edit: bool,
    ) -> (UserServiceServer, ServiceIpcServer, Arc<McpFaultHandler>) {
        let backing = UserServiceServer::start(UserServiceConfig::new(backing_dir.to_path_buf()))
            .expect("start backing");
        let fault = Arc::new(McpFaultHandler::new(
            Arc::clone(backing.handler()),
            drop_first_mutating_edit,
        ));
        let clock: Arc<dyn LifecycleClock> = Arc::new(SystemClock::new());
        let ipc = ServiceIpcServer::start(
            state_dir,
            0,
            NegotiationOffer::default_v1(),
            clock,
            Arc::clone(&fault) as Arc<dyn ServiceIpcHandler>,
        )
        .expect("start ipc");
        backing.handler().set_cursor_mac_key(*ipc.cursor_mac_key());
        (backing, ipc, fault)
    }

    fn connect_state_dir(state_dir: &Path, actor_id: &str) -> UserServiceClient {
        let clock = SystemClock::new();
        let backend = connect_or_select_user_service(
            state_dir,
            ServiceModePolicy::Enabled,
            "test-mcp",
            actor_id,
            &NegotiationOffer::default_v1(),
            &clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .expect("connect mcp client");
        let UserServiceBackend::Service(client) = backend else {
            panic!("expected service backend");
        };
        *client
    }

    #[test]
    fn interrupted_mcp_edit_does_not_blindly_retry_and_reconciles_across_reconnect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let key_home = dir.path().join("key-home");
        let state_dir = dir.path().join("service-state");
        fs::create_dir_all(&repo).expect("repo dir");
        fs::create_dir_all(&key_home).expect("key home");
        fs::write(repo.join("app.py"), "def greet():\n    return 'hi'\n").expect("write app.py");

        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home.clone()),
        )
        .expect("init repo");
        let ca = ActorKeyPair::generate("test-ca").expect("ca key");
        let agent_key = ActorKeyPair::generate("agent-mcp-rec").expect("agent key");
        ws.add_trusted_ca(&ca.public_only());
        ws.keys
            .register_public_key(&agent_key.actor_id, &agent_key.public_key_b64);
        ws.policies.insert(
            agent_key.actor_id.clone(),
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().expect("persist");
        drop(ws);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs();
        let cert = sign_cert(
            &ca,
            ShortLivedCert {
                cert_id: "cert-mcp-rec-1".to_owned(),
                actor_id: agent_key.actor_id.clone(),
                issuer_id: ca.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: agent_key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_owned()],
                scope: Some(CertScope {
                    allowed_modules: vec!["*".to_owned()],
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_tracks: vec!["*".to_owned()],
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .expect("issue cert");

        let store = resolve_local_store_identity(&repo).expect("store");
        let signer = AgentSigner::new(agent_key.clone(), cert).expect("signer");

        let backing1_dir = dir.path().join("backing-1");
        let backing2_dir = dir.path().join("backing-2");
        let (backing1, ipc1, fault1) =
            start_mcp_fault_server(&state_dir, &backing1_dir, true);
        let epoch1 = ipc1.descriptor().service_epoch;
        let client1 = connect_state_dir(&state_dir, &agent_key.actor_id);

        let backing1_slot = Arc::new(Mutex::new(Some(backing1)));
        let ipc1_slot = Arc::new(Mutex::new(Some(ipc1)));
        let backing2_slot = Arc::new(Mutex::new(None::<UserServiceServer>));
        let ipc2_slot = Arc::new(Mutex::new(None::<ServiceIpcServer>));
        let fault2_slot = Arc::new(Mutex::new(None::<Arc<McpFaultHandler>>));

        let b1_clone = Arc::clone(&backing1_slot);
        let s1_clone = Arc::clone(&ipc1_slot);
        let b2_clone = Arc::clone(&backing2_slot);
        let s2_clone = Arc::clone(&ipc2_slot);
        let f2_clone = Arc::clone(&fault2_slot);
        let state_dir_clone = state_dir;
        let connector: ServiceConnector = Arc::new(move |caller| {
            let s1_opt = s1_clone.lock().unwrap().take();
            if let Some(s1) = s1_opt {
                let _ = s1.stop_intentionally(BoundedWaitPolicy::default());
            }
            let b1_opt = b1_clone.lock().unwrap().take();
            if let Some(b1) = b1_opt {
                let _ = b1.stop_intentionally(BoundedWaitPolicy::default());
            }
            let mut s2_guard = s2_clone.lock().unwrap();
            if s2_guard.is_none() {
                let (b2, s2, f2) =
                    start_mcp_fault_server(&state_dir_clone, &backing2_dir, false);
                assert!(s2.descriptor().service_epoch > epoch1);
                *b2_clone.lock().unwrap() = Some(b2);
                *f2_clone.lock().unwrap() = Some(f2);
                *s2_guard = Some(s2);
            }
            Ok(connect_state_dir(&state_dir_clone, caller.actor_id()))
        });

        let outbound = OutboundHub::new(64, 1024 * 1024);
        let transport = UserServiceMcpTransport::new_with_connector(
            client1,
            connector,
            store,
            signer,
            outbound,
        )
        .expect("transport");

        let (init_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
                }),
                None,
                None,
            )
            .expect("initialize");
        assert_eq!(
            init_resp.pointer("/result/capabilities/experimental/ketReconcile"),
            Some(&json!(true))
        );

        let (edit_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_edit",
                        "arguments": {
                            "symbol": "app::greet",
                            "code": "def greet():\n    return 'hello reconciled'\n",
                            "intent": "reconcile test edit",
                            "operationId": "mcp_op_reconcile_1"
                        }
                    }
                }),
                None,
                None,
            )
            .expect("interrupted ket_edit must reconcile via AgentSigner across reconnect");
        let text = edit_resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .expect("tool content");
        let payload: Value = serde_json::from_str(text).expect("parse edit payload");
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["reconciled"], true);

        assert_eq!(
            fault1.mutating_edit_submits.load(Ordering::SeqCst),
            1,
            "initial transport must submit mutating ket_edit at most once (zero blind retry)"
        );
        let f2_guard = fault2_slot.lock().unwrap();
        let f2 = f2_guard.as_ref().expect("reconnected service must be used");
        assert_eq!(
            f2.mutating_edit_submits.load(Ordering::SeqCst),
            0,
            "reconnected transport must NEVER blindly retry mutating ket_edit"
        );
        assert_eq!(
            f2.reconcile_only_calls.load(Ordering::SeqCst),
            1,
            "AgentSigner must reconcile once with reconcileOnly=true after reconnect"
        );
        drop(f2_guard);

        transport.close_session();
        let s2_opt = ipc2_slot.lock().unwrap().take();
        if let Some(s2) = s2_opt {
            let _ = s2.stop_intentionally(BoundedWaitPolicy::default());
        }
        let b2_opt = backing2_slot.lock().unwrap().take();
        if let Some(b2) = b2_opt {
            let _ = b2.stop_intentionally(BoundedWaitPolicy::default());
        }
        let ws_after = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home),
        )
        .expect("reopen");
        assert_eq!(
            ws_after.log.entries.len(),
            1,
            "exactly 1 committed patch in workspace audit log"
        );
    }

    struct JsonLineChannelWriter {
        buf: Vec<u8>,
        tx: std::sync::mpsc::Sender<Value>,
    }

    impl io::Write for JsonLineChannelWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                if let Ok(val) = serde_json::from_slice::<Value>(&line) {
                    let _ = self.tx.send(val);
                }
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn mcp_service_subscription_separates_idle_zero_polling_from_active_delivery_cancel_and_restart()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let key_home = dir.path().join("key-home");
        let state_dir = dir.path().join("service-state");
        fs::create_dir_all(&repo).expect("repo dir");
        fs::create_dir_all(&key_home).expect("key home");
        fs::write(repo.join("app.py"), "def greet():\n    return 'hi'\n").expect("write app.py");

        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            ket_daemon::McpProfile::Full,
            Some(key_home),
        )
        .expect("init repo");
        let ca = ActorKeyPair::generate("test-ca-sub").expect("ca key");
        let agent_key = ActorKeyPair::generate("agent-mcp-sub").expect("agent key");
        ws.add_trusted_ca(&ca.public_only());
        ws.keys
            .register_public_key(&agent_key.actor_id, &agent_key.public_key_b64);
        ws.policies.insert(
            agent_key.actor_id.clone(),
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["*".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().expect("persist");
        drop(ws);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs();
        let cert = sign_cert(
            &ca,
            ShortLivedCert {
                cert_id: "cert-mcp-sub-1".to_owned(),
                actor_id: agent_key.actor_id.clone(),
                issuer_id: ca.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: agent_key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_owned()],
                scope: Some(CertScope {
                    allowed_modules: vec!["*".to_owned()],
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_tracks: vec!["*".to_owned()],
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .expect("issue cert");

        let store = resolve_local_store_identity(&repo).expect("store");
        let signer = AgentSigner::new(agent_key.clone(), cert).expect("signer");

        let backing1_dir = dir.path().join("backing-sub-1");
        let backing2_dir = dir.path().join("backing-sub-2");
        let (backing1, ipc1, fault1) = start_mcp_fault_server(&state_dir, &backing1_dir, false);
        let epoch1 = ipc1.descriptor().service_epoch;
        let client1 = connect_state_dir(&state_dir, &agent_key.actor_id);

        let state_dir_for_conn = state_dir.clone();
        let connector: ServiceConnector = Arc::new(move |caller| {
            let clock = SystemClock::new();
            let backend = connect_or_select_user_service(
                &state_dir_for_conn,
                ServiceModePolicy::Enabled,
                "test-mcp-sub",
                caller.actor_id(),
                &NegotiationOffer::default_v1(),
                &clock,
                BoundedWaitPolicy {
                    readiness_timeout_ms: 200,
                    ..BoundedWaitPolicy::default()
                },
                false,
            )
            .map_err(|e| e.to_string())?;
            match backend {
                UserServiceBackend::Service(client) => Ok(*client),
                UserServiceBackend::Embedded => Err("expected service backend".to_owned()),
            }
        });

        let outbound = OutboundHub::new(64, 1024 * 1024);
        let (notif_tx, notif_rx) = std::sync::mpsc::channel();
        let writer_handle = outbound
            .spawn_writer(JsonLineChannelWriter {
                buf: Vec::new(),
                tx: notif_tx,
            })
            .expect("spawn outbound writer");

        let transport = UserServiceMcpTransport::new_with_connector_and_wait_ms(
            client1,
            connector,
            store,
            signer,
            Arc::clone(&outbound),
            DEFAULT_RESUME_WAIT_TIMEOUT_MS,
        )
        .expect("transport");

        let (init_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
                }),
                None,
                None,
            )
            .expect("initialize");
        assert!(init_resp.get("error").is_none());

        let (sub_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/subscribe",
                    "params": { "uri": "ket://frontier" }
                }),
                None,
                None,
            )
            .expect("subscribe");
        assert!(sub_resp.get("error").is_none());

        // Phase A (Idle traffic & wakeups, separate from active delivery):
        // Hold subscription completely idle for 1.2s; must send at most 1 blocking resume call
        // (zero 75ms/120ms periodic polling) and emit zero notifications.
        thread::sleep(Duration::from_millis(1_200));
        let idle_resume_calls = fault1.resume_subscription_calls.load(Ordering::SeqCst);
        assert!(
            idle_resume_calls <= 1,
            "idle blocking subscription must not poll periodically (observed {idle_resume_calls} resume calls in 1.2s)"
        );
        assert!(
            notif_rx.try_recv().is_err(),
            "idle subscription must emit zero spurious resource notifications"
        );

        // Phase B (Active delivery, separate from idle):
        // Commit 2 mutations and verify prompt event-driven MCP notifications.
        for (idx, body) in [(1, "hello active 1"), (2, "hello active 2")] {
            let commit_t0 = std::time::Instant::now();
            let (edit_resp, _) = transport
                .request(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 10 + idx,
                        "method": "tools/call",
                        "params": {
                            "name": "ket_edit",
                            "arguments": {
                                "symbol": "app::greet",
                                "code": format!("def greet():\n    return '{body}'\n"),
                                "intent": format!("active delivery {idx}"),
                                "operationId": format!("mcp_op_active_{idx}")
                            }
                        }
                    }),
                    None,
                    None,
                )
                .expect("ket_edit active");
            assert!(edit_resp.get("error").is_none(), "{edit_resp}");
            let notif = notif_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("expected live MCP notification on active commit");
            let latency = commit_t0.elapsed();
            assert_eq!(notif["method"], "notifications/resources/updated");
            assert_eq!(notif["params"]["uri"], "ket://frontier");
            assert!(
                latency < Duration::from_secs(2),
                "active delivery notification latency was too high ({latency:?})"
            );
        }

        // Phase C (Unsubscribe cancels active blocking wait without further traffic):
        let (unsub_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "resources/unsubscribe",
                    "params": { "uri": "ket://frontier" }
                }),
                None,
                None,
            )
            .expect("unsubscribe");
        assert!(unsub_resp.get("error").is_none());
        thread::sleep(Duration::from_millis(150));
        let calls_after_unsub = fault1.resume_subscription_calls.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(350));
        assert_eq!(
            fault1.resume_subscription_calls.load(Ordering::SeqCst),
            calls_after_unsub,
            "unsubscribed session must remain parked with zero resume calls"
        );

        // Phase D (Re-subscribe, restart service cleanly, verify EpochRolledOver & live resume):
        let (resub_resp, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "resources/subscribe",
                    "params": { "uri": "ket://frontier" }
                }),
                None,
                None,
            )
            .expect("resubscribe");
        assert!(resub_resp.get("error").is_none());
        thread::sleep(Duration::from_millis(120));

        let stop_t0 = std::time::Instant::now();
        ipc1.stop_intentionally(BoundedWaitPolicy::default())
            .expect("stop ipc1");
        backing1
            .stop_intentionally(BoundedWaitPolicy::default())
            .expect("stop backing1");
        assert!(
            stop_t0.elapsed() < Duration::from_secs(3),
            "service stop must unblock active MCP watcher promptly"
        );

        let (backing2, ipc2, _fault2) = start_mcp_fault_server(&state_dir, &backing2_dir, false);
        assert!(ipc2.descriptor().service_epoch > epoch1);

        let rollover_notif = notif_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("expected stale EpochRolledOver notification after restart");
        assert_eq!(rollover_notif["method"], "notifications/resources/updated");
        assert_eq!(rollover_notif["params"]["uri"], "ket://frontier");
        assert_eq!(rollover_notif["params"]["stale"], true);
        assert_eq!(rollover_notif["params"]["resetRequired"], true);
        assert_eq!(rollover_notif["params"]["reason"], "epoch_rolled_over");

        // Post-restart live commit delivers promptly over blocking delivery on epoch2.
        let (edit_after, _) = transport
            .request(
                json!({
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {
                        "name": "ket_edit",
                        "arguments": {
                            "symbol": "app::greet",
                            "code": "def greet():\n    return 'hello after restart'\n",
                            "intent": "post-restart active delivery",
                            "operationId": "mcp_op_after_restart_1"
                        }
                    }
                }),
                None,
                None,
            )
            .expect("post-restart edit");
        assert!(edit_after.get("error").is_none(), "{edit_after}");
        let live_after = notif_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("expected live notification after restart");
        assert_eq!(live_after["method"], "notifications/resources/updated");
        assert_eq!(live_after["params"]["uri"], "ket://frontier");
        assert!(live_after["params"].get("stale").is_none());

        // Phase E (Session teardown cancels the active 25s blocking wait promptly):
        let close_t0 = std::time::Instant::now();
        transport.close_session();
        assert!(
            close_t0.elapsed() < Duration::from_secs(2),
            "close_session must cancel active 25s blocking subscription wait promptly"
        );
        outbound.finish();
        let _ = writer_handle.join();
        ipc2.stop_intentionally(BoundedWaitPolicy::default())
            .expect("stop ipc2");
        backing2
            .stop_intentionally(BoundedWaitPolicy::default())
            .expect("stop backing2");
    }
}
