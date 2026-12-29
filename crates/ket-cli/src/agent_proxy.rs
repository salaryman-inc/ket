mod dispatch;

use dispatch::{
    run_dispatch_loop, DispatchConfig, OutboundHub, DEFAULT_MAX_CONCURRENT_READS,
    DEFAULT_MAX_OUTBOUND_BYTES, DEFAULT_MAX_OUTBOUND_MESSAGES, DEFAULT_MAX_QUEUED_REQUESTS,
    DEFAULT_MAX_REQUEST_BYTES, DEFAULT_REQUEST_TIMEOUT_MS, DEFAULT_SLOW_CLIENT_TIMEOUT_MS,
    DEFAULT_TEARDOWN_GRACE_MS,
};
use ket_agent::{
    fetch_ca_public_key, AgentClient, AgentSigner, CertRenewalConfig, CertRenewer,
    CommandCertRenewer, DelegatedCaRenewer, HostedCaRenewer, OidcTokenSource,
};
use ket_crypto::{canonical_cert_payload, ActorKeyPair, ShortLivedCert, SignedCrl};
use ket_daemon::server::DaemonClient;
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(clap::Args)]
pub(super) struct Options {
    #[arg(long)]
    goal: Option<String>,
    /// Explicit loopback origin. Omit to discover or start the workspace daemon.
    #[arg(long)]
    daemon: Option<String>,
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
    /// Maximum overlapping independent read requests per proxy client (default 4; 1 forces serialized order)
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

fn discover_workspace_ca_pubkey(cert: &ShortLivedCert) -> Option<ActorKeyPair> {
    let root = super::find_ket_workspace_root(Path::new("."))?;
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

impl Options {
    fn dispatch_config(&self) -> Result<DispatchConfig, String> {
        let env_serialized = std::env::var("KET_PROXY_SERIALIZED")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
        let max_concurrent_reads = if self.serialized || env_serialized {
            1
        } else {
            self.max_concurrent_reads
        };
        let cfg = DispatchConfig {
            max_concurrent_reads,
            max_queued_requests: self.max_queued_requests,
            max_outbound_messages: self.max_outbound_messages,
            max_request_bytes: self.max_request_bytes,
            max_outbound_bytes: self.max_outbound_bytes,
            request_timeout: Duration::from_millis(self.request_timeout_ms),
            slow_client_timeout: Duration::from_millis(self.slow_client_timeout_ms),
            teardown_grace: Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS),
            goal: self.goal.clone(),
            timings_log: std::env::var_os("KET_BENCH_PROXY_TIMINGS_LOG").map(PathBuf::from),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn build_renewal(
        &self,
        initial_cert: &ShortLivedCert,
    ) -> Result<Option<ConfiguredRenewal>, String> {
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

        if let Some(ref ca_pk_path) = self.ca_pubkey_file {
            let raw = fs::read(ca_pk_path)
                .map_err(|e| format!("Failed to read {}: {e}", ca_pk_path.display()))?;
            let ca_pk: ActorKeyPair = serde_json::from_slice(&raw)
                .map_err(|_| "Invalid --ca-pubkey-file JSON".to_owned())?;
            ca_pk.validate_public()?;
            config = config.with_trusted_ca(&ca_pk);
        } else if let Some(ref ca_url) = self.ca_url {
            if let Ok(ca_pk) = fetch_ca_public_key(ca_url) {
                if initial_cert.issuer_cert_id.is_some() || verify_cert_sig(&ca_pk, initial_cert) {
                    config = config.with_trusted_ca(&ca_pk);
                }
            }
        } else if let Some(ca_pk) = discover_workspace_ca_pubkey(initial_cert) {
            config = config.with_trusted_ca(&ca_pk);
        }

        if let Some(ref crl_path) = self.crl_file {
            let raw = fs::read(crl_path)
                .map_err(|e| format!("Failed to read {}: {e}", crl_path.display()))?;
            let crl: SignedCrl =
                serde_json::from_slice(&raw).map_err(|_| "Invalid --crl-file JSON".to_owned())?;
            config = config.with_initial_crl(crl);
        }

        let renewer: Arc<dyn CertRenewer> = match (&self.renew_cmd, &self.ca_url) {
            (Some(cmd), Some(ca_url)) if self.ca_delegate || oidc_sources == 0 => {
                let inner = Arc::new(CommandCertRenewer::from_command_line(cmd)?);
                Arc::new(DelegatedCaRenewer::new(ca_url, inner)?)
            }
            (Some(cmd), None) => Arc::new(CommandCertRenewer::from_command_line(cmd)?),
            (None | Some(_), Some(ca_url)) => {
                let token_source = if let Some(ref path) = self.oidc_token_file {
                    OidcTokenSource::File(path.clone())
                } else if let Some(ref var) = self.oidc_token_env {
                    OidcTokenSource::EnvVar(var.clone())
                } else if let Some(ref cmd) = self.oidc_token_cmd {
                    OidcTokenSource::from_command_line(cmd)?
                } else {
                    OidcTokenSource::EnvVar("KET_OIDC_TOKEN".to_owned())
                };
                Arc::new(
                    HostedCaRenewer::new(ca_url, token_source)?
                        .with_org_repo(self.ca_org.clone(), self.ca_repo.clone())
                        .with_ttl_secs(self.renew_ttl_secs),
                )
            }
            (None, None) => return Ok(None),
        };

        Ok(Some((renewer, config)))
    }

    pub(super) fn run(self) -> Result<(), String> {
        let dispatch_cfg = self.dispatch_config()?;
        let discovered = self
            .daemon
            .is_none()
            .then(crate::daemon::local)
            .transpose()?;
        let daemon = self
            .daemon
            .as_deref()
            .or_else(|| discovered.as_ref().map(DaemonClient::addr))
            .ok_or("Missing daemon")?;
        let origin = daemon.trim_end_matches('/').trim_end_matches("/mcp");
        let token = if let Some(client) = &discovered {
            client
                .token_for(origin)
                .ok_or("Daemon origin mismatch")?
                .to_owned()
        } else if let Ok(token) = std::env::var("KET_DAEMON_TOKEN") {
            token
        } else {
            DaemonClient::discover(Path::new("."))?
                .and_then(|client| client.token_for(origin).map(String::from))
                .ok_or("Set KET_DAEMON_TOKEN or run in the matching daemon workspace")?
        };
        let signer = match (&self.key, &self.cert) {
            (None, None)
                if self.daemon.is_none()
                    && self.ca_url.is_none()
                    && self.renew_cmd.is_none()
                    && self.oidc_token_file.is_none()
                    && self.oidc_token_env.is_none()
                    && self.oidc_token_cmd.is_none()
                    && self.ca_pubkey_file.is_none()
                    && self.crl_file.is_none()
                    && self.ca_org.is_none()
                    && self.ca_repo.is_none()
                    && self.renew_ttl_secs.is_none()
                    && !self.ca_delegate =>
            {
                crate::onboarding::agent_signer(self.renew_margin_ratio, self.renew_margin_secs)?
            }
            (Some(key), Some(cert)) => {
                let key: ActorKeyPair =
                    serde_json::from_slice(&fs::read(key).map_err(|e| e.to_string())?)
                        .map_err(|_| "Invalid agent key file")?;
                let cert: ShortLivedCert =
                    serde_json::from_slice(&fs::read(cert).map_err(|e| e.to_string())?)
                        .map_err(|_| "Invalid agent certificate file")?;
                let renewal = self.build_renewal(&cert)?;
                let mut signer = AgentSigner::new(key, cert)?;
                if let Some((renewer, config)) = renewal {
                    signer = signer.with_cert_renewal(renewer, config);
                }
                signer
            }
            _ => return Err("Specify both --cert and --key or use the workspace login".into()),
        };
        let outbound = OutboundHub::new(
            dispatch_cfg.max_outbound_messages,
            dispatch_cfg.max_outbound_bytes,
        );
        let outbound_for_sse = Arc::clone(&outbound);
        let client = Arc::new(
            AgentClient::new(daemon, &token, signer, move |message| {
                outbound_for_sse.send_notification(&message);
            })?
            .with_request_timeout(dispatch_cfg.request_timeout),
        );
        run_dispatch_loop(
            || io::stdin().lock(),
            io::stdout(),
            &client,
            &outbound,
            &dispatch_cfg,
        )
    }
}
