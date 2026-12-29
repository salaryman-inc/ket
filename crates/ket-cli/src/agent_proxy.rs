use ket_agent::{
    fetch_ca_public_key, AgentClient, AgentSigner, CertRenewalConfig, CertRenewer,
    CommandCertRenewer, DelegatedCaRenewer, HostedCaRenewer, OidcTokenSource,
};
use ket_crypto::{canonical_cert_payload, ActorKeyPair, ShortLivedCert, SignedCrl};
use ket_daemon::server::DaemonClient;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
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
}

fn emit(message: &Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{message}")?;
    out.flush()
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

fn format_rpc_error(id: &Value, message: &str) -> Value {
    let status = if message.starts_with("cert_revoked:") {
        Some("cert_revoked")
    } else if message.starts_with("cert_renewal_failed:") {
        Some("cert_renewal_failed")
    } else {
        None
    };
    if let Some(code) = status {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": message,
                "data": {
                    "code": code,
                    "status": code,
                }
            }
        })
    } else {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": message
            }
        })
    }
}

type ConfiguredRenewal = (Arc<dyn CertRenewer>, CertRenewalConfig);

impl Options {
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
        let timings_log = std::env::var_os("KET_BENCH_PROXY_TIMINGS_LOG").map(PathBuf::from);
        let mut client = AgentClient::new(daemon, &token, signer, |message| {
            let _ = emit(&message);
        })?;
        for line in io::stdin().lock().lines() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            let parse_start = std::time::Instant::now();
            let Ok(mut request) = serde_json::from_str::<Value>(&line) else {
                emit(&json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})).map_err(|e| e.to_string())?;
                continue;
            };
            let parse_us = parse_start.elapsed().as_secs_f64() * 1e6;
            let id = request.get("id").cloned();
            if let Some(goal) = &self.goal {
                if request["method"] == "tools/call"
                    && matches!(
                        request["params"]["name"].as_str(),
                        Some(
                            "ket_land"
                                | "ket_edit"
                                | "ket_resolve"
                                | "ket_resolve_superposition"
                                | "ket_goal_complete"
                        )
                    )
                {
                    let args = &mut request["params"]["arguments"];
                    if !args.is_object() || (!args["goalId"].is_null() && args["goalId"] != *goal) {
                        if let Some(id) = id {
                            emit(&format_rpc_error(&id, "Outside bound Goal"))
                                .map_err(|e| e.to_string())?;
                        }
                        continue;
                    }
                    args["goalId"] = json!(goal);
                }
            }
            let result = client.request_with_timings(request);
            if let Some(id) = id {
                let (response, timings) = match result {
                    Ok((resp, mut t)) => {
                        t.serialization_us += parse_us;
                        (resp, Some(t))
                    }
                    Err(message) => (format_rpc_error(&id, &message), None),
                };
                if let (Some(path), Some(t)) = (&timings_log, timings) {
                    if let Ok(mut file) =
                        fs::OpenOptions::new().create(true).append(true).open(path)
                    {
                        let _ = writeln!(file, "{}", json!({"id": &id, "timings": t}));
                    }
                }
                emit(&response).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}
