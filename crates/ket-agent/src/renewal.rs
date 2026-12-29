//! Automatic zero-downtime short-lived certificate renewal and fail-closed verification.

use ket_crypto::{
    canonical_cert_payload, patterns_attenuate, verify_cert_chain_with_crl, verify_crl_offline_at,
    verify_signed_cert_with_crl, ActorKeyPair, CertDecision, CertScope, ShortLivedCert, SignedCrl,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::Agent;

const DEFAULT_MARGIN_RATIO: f64 = 0.20;
const DEFAULT_MAX_MARGIN: Duration = Duration::from_mins(5);
const DEFAULT_MAX_JITTER: Duration = Duration::from_secs(5);
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_RENEWAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RENEWAL_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const EX_TEMPFAIL: i32 = 75;

/// Freshly issued certificate material returned by a [`CertRenewer`].
#[derive(Debug, Clone)]
pub struct RenewedCredential {
    pub cert: ShortLivedCert,
    pub chain: Vec<ShortLivedCert>,
    pub crl: Option<SignedCrl>,
    pub ca_public_key: Option<ActorKeyPair>,
}

/// Snapshot of the signer's public identity and active certificate passed to [`CertRenewer::renew`].
///
/// Private ML-DSA-87 key material is never exposed through this context.
#[derive(Debug, Clone)]
pub struct CertRenewalContext {
    pub actor_id: String,
    pub subject_public_key_b64: String,
    pub current_cert: ShortLivedCert,
    pub current_chain: Vec<ShortLivedCert>,
}

/// Failure classification returned by a [`CertRenewer`] or local certificate verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRenewalError {
    /// Transient network, timeout, or 5xx error eligible for bounded exponential backoff retry.
    Transient(String),
    /// Actor or certificate has been revoked; fail closed immediately and stop retrying.
    Revoked(String),
    /// Non-retryable authentication, authorization, or local verification failure.
    Permanent(String),
}

impl CertRenewalError {
    /// Structured diagnostic code surfaced on rejected MCP requests.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Revoked(_) => "cert_revoked",
            Self::Transient(_) | Self::Permanent(_) => "cert_renewal_failed",
        }
    }

    /// Whether this error is transient and eligible for bounded retry.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Transient(_))
    }

    /// Human-readable diagnostic message.
    pub fn message(&self) -> &str {
        match self {
            Self::Transient(msg) | Self::Revoked(msg) | Self::Permanent(msg) => msg,
        }
    }

    /// Formatted diagnostic string prefixed with the structured error code.
    pub fn format_diagnostic(&self) -> String {
        format!("{}: {}", self.code(), self.message())
    }
}

impl fmt::Display for CertRenewalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_diagnostic())
    }
}

impl std::error::Error for CertRenewalError {}

/// Pluggable source of freshly signed short-lived certificates.
///
/// Implementations never receive the agent's ML-DSA-87 private key.
pub trait CertRenewer: Send + Sync + fmt::Debug {
    fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError>;
}

/// Timing, retry, and trust pinning settings for automatic certificate renewal.
#[derive(Debug, Clone)]
pub struct CertRenewalConfig {
    pub margin_ratio: f64,
    pub max_margin: Duration,
    pub max_jitter: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_retries: Option<usize>,
    pub trusted_cas: BTreeMap<String, ActorKeyPair>,
    pub initial_chain: Vec<ShortLivedCert>,
    pub initial_crls: Vec<SignedCrl>,
}

impl Default for CertRenewalConfig {
    fn default() -> Self {
        Self {
            margin_ratio: DEFAULT_MARGIN_RATIO,
            max_margin: DEFAULT_MAX_MARGIN,
            max_jitter: DEFAULT_MAX_JITTER,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_retries: None,
            trusted_cas: BTreeMap::new(),
            initial_chain: Vec::new(),
            initial_crls: Vec::new(),
        }
    }
}

impl CertRenewalConfig {
    /// Pin a trusted CA public key for offline signature verification of renewed certificates.
    #[must_use]
    pub fn with_trusted_ca(mut self, ca_public_key: &ActorKeyPair) -> Self {
        self.trusted_cas
            .insert(ca_public_key.actor_id.clone(), ca_public_key.public_only());
        self
    }

    /// Provide an initial delegation chain accompanying the initial certificate.
    #[must_use]
    pub fn with_initial_chain(mut self, chain: Vec<ShortLivedCert>) -> Self {
        self.initial_chain = chain;
        self
    }

    /// Provide an initial signed CRL for offline revocation checks.
    #[must_use]
    pub fn with_initial_crl(mut self, crl: SignedCrl) -> Self {
        self.initial_crls.push(crl);
        self
    }

    /// Override the proactive renewal safety margin ratio (clamped to `[0.01, 0.90]`) and cap.
    #[must_use]
    pub const fn with_margin(mut self, margin_ratio: f64, max_margin: Duration) -> Self {
        self.margin_ratio = margin_ratio;
        self.max_margin = max_margin;
        self
    }

    /// Override maximum jitter subtracted from the renewal deadline.
    #[must_use]
    pub const fn with_max_jitter(mut self, max_jitter: Duration) -> Self {
        self.max_jitter = max_jitter;
        self
    }

    /// Override bounded exponential backoff settings for transient failures.
    #[must_use]
    pub const fn with_backoff(
        mut self,
        initial_backoff: Duration,
        max_backoff: Duration,
        max_retries: Option<usize>,
    ) -> Self {
        self.initial_backoff = initial_backoff;
        self.max_backoff = max_backoff;
        self.max_retries = max_retries;
        self
    }
}

/// Source of fresh OIDC / workload-identity JWTs for hosted CA renewal.
#[derive(Debug, Clone)]
pub enum OidcTokenSource {
    File(PathBuf),
    EnvVar(String),
    Command(Vec<String>),
}

impl OidcTokenSource {
    /// Parse a command string into an argv-based [`OidcTokenSource::Command`] without shell invocation.
    pub fn from_command_line(cmd: &str) -> Result<Self, String> {
        Ok(Self::Command(split_command_args(cmd)?))
    }

    fn load_token(&self, timeout: Duration) -> Result<String, CertRenewalError> {
        let raw = match self {
            Self::File(path) => fs::read_to_string(path).map_err(|err| {
                CertRenewalError::Transient(format!(
                    "Failed to read OIDC token file {}: {err}",
                    path.display()
                ))
            })?,
            Self::EnvVar(var) => std::env::var(var).map_err(|_| {
                CertRenewalError::Permanent(format!(
                    "OIDC token environment variable '{var}' is not set"
                ))
            })?,
            Self::Command(argv) => {
                let output = run_command_with_timeout(argv, None, &[], timeout)?;
                if !output.success {
                    return Err(classify_command_failure(
                        "OIDC token command",
                        output.exit_code,
                        &output.stderr,
                        &output.stdout,
                    ));
                }
                output.stdout
            }
        };
        let token = raw.trim().to_owned();
        if token.is_empty() {
            return Err(CertRenewalError::Permanent(
                "OIDC token source returned an empty token".into(),
            ));
        }
        Ok(token)
    }
}

/// Hosted `ket-server` CA renewer presenting fresh OIDC JWTs to `POST /v1/ca/issue`.
#[derive(Debug, Clone)]
pub struct HostedCaRenewer {
    http: Agent,
    ca_url: String,
    org: Option<String>,
    repo: Option<String>,
    token_source: OidcTokenSource,
    ttl_secs: Option<u64>,
    timeout: Duration,
}

impl HostedCaRenewer {
    /// Create a renewer targeting a hosted `ket-server` CA base URL (e.g. `https://ket.example.com`).
    pub fn new(ca_url: impl Into<String>, token_source: OidcTokenSource) -> Result<Self, String> {
        let ca_url = normalize_ca_url(&ca_url.into())?;
        let timeout = DEFAULT_RENEWAL_TIMEOUT;
        Ok(Self {
            http: build_ca_http_agent(timeout),
            ca_url,
            org: None,
            repo: None,
            token_source,
            ttl_secs: None,
            timeout,
        })
    }

    /// Set the target hosted organization and repository explicitly.
    #[must_use]
    pub fn with_org_repo(mut self, org: Option<String>, repo: Option<String>) -> Self {
        self.org = org;
        self.repo = repo;
        self
    }

    /// Override the requested TTL in seconds for newly issued certificates.
    #[must_use]
    pub const fn with_ttl_secs(mut self, ttl_secs: Option<u64>) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    /// Override HTTP and token command timeouts.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.http = build_ca_http_agent(timeout);
        self
    }
}

impl CertRenewer for HostedCaRenewer {
    fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
        let (org, repo) =
            resolve_org_repo(self.org.as_deref(), self.repo.as_deref(), &ctx.current_cert)?;
        let id_token = self.token_source.load_token(self.timeout)?;
        let ttl_secs = self.ttl_secs.unwrap_or_else(|| {
            ctx.current_cert
                .not_after
                .saturating_sub(ctx.current_cert.not_before)
                .clamp(1, 86_400)
        });
        let scope = ctx.current_cert.scope.clone().unwrap_or_default();
        let body = json!({
            "idToken": id_token,
            "subjectPublicKeyB64": ctx.subject_public_key_b64,
            "org": org,
            "repo": repo,
            "ttlSecs": ttl_secs,
            "allowedNodes": ctx.current_cert.allowed_nodes,
            "requestedScope": scope,
            "actorIdHint": ctx.actor_id,
        });
        let endpoint = format!("{}/v1/ca/issue", self.ca_url);
        let mut response = self.http.post(&endpoint).send_json(&body).map_err(|err| {
            CertRenewalError::Transient(format!("CA issue request failed: {err}"))
        })?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(MAX_RENEWAL_RESPONSE_BYTES)
            .read_to_string()
            .map_err(|err| {
                CertRenewalError::Transient(format!("Failed to read CA issue response: {err}"))
            })?;
        if status != 200 {
            return Err(classify_http_error("CA /v1/ca/issue", status, &text));
        }
        let parsed: Value = serde_json::from_str(&text).map_err(|err| {
            CertRenewalError::Permanent(format!("Invalid JSON from CA /v1/ca/issue: {err}"))
        })?;
        parse_renewed_credential_json(parsed)
    }
}

/// Sub-delegation renewer that mints an attenuated child certificate via an inner [`CertRenewer`]
/// and registers/verifies the delegation chain with `ket-server` `POST /v1/ca/delegate`.
#[derive(Debug, Clone)]
pub struct DelegatedCaRenewer {
    http: Agent,
    ca_url: String,
    inner: Arc<dyn CertRenewer>,
}

impl DelegatedCaRenewer {
    /// Wrap an inner renewer (e.g. orchestrator callback) and register delegations at `ca_url`.
    pub fn new(ca_url: impl Into<String>, inner: Arc<dyn CertRenewer>) -> Result<Self, String> {
        let ca_url = normalize_ca_url(&ca_url.into())?;
        Ok(Self {
            http: build_ca_http_agent(DEFAULT_RENEWAL_TIMEOUT),
            ca_url,
            inner,
        })
    }

    /// Override HTTP request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.http = build_ca_http_agent(timeout);
        self
    }
}

impl CertRenewer for DelegatedCaRenewer {
    fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
        let mut cred = self.inner.renew(ctx)?;
        let parent_id = cred.cert.issuer_cert_id.clone().ok_or_else(|| {
            CertRenewalError::Permanent(
                "Delegated certificate renewal requires issuerCertId on child certificate".into(),
            )
        })?;
        let mut combined_chain = cred.chain.clone();
        if combined_chain.is_empty() {
            combined_chain.clone_from(&ctx.current_chain);
        }
        let parent_pos = combined_chain
            .iter()
            .position(|c| c.cert_id == parent_id)
            .ok_or_else(|| {
                CertRenewalError::Permanent(format!(
                    "Delegated certificate renewal missing parent certificate '{parent_id}' in chain"
                ))
            })?;
        let parent_cert = combined_chain[parent_pos].clone();
        let ancestors: Vec<ShortLivedCert> = combined_chain
            .iter()
            .enumerate()
            .filter(|&(idx, _)| idx != parent_pos)
            .map(|(_, cert)| cert.clone())
            .collect();

        let body = json!({
            "parentCert": parent_cert,
            "childCert": cred.cert,
            "certChain": ancestors,
        });
        let endpoint = format!("{}/v1/ca/delegate", self.ca_url);
        let mut response = self.http.post(&endpoint).send_json(&body).map_err(|err| {
            CertRenewalError::Transient(format!("CA delegate request failed: {err}"))
        })?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(MAX_RENEWAL_RESPONSE_BYTES)
            .read_to_string()
            .map_err(|err| {
                CertRenewalError::Transient(format!("Failed to read CA delegate response: {err}"))
            })?;
        if status != 200 {
            return Err(classify_http_error("CA /v1/ca/delegate", status, &text));
        }
        if let Ok(resp_json) = serde_json::from_str::<Value>(&text) {
            if let Some(crl_val) = resp_json.get("crl").filter(|v| !v.is_null()) {
                let crl: SignedCrl = serde_json::from_value(crl_val.clone()).map_err(|err| {
                    CertRenewalError::Permanent(format!(
                        "Invalid CRL returned by CA /v1/ca/delegate: {err}"
                    ))
                })?;
                cred.crl = Some(crl);
            }
        }
        if cred.crl.is_none() {
            let crl_url = format!("{}/v1/ca/crl", self.ca_url);
            if let Ok(mut crl_resp) = self.http.get(&crl_url).call() {
                if crl_resp.status().as_u16() == 200 {
                    if let Ok(crl) = crl_resp
                        .body_mut()
                        .with_config()
                        .limit(MAX_RENEWAL_RESPONSE_BYTES)
                        .read_json::<SignedCrl>()
                    {
                        cred.crl = Some(crl);
                    }
                }
            }
        }
        cred.chain = combined_chain;
        Ok(cred)
    }
}

/// Local or orchestrator command-based [`CertRenewer`] (`--renew-cmd`).
///
/// Splits argv directly without invoking a shell, passes public renewal metadata over
/// environment variables and stdin JSON, and parses a freshly signed certificate or bundle
/// from stdout.
#[derive(Debug, Clone)]
pub struct CommandCertRenewer {
    argv: Vec<String>,
    timeout: Duration,
}

impl CommandCertRenewer {
    /// Construct from an explicit argv vector (never passed through a shell).
    pub fn new(argv: Vec<String>) -> Result<Self, String> {
        if argv.is_empty() || argv[0].trim().is_empty() {
            return Err("Renewal command must not be empty".into());
        }
        Ok(Self {
            argv,
            timeout: DEFAULT_CMD_TIMEOUT,
        })
    }

    /// Parse a command line using POSIX-style quoting without invoking a shell.
    pub fn from_command_line(cmd: &str) -> Result<Self, String> {
        Self::new(split_command_args(cmd)?)
    }

    /// Override maximum wall-clock execution timeout for the renewal command.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl CertRenewer for CommandCertRenewer {
    fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
        let ttl_secs = ctx
            .current_cert
            .not_after
            .saturating_sub(ctx.current_cert.not_before);
        let cert_json = serde_json::to_string(&ctx.current_cert).map_err(|err| {
            CertRenewalError::Permanent(format!("Failed to serialize current cert: {err}"))
        })?;
        let mut envs: Vec<(String, String)> = vec![
            ("KET_ACTOR_ID".into(), ctx.actor_id.clone()),
            (
                "KET_SUBJECT_PUBLIC_KEY_B64".into(),
                ctx.subject_public_key_b64.clone(),
            ),
            ("KET_CERT_ID".into(), ctx.current_cert.cert_id.clone()),
            (
                "KET_CERT_NOT_AFTER".into(),
                ctx.current_cert.not_after.to_string(),
            ),
            ("KET_CERT_TTL_SECS".into(), ttl_secs.to_string()),
            ("KET_CURRENT_CERT_JSON".into(), cert_json),
        ];
        if let Some(ref scope) = ctx.current_cert.scope {
            if let Ok(scope_json) = serde_json::to_string(scope) {
                envs.push(("KET_CERT_SCOPE_JSON".into(), scope_json));
            }
        }
        let stdin_payload = json!({
            "actorId": ctx.actor_id,
            "subjectPublicKeyB64": ctx.subject_public_key_b64,
            "currentCert": ctx.current_cert,
            "currentChain": ctx.current_chain,
            "ttlSecs": ttl_secs,
        })
        .to_string();

        let output = run_command_with_timeout(
            &self.argv,
            Some(stdin_payload.as_bytes()),
            &envs,
            self.timeout,
        )?;
        if !output.success {
            return Err(classify_command_failure(
                "Renewal command",
                output.exit_code,
                &output.stderr,
                &output.stdout,
            ));
        }
        let trimmed = output.stdout.trim();
        if trimmed.is_empty() {
            return Err(CertRenewalError::Permanent(
                "Renewal command produced empty stdout".into(),
            ));
        }
        let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
            CertRenewalError::Permanent(format!("Renewal command emitted invalid JSON: {err}"))
        })?;
        parse_renewed_credential_json(parsed)
    }
}

/// Fetch a hosted `ket-server` CA public key from `GET <ca_url>/v1/ca/public-key`.
pub fn fetch_ca_public_key(ca_url: &str) -> Result<ActorKeyPair, String> {
    let base = normalize_ca_url(ca_url)?;
    let http = build_ca_http_agent(DEFAULT_RENEWAL_TIMEOUT);
    let url = format!("{base}/v1/ca/public-key");
    let mut resp = http
        .get(&url)
        .call()
        .map_err(|err| format!("Failed to fetch CA public key from {url}: {err}"))?;
    if resp.status().as_u16() != 200 {
        return Err(format!(
            "CA public key endpoint {url} returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let pk: ActorKeyPair = resp
        .body_mut()
        .with_config()
        .limit(MAX_RENEWAL_RESPONSE_BYTES)
        .read_json()
        .map_err(|err| format!("Invalid CA public key JSON from {url}: {err}"))?;
    pk.validate_public()?;
    Ok(pk.public_only())
}

/// Split a command string into argv tokens using POSIX-style quoting without invoking a shell.
pub fn split_command_args(cmd: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                match chars.peek().copied() {
                    Some(next @ ('"' | '\\' | '$' | '`')) => {
                        chars.next();
                        current.push(next);
                    }
                    Some(_) => current.push('\\'),
                    None => return Err("Unterminated escape in double-quoted command".into()),
                }
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                let next = chars
                    .next()
                    .ok_or_else(|| "Trailing backslash in command".to_string())?;
                current.push(next);
                in_token = true;
            }
            c if c.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }

    if in_single || in_double {
        return Err("Unterminated quote in command".into());
    }
    if in_token {
        args.push(current);
    }
    if args.is_empty() {
        return Err("Command must not be empty".into());
    }
    Ok(args)
}

/// Parse a [`RenewedCredential`] from either a bare [`ShortLivedCert`] JSON object
/// or a bundle `{ cert, chain?, certChain?, crl?, caPublicKey? }`.
pub fn parse_renewed_credential_json(value: Value) -> Result<RenewedCredential, CertRenewalError> {
    if value.get("cert").is_some() {
        let cert: ShortLivedCert =
            serde_json::from_value(value["cert"].clone()).map_err(|err| {
                CertRenewalError::Permanent(format!("Invalid certificate in renewal bundle: {err}"))
            })?;
        let chain: Vec<ShortLivedCert> = match value
            .get("chain")
            .or_else(|| value.get("certChain"))
            .filter(|v| !v.is_null())
        {
            Some(chain_val) => serde_json::from_value(chain_val.clone()).map_err(|err| {
                CertRenewalError::Permanent(format!(
                    "Invalid delegation chain in renewal bundle: {err}"
                ))
            })?,
            None => Vec::new(),
        };
        let crl: Option<SignedCrl> = match value.get("crl").filter(|v| !v.is_null()) {
            Some(crl_val) => Some(serde_json::from_value(crl_val.clone()).map_err(|err| {
                CertRenewalError::Permanent(format!("Invalid CRL in renewal bundle: {err}"))
            })?),
            None => None,
        };
        let ca_public_key: Option<ActorKeyPair> = match value
            .get("caPublicKey")
            .filter(|v| !v.is_null())
        {
            Some(pk_val) => Some(serde_json::from_value(pk_val.clone()).map_err(|err| {
                CertRenewalError::Permanent(format!("Invalid caPublicKey in renewal bundle: {err}"))
            })?),
            None => None,
        };
        return Ok(RenewedCredential {
            cert,
            chain,
            crl,
            ca_public_key,
        });
    }
    let cert: ShortLivedCert = serde_json::from_value(value).map_err(|err| {
        CertRenewalError::Permanent(format!("Invalid ShortLivedCert JSON: {err}"))
    })?;
    Ok(RenewedCredential {
        cert,
        chain: Vec::new(),
        crl: None,
        ca_public_key: None,
    })
}

/// Verify that `candidate`'s scopes and capabilities are equal to or strictly attenuated
/// relative to `previous` (never widened).
pub fn verify_non_widened_scope(
    previous: &ShortLivedCert,
    candidate: &ShortLivedCert,
) -> Result<(), String> {
    if !patterns_attenuate(&previous.allowed_nodes, &candidate.allowed_nodes) {
        return Err("Renewed certificate allowedNodes widens previous certificate scope".into());
    }
    match (&previous.scope, &candidate.scope) {
        (Some(prev), Some(next)) => verify_scope_attenuation(prev, next),
        (Some(_), None) => Err("Renewed certificate dropped explicit scope constraints".into()),
        (None, None) => Ok(()),
        (None, Some(next)) => {
            let baseline = CertScope {
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_tracks: vec!["*".into()],
                ..CertScope::default()
            };
            verify_scope_attenuation(&baseline, next)
        }
    }
}

fn verify_scope_attenuation(prev: &CertScope, next: &CertScope) -> Result<(), String> {
    let CertScope {
        pinned_goal_id,
        allowed_modules,
        allowed_read_modules,
        allowed_secret_scopes,
        allowed_tracks,
        allow_network_effects,
        allow_db_effects,
        require_approval,
        allow_protected_witness_edits,
        can_approve_effects,
        can_approve_protected_witnesses,
        can_approve_proposals,
        can_approve_tracks,
        can_issue_certs,
        can_land_lens,
        can_sync_remote,
        can_excise_actors,
        can_manage_scopes,
        can_rotate_deks,
        allowed_repos,
    } = next;

    if prev.pinned_goal_id.is_some() && &prev.pinned_goal_id != pinned_goal_id {
        return Err("Renewed certificate changed pinned Goal".into());
    }
    if !patterns_attenuate(&prev.allowed_modules, allowed_modules) {
        return Err("Renewed certificate allowedModules widens previous scope".into());
    }
    if !patterns_attenuate(&prev.allowed_read_modules, allowed_read_modules) {
        return Err("Renewed certificate allowedReadModules widens previous scope".into());
    }
    if !patterns_attenuate(&prev.allowed_secret_scopes, allowed_secret_scopes) {
        return Err("Renewed certificate allowedSecretScopes widens previous scope".into());
    }
    if !patterns_attenuate(&prev.allowed_tracks, allowed_tracks) {
        return Err("Renewed certificate allowedTracks widens previous scope".into());
    }
    if *allow_network_effects && !prev.allow_network_effects {
        return Err("Renewed certificate widens allowNetworkEffects".into());
    }
    if *allow_db_effects && !prev.allow_db_effects {
        return Err("Renewed certificate widens allowDbEffects".into());
    }
    if prev.require_approval && !*require_approval {
        return Err("Renewed certificate drops requireHumanApproval gate".into());
    }
    if *allow_protected_witness_edits && !prev.allow_protected_witness_edits {
        return Err("Renewed certificate widens allowProtectedWitnessEdits".into());
    }
    if *can_approve_effects && !prev.can_approve_effects {
        return Err("Renewed certificate widens canApproveEffects".into());
    }
    if *can_approve_protected_witnesses && !prev.can_approve_protected_witnesses {
        return Err("Renewed certificate widens canApproveProtectedWitnesses".into());
    }
    if *can_approve_proposals && !prev.can_approve_proposals {
        return Err("Renewed certificate widens canApproveProposals".into());
    }
    if !patterns_attenuate(&prev.can_approve_tracks, can_approve_tracks) {
        return Err("Renewed certificate canApproveTracks widens previous scope".into());
    }
    if *can_issue_certs && !prev.can_issue_certs {
        return Err("Renewed certificate widens canIssueCerts".into());
    }
    if *can_land_lens && !prev.can_land_lens {
        return Err("Renewed certificate widens canLandLens".into());
    }
    if *can_sync_remote && !prev.can_sync_remote {
        return Err("Renewed certificate widens canSyncRemote".into());
    }
    if *can_excise_actors && !prev.can_excise_actors {
        return Err("Renewed certificate widens canExciseActors".into());
    }
    if *can_manage_scopes && !prev.can_manage_scopes {
        return Err("Renewed certificate widens canManageScopes".into());
    }
    if *can_rotate_deks && !prev.can_rotate_deks {
        return Err("Renewed certificate widens canRotateDeks".into());
    }
    if !prev.allowed_repos.is_empty()
        && (allowed_repos.is_empty() || !patterns_attenuate(&prev.allowed_repos, allowed_repos))
    {
        return Err("Renewed certificate allowedRepos widens previous tenant scope".into());
    }
    Ok(())
}

fn verify_cert_signature_only(ca_pub: &ActorKeyPair, cert: &ShortLivedCert) -> bool {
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

fn verify_baseline_root_ca(
    ca_pub: &ActorKeyPair,
    baseline_cert: &ShortLivedCert,
    baseline_chain: &[ShortLivedCert],
) -> bool {
    if baseline_cert.issuer_cert_id.is_none() {
        return verify_cert_signature_only(ca_pub, baseline_cert);
    }
    let mut current = baseline_cert;
    for _ in 0..8 {
        let Some(parent_id) = current.issuer_cert_id.as_deref() else {
            return verify_cert_signature_only(ca_pub, current);
        };
        let Some(parent) = baseline_chain.iter().find(|c| c.cert_id == parent_id) else {
            return false;
        };
        current = parent;
    }
    false
}

struct VerifiedSwap {
    cert: ShortLivedCert,
    chain: Vec<ShortLivedCert>,
    newly_pinned_ca: Option<ActorKeyPair>,
    verified_crl: Option<SignedCrl>,
}

#[allow(clippy::too_many_arguments)]
fn verify_renewed_credential(
    key: &ActorKeyPair,
    baseline_cert: &ShortLivedCert,
    baseline_chain: &[ShortLivedCert],
    current_cert: &ShortLivedCert,
    pinned_cas: &BTreeMap<String, ActorKeyPair>,
    existing_crls: &[SignedCrl],
    candidate: &RenewedCredential,
    now_secs: u64,
) -> Result<VerifiedSwap, CertRenewalError> {
    if candidate.cert.actor_id != key.actor_id || candidate.cert.actor_id != baseline_cert.actor_id
    {
        return Err(CertRenewalError::Permanent(format!(
            "Renewed certificate actorId '{}' does not match signer actor '{}'",
            candidate.cert.actor_id, key.actor_id
        )));
    }
    if candidate.cert.subject_public_key_b64 != key.public_key_b64 {
        return Err(CertRenewalError::Permanent(
            "Renewed certificate subjectPublicKeyB64 does not match local ML-DSA-87 keypair".into(),
        ));
    }
    if candidate.cert.not_after <= candidate.cert.not_before {
        return Err(CertRenewalError::Permanent(format!(
            "Renewed certificate '{}' has invalid validity window [{}, {}]",
            candidate.cert.cert_id, candidate.cert.not_before, candidate.cert.not_after
        )));
    }
    if now_secs < candidate.cert.not_before {
        return Err(CertRenewalError::Permanent(format!(
            "Renewed certificate '{}' is not yet valid (notBefore={}, now={now_secs})",
            candidate.cert.cert_id, candidate.cert.not_before
        )));
    }
    if candidate.cert.not_after <= now_secs {
        return Err(CertRenewalError::Permanent(format!(
            "Renewed certificate '{}' is already expired (notAfter={}, now={now_secs})",
            candidate.cert.cert_id, candidate.cert.not_after
        )));
    }
    if candidate.cert.not_after <= current_cert.not_after {
        return Err(CertRenewalError::Permanent(format!(
            "Renewed certificate '{}' does not extend expiry (new notAfter={}, current notAfter={})",
            candidate.cert.cert_id, candidate.cert.not_after, current_cert.not_after
        )));
    }

    verify_non_widened_scope(baseline_cert, &candidate.cert)
        .map_err(CertRenewalError::Permanent)?;
    verify_non_widened_scope(current_cert, &candidate.cert).map_err(CertRenewalError::Permanent)?;

    let mut effective_cas = pinned_cas.clone();
    let mut newly_pinned_ca = None;
    if let Some(ref ca_pk) = candidate.ca_public_key {
        ca_pk.validate_public().map_err(|err| {
            CertRenewalError::Permanent(format!("Invalid CA public key in renewal response: {err}"))
        })?;
        let pub_only = ca_pk.public_only();
        if let Some(existing) = effective_cas.get(&pub_only.actor_id) {
            if existing.public_key_b64 != pub_only.public_key_b64 {
                return Err(CertRenewalError::Permanent(format!(
                    "CA public key mismatch for pinned issuer '{}'",
                    pub_only.actor_id
                )));
            }
        } else if effective_cas.is_empty() {
            if !verify_baseline_root_ca(&pub_only, baseline_cert, baseline_chain) {
                return Err(CertRenewalError::Permanent(format!(
                    "Unpinned CA public key '{}' does not verify initial certificate",
                    pub_only.actor_id
                )));
            }
            effective_cas.insert(pub_only.actor_id.clone(), pub_only.clone());
            newly_pinned_ca = Some(pub_only);
        }
    }

    if effective_cas.is_empty() {
        return Err(CertRenewalError::Permanent(
            "No trusted CA public key configured to verify renewed certificate locally".into(),
        ));
    }

    let mut combined_crls = existing_crls.to_vec();
    let verified_crl = if let Some(ref crl) = candidate.crl {
        verify_crl_offline_at(&effective_cas, crl, now_secs).map_err(|err| {
            CertRenewalError::Permanent(format!("Renewal CRL verification failed: {err}"))
        })?;
        combined_crls.push(crl.clone());
        Some(crl.clone())
    } else {
        None
    };

    for crl in &combined_crls {
        if verify_crl_offline_at(&effective_cas, crl, now_secs).is_ok() {
            if let Some(entry) = crl.entries.iter().find(|entry| {
                entry.actor_id.as_deref() == Some(candidate.cert.actor_id.as_str())
                    && now_secs >= entry.revoked_at
            }) {
                return Err(CertRenewalError::Revoked(format!(
                    "Actor '{}' is revoked on CA CRL ({})",
                    candidate.cert.actor_id, entry.reason
                )));
            }
        }
    }

    if candidate.cert.issuer_cert_id.is_some() {
        verify_cert_chain_with_crl(
            &effective_cas,
            &[],
            &combined_crls,
            now_secs,
            &candidate.cert,
            &candidate.chain,
        )
        .map_err(|err| {
            if err.contains("denied_revoked") {
                CertRenewalError::Revoked(format!("Renewed certificate chain revoked: {err}"))
            } else {
                CertRenewalError::Permanent(format!(
                    "Renewed certificate chain verification failed: {err}"
                ))
            }
        })?;
    } else {
        match verify_signed_cert_with_crl(
            &effective_cas,
            &[],
            &combined_crls,
            now_secs,
            &candidate.cert,
        ) {
            CertDecision::Valid => {}
            CertDecision::DeniedRevoked { cert_id } => {
                return Err(CertRenewalError::Revoked(format!(
                    "Renewed certificate '{cert_id}' or actor '{}' is revoked",
                    candidate.cert.actor_id
                )));
            }
            other => {
                return Err(CertRenewalError::Permanent(format!(
                    "Renewed certificate failed local verification: {}",
                    other.as_oracle_str()
                )));
            }
        }
    }

    Ok(VerifiedSwap {
        cert: candidate.cert.clone(),
        chain: candidate.chain.clone(),
        newly_pinned_ca,
        verified_crl,
    })
}

pub(crate) fn compute_renewal_margin(
    cert: &ShortLivedCert,
    config: &CertRenewalConfig,
) -> Duration {
    let ttl_secs = cert.not_after.saturating_sub(cert.not_before);
    let ttl = Duration::from_secs(ttl_secs);
    let ratio = if config.margin_ratio.is_finite() {
        config.margin_ratio.clamp(0.01, 0.90)
    } else {
        DEFAULT_MARGIN_RATIO
    };
    let proportional = Duration::from_secs_f64((ttl_secs as f64) * ratio);
    let capped = proportional.min(config.max_margin);
    let floor = Duration::from_secs(1).min(ttl / 2);
    capped.max(floor.min(config.max_margin))
}

fn renewal_deadline(
    cert: &ShortLivedCert,
    config: &CertRenewalConfig,
    apply_jitter: bool,
) -> SystemTime {
    let margin = compute_renewal_margin(cert, config);
    let jitter = if apply_jitter {
        let cap = config.max_jitter.min(margin / 4);
        let cap_ms = cap.as_millis();
        if cap_ms == 0 {
            Duration::ZERO
        } else {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u128::from(d.subsec_nanos()));
            let jitter_ms = nanos % (cap_ms + 1);
            Duration::from_millis(u64::try_from(jitter_ms).unwrap_or(0))
        }
    } else {
        Duration::ZERO
    };
    let expiry = UNIX_EPOCH + Duration::from_secs(cert.not_after);
    expiry
        .checked_sub(margin.saturating_add(jitter))
        .unwrap_or(UNIX_EPOCH)
}

fn renewal_backoff_with_jitter(config: &CertRenewalConfig, attempt: usize) -> Duration {
    let shift = u32::try_from(attempt.saturating_sub(1))
        .unwrap_or(16)
        .min(16);
    let initial = config.initial_backoff.max(Duration::from_millis(1));
    let max_backoff = config.max_backoff.max(initial);
    let base = initial
        .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
        .min(max_backoff);
    let base_ms = base.as_millis().max(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u128::from(d.subsec_nanos()));
    let jitter_pct = 75 + (nanos % 51);
    let jittered_ms = (base_ms * jitter_pct) / 100;
    let capped_ms = jittered_ms.max(1).min(max_backoff.as_millis().max(1));
    Duration::from_millis(u64::try_from(capped_ms).unwrap_or(u64::MAX))
}

#[derive(Debug)]
struct ActiveCredentials {
    cert: ShortLivedCert,
    chain: Vec<ShortLivedCert>,
    trusted_cas: BTreeMap<String, ActorKeyPair>,
    crls: Vec<SignedCrl>,
    terminal_error: Option<CertRenewalError>,
    renewal_count: u64,
}

pub(crate) struct CredentialManager {
    key: Arc<ActorKeyPair>,
    baseline_cert: ShortLivedCert,
    baseline_chain: Vec<ShortLivedCert>,
    state: RwLock<ActiveCredentials>,
    renew_lock: Mutex<()>,
    rotation_gate: RwLock<()>,
    on_rotated: Option<Arc<dyn Fn() + Send + Sync>>,
    renewer: Option<Arc<dyn CertRenewer>>,
    config: CertRenewalConfig,
}

impl fmt::Debug for CredentialManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialManager")
            .field("actor", &self.key.actor_id)
            .field("renewal_count", &self.renewal_count())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenewOutcome {
    NotDue,
    Renewed,
}

pub(crate) type StopSignal = Arc<(Mutex<bool>, Condvar)>;

impl CredentialManager {
    pub(crate) fn new_static(key: Arc<ActorKeyPair>, cert: ShortLivedCert) -> Self {
        Self {
            key,
            baseline_cert: cert.clone(),
            baseline_chain: Vec::new(),
            state: RwLock::new(ActiveCredentials {
                cert,
                chain: Vec::new(),
                trusted_cas: BTreeMap::new(),
                crls: Vec::new(),
                terminal_error: None,
                renewal_count: 0,
            }),
            renew_lock: Mutex::new(()),
            rotation_gate: RwLock::new(()),
            on_rotated: None,
            renewer: None,
            config: CertRenewalConfig::default(),
        }
    }

    pub(crate) fn new_renewable(
        key: Arc<ActorKeyPair>,
        cert: ShortLivedCert,
        renewer: Arc<dyn CertRenewer>,
        config: CertRenewalConfig,
        on_rotated: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let initial_chain = config.initial_chain.clone();
        let trusted_cas = config.trusted_cas.clone();
        let crls = config.initial_crls.clone();
        Self {
            key,
            baseline_cert: cert.clone(),
            baseline_chain: initial_chain.clone(),
            state: RwLock::new(ActiveCredentials {
                cert,
                chain: initial_chain,
                trusted_cas,
                crls,
                terminal_error: None,
                renewal_count: 0,
            }),
            renew_lock: Mutex::new(()),
            rotation_gate: RwLock::new(()),
            on_rotated,
            renewer: Some(renewer),
            config,
        }
    }

    /// Pin the credential through a request. Issuance itself can revoke the prior certificate.
    pub(crate) fn pin_for_request(
        &self,
    ) -> Result<(ShortLivedCert, RwLockReadGuard<'_, ()>), String> {
        loop {
            let cert = self.active_cert_for_request()?;
            let gate = self
                .rotation_gate
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(err) = self.terminal_error() {
                return Err(err.format_diagnostic());
            }
            if self.current_cert().cert_id == cert.cert_id {
                return Ok((cert, gate));
            }
        }
    }

    pub(crate) fn needs_renewal_now(&self) -> bool {
        if self.renewer.is_none() {
            return false;
        }
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.terminal_error.is_some() {
            return false;
        }
        let now = SystemTime::now();
        let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let due_at = renewal_deadline(&guard.cert, &self.config, false);
        now >= due_at || now_secs > guard.cert.not_after
    }

    pub(crate) fn mark_revoked(&self, reason: String) {
        self.record_terminal_error(CertRenewalError::Revoked(reason));
        if let Some(ref on_rotated) = self.on_rotated {
            on_rotated();
        }
    }

    pub(crate) fn current_cert(&self) -> ShortLivedCert {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cert
            .clone()
    }

    pub(crate) fn current_chain(&self) -> Vec<ShortLivedCert> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .chain
            .clone()
    }

    pub(crate) fn renewal_count(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .renewal_count
    }

    pub(crate) fn terminal_error(&self) -> Option<CertRenewalError> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .terminal_error
            .clone()
    }

    pub(crate) fn active_cert_for_request(&self) -> Result<ShortLivedCert, String> {
        let (cert, terminal_error) = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.cert.clone(), guard.terminal_error.clone())
        };
        if let Some(err) = terminal_error {
            return Err(err.format_diagnostic());
        }
        if self.renewer.is_none() {
            return Ok(cert);
        }
        let now = SystemTime::now();
        let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let due_at = renewal_deadline(&cert, &self.config, false);
        if now < due_at && now_secs <= cert.not_after {
            return Ok(cert);
        }
        match self.renew_serialized(false) {
            Ok(_) => Ok(self.current_cert()),
            Err(err) if !err.is_retryable() => Err(err.format_diagnostic()),
            Err(err) => {
                let latest = self.current_cert();
                let current_secs = unix_now_secs();
                if current_secs <= latest.not_after {
                    Ok(latest)
                } else {
                    Err(CertRenewalError::Transient(format!(
                        "Certificate '{}' expired at {} and on-demand renewal failed: {}",
                        latest.cert_id,
                        latest.not_after,
                        err.message()
                    ))
                    .format_diagnostic())
                }
            }
        }
    }

    pub(crate) fn renew_now(&self) -> Result<ShortLivedCert, CertRenewalError> {
        self.renew_serialized(true)?;
        Ok(self.current_cert())
    }

    fn record_terminal_error(&self, err: CertRenewalError) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.terminal_error.is_none() {
            guard.terminal_error = Some(err);
        }
    }

    fn renew_serialized(&self, force: bool) -> Result<RenewOutcome, CertRenewalError> {
        let Some(ref renewer) = self.renewer else {
            return Err(CertRenewalError::Permanent(
                "No certificate renewer configured".into(),
            ));
        };
        let _lock = self
            .renew_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let _rotation_barrier = self
            .rotation_gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (ctx, pinned_cas, existing_crls) = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref terminal) = guard.terminal_error {
                return Err(terminal.clone());
            }
            if !force {
                let now = SystemTime::now();
                let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let due_at = renewal_deadline(&guard.cert, &self.config, false);
                if now < due_at && now_secs <= guard.cert.not_after {
                    return Ok(RenewOutcome::NotDue);
                }
            }
            (
                CertRenewalContext {
                    actor_id: self.key.actor_id.clone(),
                    subject_public_key_b64: self.key.public_key_b64.clone(),
                    current_cert: guard.cert.clone(),
                    current_chain: guard.chain.clone(),
                },
                guard.trusted_cas.clone(),
                guard.crls.clone(),
            )
        };

        let candidate = match renewer.renew(&ctx) {
            Ok(cred) => cred,
            Err(err) => {
                if !err.is_retryable() {
                    self.record_terminal_error(err.clone());
                }
                return Err(err);
            }
        };

        let now_secs = unix_now_secs();
        let verified = match verify_renewed_credential(
            &self.key,
            &self.baseline_cert,
            &self.baseline_chain,
            &ctx.current_cert,
            &pinned_cas,
            &existing_crls,
            &candidate,
            now_secs,
        ) {
            Ok(swap) => swap,
            Err(err) => {
                self.record_terminal_error(err.clone());
                return Err(err);
            }
        };

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.cert = verified.cert;
        guard.chain = verified.chain;
        if let Some(ca_pk) = verified.newly_pinned_ca {
            guard.trusted_cas.insert(ca_pk.actor_id.clone(), ca_pk);
        }
        if let Some(crl) = verified.verified_crl {
            guard
                .crls
                .retain(|existing| existing.issuer_id != crl.issuer_id);
            guard.crls.push(crl);
        }
        guard.renewal_count = guard.renewal_count.saturating_add(1);
        drop(guard);
        if let Some(ref on_rotated) = self.on_rotated {
            on_rotated();
        }
        Ok(RenewOutcome::Renewed)
    }

    pub(crate) fn spawn_background_loop(self: &Arc<Self>) -> (StopSignal, Option<JoinHandle<()>>) {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        if self.renewer.is_none() {
            return (stop, None);
        }
        let mgr = Arc::clone(self);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("ket-agent-cert-renew".into())
            .spawn(move || {
                let mut transient_attempts: usize = 0;
                loop {
                    if is_stopped(&stop_bg) {
                        return;
                    }
                    let (cert, terminal) = {
                        let guard = mgr
                            .state
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        (guard.cert.clone(), guard.terminal_error.clone())
                    };
                    if terminal.is_some() {
                        return;
                    }
                    let target = renewal_deadline(&cert, &mgr.config, true);
                    let now = SystemTime::now();
                    if let Ok(wait_for) = target.duration_since(now) {
                        if !wait_interruptible(&stop_bg, wait_for) {
                            return;
                        }
                        continue;
                    }

                    match mgr.renew_serialized(false) {
                        Ok(RenewOutcome::Renewed | RenewOutcome::NotDue) => {
                            transient_attempts = 0;
                        }
                        Err(err) if !err.is_retryable() => {
                            return;
                        }
                        Err(err) => {
                            transient_attempts = transient_attempts.saturating_add(1);
                            if let Some(max) = mgr.config.max_retries {
                                if transient_attempts > max {
                                    mgr.record_terminal_error(CertRenewalError::Permanent(
                                        format!(
                                        "Exceeded maximum certificate renewal retries ({max}): {}",
                                        err.message()
                                    ),
                                    ));
                                    return;
                                }
                            }
                            let mut delay =
                                renewal_backoff_with_jitter(&mgr.config, transient_attempts);
                            let expiry = UNIX_EPOCH + Duration::from_secs(cert.not_after);
                            if let Ok(until_expiry) = expiry.duration_since(SystemTime::now()) {
                                let capped = until_expiry / 2;
                                if capped >= mgr.config.initial_backoff && delay > capped {
                                    delay = capped;
                                }
                            }
                            if !wait_interruptible(&stop_bg, delay) {
                                return;
                            }
                        }
                    }
                }
            })
            .ok();
        (stop, handle)
    }
}

fn is_stopped(signal: &(Mutex<bool>, Condvar)) -> bool {
    *signal
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wait_interruptible(signal: &(Mutex<bool>, Condvar), duration: Duration) -> bool {
    let (lock, cvar) = signal;
    let guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *guard {
        return false;
    }
    let (guard, _) = cvar
        .wait_timeout_while(guard, duration, |stopped| !*stopped)
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    !*guard
}

pub(crate) fn signal_stop(signal: &(Mutex<bool>, Condvar)) {
    let (lock, cvar) = signal;
    let mut stopped = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *stopped = true;
    cvar.notify_all();
}

fn normalize_ca_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("CA URL must be a valid non-empty http:// or https:// URL".into());
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(format!(
            "CA URL '{trimmed}' must start with https:// or http://"
        ));
    }
    let normalized = trimmed
        .strip_suffix("/v1/ca/issue")
        .or_else(|| trimmed.strip_suffix("/v1/ca/delegate"))
        .unwrap_or(trimmed);
    Ok(normalized.to_owned())
}

fn build_ca_http_agent(timeout: Duration) -> Agent {
    let connect_timeout = timeout.min(Duration::from_secs(5));
    Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(connect_timeout))
        .timeout_global(Some(timeout))
        .build()
        .into()
}

fn resolve_org_repo(
    explicit_org: Option<&str>,
    explicit_repo: Option<&str>,
    cert: &ShortLivedCert,
) -> Result<(String, String), CertRenewalError> {
    if let (Some(org), Some(repo)) = (explicit_org, explicit_repo) {
        if !org.trim().is_empty() && !repo.trim().is_empty() {
            return Ok((org.trim().to_owned(), repo.trim().to_owned()));
        }
    }
    if let Some(scope) = &cert.scope {
        for ns in &scope.allowed_repos {
            if let Some((org, repo)) = ns.split_once('/') {
                if !org.is_empty() && !repo.is_empty() && !org.contains('*') && !repo.contains('*')
                {
                    return Ok((
                        explicit_org
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(org)
                            .to_owned(),
                        explicit_repo
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(repo)
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Err(CertRenewalError::Permanent(
        "Unable to determine org/repo for hosted CA renewal; set --ca-org and --ca-repo".into(),
    ))
}

fn extract_http_error_detail(body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(err) = val.get("error").and_then(Value::as_str) {
            return err.to_owned();
        }
        if let Some(msg) = val.get("message").and_then(Value::as_str) {
            return msg.to_owned();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "empty error body".into()
    } else {
        trimmed.chars().take(256).collect()
    }
}

fn message_indicates_revocation(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("cert_revoked")
        || lower.contains("actor_revoked")
        || lower.contains("denied_revoked")
        || lower.contains("is revoked")
        || lower.contains("been revoked")
        || lower.contains("revoked on")
        || lower.contains("revoked_by")
        || lower.contains("non-revoked actor")
        || lower.contains("excised")
}

fn message_indicates_transient(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("temporar")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("unavailable")
        || lower.contains("try again")
        || lower.contains("http 500")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("http 504")
        || lower.contains("http 429")
}

fn classify_http_error(label: &str, status: u16, body: &str) -> CertRenewalError {
    let detail = extract_http_error_detail(body);
    match status {
        401 | 403 => {
            if message_indicates_revocation(&detail) {
                CertRenewalError::Revoked(format!("{label} rejected with HTTP {status}: {detail}"))
            } else {
                CertRenewalError::Permanent(format!(
                    "{label} rejected with HTTP {status}: {detail}"
                ))
            }
        }
        408 | 429 | 500..=599 => {
            CertRenewalError::Transient(format!("{label} returned HTTP {status}: {detail}"))
        }
        _ => CertRenewalError::Permanent(format!("{label} returned HTTP {status}: {detail}")),
    }
}

fn classify_command_failure(
    label: &str,
    exit_code: Option<i32>,
    stderr: &str,
    stdout: &str,
) -> CertRenewalError {
    let combined = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let summary = if combined.is_empty() {
        format!("{label} exited with code {exit_code:?}")
    } else {
        format!("{label} failed (exit {exit_code:?}): {combined}")
    };
    if message_indicates_revocation(combined) {
        CertRenewalError::Revoked(summary)
    } else if exit_code == Some(EX_TEMPFAIL) || message_indicates_transient(combined) {
        CertRenewalError::Transient(summary)
    } else {
        CertRenewalError::Permanent(summary)
    }
}

struct CommandOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_command_with_timeout(
    argv: &[String],
    stdin_bytes: Option<&[u8]>,
    envs: &[(String, String)],
    timeout: Duration,
) -> Result<CommandOutput, CertRenewalError> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CertRenewalError::Permanent(format!("Failed to spawn '{}': {err}", argv[0]))
        } else {
            CertRenewalError::Transient(format!("Failed to spawn '{}': {err}", argv[0]))
        }
    })?;

    if let Some(payload) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
            let _ = stdin.flush();
        }
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(CertRenewalError::Transient(format!(
                        "Command '{}' timed out after {}s",
                        argv[0],
                        timeout.as_secs()
                    )));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(CertRenewalError::Transient(format!(
                    "Failed waiting on '{}': {err}",
                    argv[0]
                )));
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(CommandOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_crypto::{issue_signed_cert, sign_cert, sign_crl, CrlEntry};

    fn scoped_cert(
        ca: &ActorKeyPair,
        cert_id: &str,
        actor: &ActorKeyPair,
        not_before: u64,
        not_after: u64,
        allowed_nodes: Vec<String>,
        scope: CertScope,
    ) -> ShortLivedCert {
        sign_cert(
            ca,
            ShortLivedCert {
                cert_id: cert_id.into(),
                actor_id: actor.actor_id.clone(),
                issuer_id: ca.actor_id.clone(),
                not_before,
                not_after,
                subject_public_key_b64: actor.public_key_b64.clone(),
                allowed_nodes,
                scope: Some(scope),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn split_command_args_handles_quotes_and_rejects_unterminated() {
        let parsed =
            split_command_args(r#"ket cert issue 'agent one' --out "/tmp/a \"b\".json""#).unwrap();
        assert_eq!(
            parsed,
            vec![
                "ket",
                "cert",
                "issue",
                "agent one",
                "--out",
                r#"/tmp/a "b".json"#
            ]
        );
        assert!(split_command_args("ket 'unterminated").is_err());
        assert!(split_command_args("   ").is_err());
    }

    #[test]
    fn renewal_margin_handles_short_and_long_ttls() {
        let ca = ActorKeyPair::generate("ca").unwrap();
        let kp = ActorKeyPair::generate("agent").unwrap();
        let cfg = CertRenewalConfig::default();

        let long_cert = issue_signed_cert(
            &ca,
            "c1",
            "agent",
            &kp.public_key_b64,
            1000,
            4600,
            vec!["*".into()],
        )
        .unwrap();
        assert_eq!(
            compute_renewal_margin(&long_cert, &cfg),
            Duration::from_mins(5)
        );

        let mid_cert = issue_signed_cert(
            &ca,
            "c2",
            "agent",
            &kp.public_key_b64,
            1000,
            1900,
            vec!["*".into()],
        )
        .unwrap();
        assert_eq!(
            compute_renewal_margin(&mid_cert, &cfg),
            Duration::from_secs(180)
        );

        let short_cert = issue_signed_cert(
            &ca,
            "c3",
            "agent",
            &kp.public_key_b64,
            1000,
            1003,
            vec!["*".into()],
        )
        .unwrap();
        assert_eq!(
            compute_renewal_margin(&short_cert, &cfg),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn local_verification_rejects_tampered_wrong_pubkey_widened_scope_and_revoked_crl() {
        let ca = ActorKeyPair::generate("ca").unwrap();
        let other_ca = ActorKeyPair::generate("ca").unwrap();
        let agent = ActorKeyPair::generate("agent-1").unwrap();
        let other_agent = ActorKeyPair::generate("agent-1").unwrap();
        let now = unix_now_secs();
        let base_scope = CertScope {
            allowed_modules: vec!["m".into()],
            allowed_tracks: vec!["dev".into()],
            allowed_repos: vec!["acme/app".into()],
            ..CertScope::default()
        };
        let initial = scoped_cert(
            &ca,
            "cert-1",
            &agent,
            now.saturating_sub(2),
            now + 5,
            vec!["fn_m_*".into()],
            base_scope.clone(),
        );
        let mut pinned = BTreeMap::new();
        pinned.insert(ca.actor_id.clone(), ca.public_only());

        let valid_next = scoped_cert(
            &ca,
            "cert-2",
            &agent,
            now,
            now + 20,
            vec!["fn_m_*".into()],
            base_scope.clone(),
        );
        assert!(verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: valid_next.clone(),
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .is_ok());

        let mut tampered = valid_next.clone();
        tampered.issuer_signature = Some("AAAA".into());
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: tampered,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");

        let wrong_ca_cert = scoped_cert(
            &other_ca,
            "cert-bad-ca",
            &agent,
            now,
            now + 20,
            vec!["fn_m_*".into()],
            base_scope.clone(),
        );
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: wrong_ca_cert,
                chain: vec![],
                crl: None,
                ca_public_key: Some(other_ca.public_only()),
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");

        let wrong_pk_cert = scoped_cert(
            &ca,
            "cert-wrong-pk",
            &other_agent,
            now,
            now + 20,
            vec!["fn_m_*".into()],
            base_scope.clone(),
        );
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: wrong_pk_cert,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");

        let widened_scope = CertScope {
            allowed_modules: vec!["*".into()],
            ..base_scope.clone()
        };
        let widened_cert = scoped_cert(
            &ca,
            "cert-wide",
            &agent,
            now,
            now + 20,
            vec!["fn_m_*".into()],
            widened_scope,
        );
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: widened_cert,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");

        let revoking_crl = sign_crl(
            &ca,
            SignedCrl {
                version: 1,
                issuer_id: ca.actor_id.clone(),
                sequence: 2,
                issued_at: now.saturating_sub(1),
                next_update: now + 60,
                entries: vec![CrlEntry {
                    cert_id: "cert-1".into(),
                    actor_id: Some(agent.actor_id.clone()),
                    revoked_at: now.saturating_sub(1),
                    reason: "compromised".into(),
                    expires_at: None,
                    excise_history: false,
                }],
                issuer_signature: None,
            },
        )
        .unwrap();
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: valid_next,
                chain: vec![],
                crl: Some(revoking_crl),
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_revoked");

        let net_widened = scoped_cert(
            &ca,
            "cert-net-wide",
            &agent,
            now,
            now + 20,
            vec!["fn_m_*".into()],
            CertScope {
                allow_network_effects: true,
                ..base_scope.clone()
            },
        );
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: net_widened,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");

        let same_expiry = scoped_cert(
            &ca,
            "cert-same-exp",
            &agent,
            now,
            initial.not_after,
            vec!["fn_m_*".into()],
            base_scope,
        );
        let err = verify_renewed_credential(
            &agent,
            &initial,
            &[],
            &initial,
            &pinned,
            &[],
            &RenewedCredential {
                cert: same_expiry,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            },
            now,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "cert_renewal_failed");
    }

    type MockHandler = Box<
        dyn Fn(usize, &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError>
            + Send
            + Sync,
    >;

    struct MockRenewer {
        calls: std::sync::atomic::AtomicUsize,
        handler: MockHandler,
    }

    impl fmt::Debug for MockRenewer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MockRenewer")
                .field("calls", &self.call_count())
                .finish_non_exhaustive()
        }
    }

    impl MockRenewer {
        fn new(
            f: impl Fn(usize, &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
                handler: Box::new(f),
            })
        }

        fn call_count(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl CertRenewer for MockRenewer {
        fn renew(&self, ctx: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            (self.handler)(n, ctx)
        }
    }

    #[test]
    fn background_renewal_retries_transient_errors_and_rotates_atomically() {
        let ca = ActorKeyPair::generate("ca").unwrap();
        let agent = ActorKeyPair::generate("agent-bg").unwrap();
        let now = unix_now_secs();
        let scope = CertScope {
            allowed_modules: vec!["m".into()],
            allowed_tracks: vec!["dev".into()],
            ..CertScope::default()
        };
        let initial = scoped_cert(
            &ca,
            "bg-cert-1",
            &agent,
            now.saturating_sub(2),
            now + 2,
            vec!["*".into()],
            scope.clone(),
        );
        let ca_clone = ca.clone();
        let agent_clone = agent.clone();
        let scope_clone = scope;
        let renewer = MockRenewer::new(move |attempt, _ctx| {
            if attempt <= 2 {
                return Err(CertRenewalError::Transient(format!(
                    "simulated 503 attempt {attempt}"
                )));
            }
            let t = unix_now_secs();
            let cert = scoped_cert(
                &ca_clone,
                &format!("bg-cert-{attempt}"),
                &agent_clone,
                t.saturating_sub(1),
                t + 60,
                vec!["*".into()],
                scope_clone.clone(),
            );
            Ok(RenewedCredential {
                cert,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            })
        });
        let cfg = CertRenewalConfig::default()
            .with_trusted_ca(&ca)
            .with_margin(0.5, Duration::from_secs(10))
            .with_max_jitter(Duration::ZERO)
            .with_backoff(Duration::from_millis(20), Duration::from_millis(50), None);
        let signer = crate::AgentSigner::new(agent, initial)
            .unwrap()
            .with_cert_renewal(renewer.clone(), cfg);

        let deadline = Instant::now() + Duration::from_secs(5);
        while signer.renewal_count() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(signer.renewal_count() >= 1);
        assert!(renewer.call_count() >= 3);
        assert_eq!(signer.current_cert().cert_id, "bg-cert-3");
        assert!(signer.terminal_renewal_error().is_none());
    }

    #[test]
    fn revoked_and_tampered_renewals_fail_closed_without_infinite_retries() {
        let ca = ActorKeyPair::generate("ca").unwrap();
        let agent = ActorKeyPair::generate("agent-rev").unwrap();
        let now = unix_now_secs();
        let scope = CertScope {
            allowed_modules: vec!["m".into()],
            allowed_tracks: vec!["dev".into()],
            ..CertScope::default()
        };
        let initial = scoped_cert(
            &ca,
            "rev-cert-1",
            &agent,
            now.saturating_sub(2),
            now + 1,
            vec!["*".into()],
            scope,
        );

        let rev_renewer = MockRenewer::new(|_attempt, _ctx| {
            Err(CertRenewalError::Revoked("actor revoked by CA".into()))
        });
        let cfg = CertRenewalConfig::default()
            .with_trusted_ca(&ca)
            .with_margin(0.5, Duration::from_secs(10))
            .with_max_jitter(Duration::ZERO)
            .with_backoff(Duration::from_millis(10), Duration::from_millis(20), None);
        let signer = crate::AgentSigner::new(agent.clone(), initial.clone())
            .unwrap()
            .with_cert_renewal(rev_renewer.clone(), cfg.clone());

        let deadline = Instant::now() + Duration::from_secs(3);
        while signer.terminal_renewal_error().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(rev_renewer.call_count(), 1);
        assert_eq!(
            signer.terminal_renewal_error().unwrap().code(),
            "cert_revoked"
        );
        let forward_err = signer
            .forward(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": "ket_read", "arguments": { "symbol": "price" } }
                }),
                |_| unreachable!("revoked signer must fail closed before sending"),
            )
            .unwrap_err();
        assert!(forward_err.starts_with("cert_revoked:"), "{forward_err}");

        let ca_c = ca;
        let agent_c = agent.clone();
        let tampered_renewer = MockRenewer::new(move |_attempt, _ctx| {
            let t = unix_now_secs();
            let mut cert = issue_signed_cert(
                &ca_c,
                "tampered-2",
                &agent_c.actor_id,
                &agent_c.public_key_b64,
                t.saturating_sub(1),
                t + 60,
                vec!["*".into()],
            )
            .unwrap();
            cert.issuer_signature = Some("invalid-sig".into());
            Ok(RenewedCredential {
                cert,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            })
        });
        let signer_bad = crate::AgentSigner::new(agent, initial)
            .unwrap()
            .with_cert_renewal(tampered_renewer.clone(), cfg);
        let deadline = Instant::now() + Duration::from_secs(3);
        while signer_bad.terminal_renewal_error().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(tampered_renewer.call_count(), 1);
        assert_eq!(signer_bad.current_cert().cert_id, "rev-cert-1");
        assert_eq!(
            signer_bad.terminal_renewal_error().unwrap().code(),
            "cert_renewal_failed"
        );
    }

    #[test]
    fn on_demand_renewal_refreshes_expired_cert_synchronously_during_forward() {
        let ca = ActorKeyPair::generate("ca").unwrap();
        let agent = ActorKeyPair::generate("agent-sync").unwrap();
        let now = unix_now_secs();
        let expired = issue_signed_cert(
            &ca,
            "expired-1",
            &agent.actor_id,
            &agent.public_key_b64,
            now.saturating_sub(30),
            now.saturating_sub(5),
            vec!["*".into()],
        )
        .unwrap();
        let ca_c = ca.clone();
        let agent_c = agent.clone();
        let renewer = MockRenewer::new(move |_attempt, _ctx| {
            let t = unix_now_secs();
            let cert = issue_signed_cert(
                &ca_c,
                "fresh-sync-2",
                &agent_c.actor_id,
                &agent_c.public_key_b64,
                t.saturating_sub(1),
                t + 120,
                vec!["*".into()],
            )
            .unwrap();
            Ok(RenewedCredential {
                cert,
                chain: vec![],
                crl: None,
                ca_public_key: None,
            })
        });
        let cfg = CertRenewalConfig::default()
            .with_trusted_ca(&ca)
            .with_max_jitter(Duration::ZERO);
        let signer = crate::AgentSigner::new(agent, expired)
            .unwrap()
            .with_cert_renewal(renewer, cfg);
        let mut seen_cert_id = String::new();
        let resp = signer
            .forward(
                json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": { "name": "ket_read", "arguments": { "symbol": "price" } }
                }),
                |msg| {
                    seen_cert_id = msg["params"]["arguments"]["cert"]["certId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    Ok(json!({
                        "jsonrpc": "2.0",
                        "id": 7,
                        "result": { "content": [{ "type": "text", "text": "{\"ok\":true}" }], "isError": false }
                    }))
                },
            )
            .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(seen_cert_id, "fresh-sync-2");
    }
}
