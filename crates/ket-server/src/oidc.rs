//! OIDC/SSO JWT verification, JWKS resolution, ML-DSA-87 CA, and signed CRLs.
//!
//! Verifies real cryptographic JWT signatures (`EdDSA` / `ES256` / `RS256`) using `ring`
//! against pinned or HTTP-fetched JWKS key sets, maps GitHub Actions OIDC and
//! GitHub/Google/Okta SSO claims onto scoped tenant identities, enforces org-wide
//! `OrgCapabilityPolicy` guardrails, and mints offline-verifiable ML-DSA-87
//! [`ShortLivedCert`]s and [`SignedCrl`]s without ever holding client private keys.

use crate::outbox::{OutboxRetention, PendingRepoEvent, RepoSseEvent};
use crate::storage::{
    validate_identifier, validate_namespace, MetadataStore, OrgRecord, RepoRecord,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use ket_crypto::{
    allows_pattern, patterns_attenuate, prune_expired_crl_entries, sign_cert, sign_crl,
    sign_slsa_provenance_bundle, verify_cert_attenuation, verify_cert_chain_with_crl, ActorKeyPair,
    CapabilityPolicy, CertScope, CrlEntry, LogTipAttestation, PatchLogStore, ShortLivedCert,
    SignedCrl, SlsaProvenanceBundle, StatementSignature,
};
use ring::rand::SystemRandom;
use ring::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const DEFAULT_JWKS_TIMEOUT_SECS: u64 = 10;
const DEFAULT_JWKS_CONNECT_TIMEOUT_SECS: u64 = 5;
const DEFAULT_JWKS_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_OIDC_CLOCK_SKEW_SECS: u64 = 60;
const DEFAULT_CRL_TTL_SECS: u64 = 3600;

/// Error returned by the OIDC verifier or ML-DSA-87 CA service.
#[derive(Debug, Error)]
pub enum CaError {
    #[error("invalid OIDC token: {0}")]
    InvalidToken(String),
    #[error("untrusted OIDC issuer: {0}")]
    UntrustedIssuer(String),
    #[error("unauthorized scope or escalation: {0}")]
    Forbidden(String),
    #[error("invalid public key or request: {0}")]
    BadRequest(String),
    #[error("certificate invalid or revoked: {0}")]
    InvalidCert(String),
    #[error("internal CA error: {0}")]
    Internal(String),
}

/// JSON Web Key (RFC 7517) supporting OKP/Ed25519 (`EdDSA`), EC/P-256 (`ES256`), and RSA (`RS256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
}

/// JSON Web Key Set document (`{ "keys": [...] }`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

/// Pluggable JWKS source (pinned static keys or live HTTP(S) OIDC discovery).
pub trait JwksProvider: Send + Sync + fmt::Debug {
    fn get_jwks(&self) -> Result<JwksDocument, CaError>;
}

/// Static in-memory JWKS provider suitable for pinned keys and deterministic testing.
#[derive(Debug, Clone)]
pub struct StaticJwksProvider {
    jwks: JwksDocument,
}

impl StaticJwksProvider {
    /// Wrap a static [`JwksDocument`].
    pub const fn new(jwks: JwksDocument) -> Self {
        Self { jwks }
    }
}

impl JwksProvider for StaticJwksProvider {
    fn get_jwks(&self) -> Result<JwksDocument, CaError> {
        Ok(self.jwks.clone())
    }
}

/// Validate that a JWKS URI uses `https://` (or strict loopback `http://` when explicitly enabled).
pub fn validate_jwks_uri(uri: &str, allow_loopback_http: bool) -> Result<(), CaError> {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CaError::BadRequest("Invalid JWKS URI".into()));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(CaError::BadRequest(format!(
            "JWKS URI '{trimmed}' must use https://"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(CaError::BadRequest(format!(
            "JWKS URI '{trimmed}' has an invalid authority"
        )));
    }
    if is_https {
        return Ok(());
    }
    if !allow_loopback_http {
        return Err(CaError::BadRequest(format!(
            "Plaintext HTTP JWKS URI '{trimmed}' is forbidden; use https://"
        )));
    }
    let is_loopback = is_strict_loopback_authority(authority);
    if !is_loopback {
        return Err(CaError::BadRequest(format!(
            "Plaintext HTTP JWKS URI '{trimmed}' is only permitted for loopback hosts"
        )));
    }
    Ok(())
}

fn is_strict_loopback_authority(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

/// HTTP(S) JWKS provider that fetches and caches a remote JWKS URI with HTTPS enforcement and strict timeouts.
#[derive(Debug)]
pub struct HttpJwksProvider {
    jwks_uri: String,
    cache_ttl_secs: u64,
    allow_loopback_http: bool,
    timeout: Duration,
    cache: Mutex<Option<(u64, JwksDocument)>>,
}

impl HttpJwksProvider {
    /// Create an HTTPS-only JWKS provider targeting `jwks_uri` with cache TTL `cache_ttl_secs`.
    pub fn new(jwks_uri: impl Into<String>, cache_ttl_secs: u64) -> Self {
        Self {
            jwks_uri: jwks_uri.into(),
            cache_ttl_secs,
            allow_loopback_http: false,
            timeout: Duration::from_secs(DEFAULT_JWKS_TIMEOUT_SECS),
            cache: Mutex::new(None),
        }
    }

    /// Explicitly allow plaintext `http://` ONLY for strict loopback hosts (`127.0.0.1`, `[::1]`, `localhost`)
    /// in local development or integration tests.
    #[must_use]
    pub const fn with_allow_loopback_http(mut self, allow: bool) -> Self {
        self.allow_loopback_http = allow;
        self
    }

    /// Override the global HTTP request timeout used for JWKS fetches.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl JwksProvider for HttpJwksProvider {
    fn get_jwks(&self) -> Result<JwksDocument, CaError> {
        validate_jwks_uri(&self.jwks_uri, self.allow_loopback_http)?;
        let now = unix_now();
        {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((fetched_at, ref doc)) = *guard {
                if now.saturating_sub(fetched_at) <= self.cache_ttl_secs {
                    return Ok(doc.clone());
                }
            }
        }
        let connect_timeout = self
            .timeout
            .min(Duration::from_secs(DEFAULT_JWKS_CONNECT_TIMEOUT_SECS));
        let agent_cfg = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .timeout_connect(Some(connect_timeout))
            .max_redirects(0)
            .build();
        let agent: ureq::Agent = agent_cfg.into();
        let mut resp = agent
            .get(&self.jwks_uri)
            .call()
            .map_err(|e| CaError::Internal(format!("JWKS fetch {}: {e}", self.jwks_uri)))?;
        let doc: JwksDocument = resp
            .body_mut()
            .read_json()
            .map_err(|e| CaError::Internal(format!("Invalid JWKS JSON: {e}")))?;
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some((now, doc.clone()));
        Ok(doc)
    }
}

/// Supported OIDC / SSO identity provider claim mapping profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcProviderKind {
    GitHubActions,
    GitHubSso,
    GoogleSso,
    OktaSso,
    GenericOidc,
}

/// Policy mapping rule matching a JWT claim value (string or string-array membership).
///
/// Multiple matching rules combine monotonically via policy intersection, logical OR on
/// `require_approval`, and set intersection on repo/track/module allowlists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OidcClaimPolicyRule {
    pub claim_key: String,
    pub claim_value: String,
    pub policy_ceiling: CapabilityPolicy,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    #[serde(default)]
    pub allowed_tracks: Vec<String>,
    #[serde(default)]
    pub allowed_modules: Vec<String>,
    #[serde(default)]
    pub allowed_read_modules: Vec<String>,
    #[serde(default)]
    pub allowed_secret_scopes: Vec<String>,
}

/// Configuration for a trusted OIDC / SSO identity provider registered with the CA.
#[derive(Clone)]
pub struct OidcProviderConfig {
    pub provider_id: String,
    pub kind: OidcProviderKind,
    pub issuer: String,
    pub audience: String,
    /// Exact verified subject IDs. An explicit empty list denies all subjects.
    pub allowed_subjects: Option<Vec<String>>,
    pub default_org: String,
    pub default_policy_ceiling: CapabilityPolicy,
    pub default_require_approval: bool,
    pub allowed_repos: Vec<String>,
    /// Required immutable GitHub `repository_owner_id` allowlist for `GitHubActions` providers.
    pub allowed_repository_owner_ids: Vec<String>,
    /// Optional explicit `<org>/<repo>` -> immutable GitHub `repository_id` bindings.
    pub repo_id_bindings: BTreeMap<String, String>,
    pub claim_rules: Vec<OidcClaimPolicyRule>,
    pub clock_skew_secs: u64,
    pub jwks_provider: Arc<dyn JwksProvider>,
}

impl fmt::Debug for OidcProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProviderConfig")
            .field("provider_id", &self.provider_id)
            .field("kind", &self.kind)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("default_org", &self.default_org)
            .field("allowed_repos", &self.allowed_repos)
            .field(
                "allowed_repository_owner_ids",
                &self.allowed_repository_owner_ids,
            )
            .finish_non_exhaustive()
    }
}

const fn default_oidc_clock_skew_secs() -> u64 {
    DEFAULT_OIDC_CLOCK_SKEW_SECS
}

/// Serializable OIDC/SSO provider bootstrap configuration loaded from `--oidc-config` JSON files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcProviderBootstrapConfig {
    pub provider_id: String,
    pub kind: OidcProviderKind,
    pub issuer: String,
    pub audience: String,
    /// Exact verified subject IDs. An explicit empty list denies all subjects.
    #[serde(default)]
    pub allowed_subjects: Option<Vec<String>>,
    pub default_org: String,
    #[serde(default)]
    pub default_policy_ceiling: CapabilityPolicy,
    #[serde(default)]
    pub default_require_approval: bool,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
    #[serde(default)]
    pub allowed_repository_owner_ids: Vec<String>,
    #[serde(default)]
    pub repo_id_bindings: BTreeMap<String, String>,
    #[serde(default)]
    pub claim_rules: Vec<OidcClaimPolicyRule>,
    #[serde(default = "default_oidc_clock_skew_secs")]
    pub clock_skew_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_jwks: Option<JwksDocument>,
}

impl OidcProviderBootstrapConfig {
    /// Validate and convert this serializable config into a runtime [`OidcProviderConfig`].
    pub fn into_provider_config(self) -> Result<OidcProviderConfig, CaError> {
        if self.provider_id.trim().is_empty() {
            return Err(CaError::BadRequest(
                "OIDC provider config providerId must not be empty".into(),
            ));
        }
        if self.issuer.trim().is_empty() {
            return Err(CaError::BadRequest(format!(
                "OIDC provider '{}' issuer must not be empty",
                self.provider_id
            )));
        }
        if self.audience.trim().is_empty() {
            return Err(CaError::BadRequest(format!(
                "OIDC provider '{}' audience must not be empty",
                self.provider_id
            )));
        }
        validate_identifier(&self.default_org, "org").map_err(|e| {
            CaError::BadRequest(format!("OIDC provider '{}': {e}", self.provider_id))
        })?;
        let jwks_provider: Arc<dyn JwksProvider> = match (self.jwks_uri, self.static_jwks) {
            (Some(_), Some(_)) => {
                return Err(CaError::BadRequest(format!(
                    "OIDC provider '{}' must specify either jwksUri or staticJwks, not both",
                    self.provider_id
                )));
            }
            (None, None) => {
                return Err(CaError::BadRequest(format!(
                    "OIDC provider '{}' must specify either jwksUri or staticJwks",
                    self.provider_id
                )));
            }
            (Some(uri), None) => {
                validate_jwks_uri(&uri, self.allow_loopback_http)?;
                let ttl = self
                    .jwks_cache_ttl_secs
                    .unwrap_or(DEFAULT_JWKS_CACHE_TTL_SECS);
                Arc::new(
                    HttpJwksProvider::new(uri, ttl)
                        .with_allow_loopback_http(self.allow_loopback_http),
                )
            }
            (None, Some(doc)) => {
                if doc.keys.is_empty() {
                    return Err(CaError::BadRequest(format!(
                        "OIDC provider '{}' staticJwks must contain at least one key",
                        self.provider_id
                    )));
                }
                Arc::new(StaticJwksProvider::new(doc))
            }
        };

        Ok(OidcProviderConfig {
            provider_id: self.provider_id,
            kind: self.kind,
            issuer: self.issuer,
            audience: self.audience,
            allowed_subjects: self.allowed_subjects,
            default_org: self.default_org,
            default_policy_ceiling: self.default_policy_ceiling,
            default_require_approval: self.default_require_approval,
            allowed_repos: self.allowed_repos,
            allowed_repository_owner_ids: self.allowed_repository_owner_ids,
            repo_id_bindings: self.repo_id_bindings,
            claim_rules: self.claim_rules,
            clock_skew_secs: self.clock_skew_secs,
            jwks_provider,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OidcBootstrapFileFormat {
    List(Vec<OidcProviderBootstrapConfig>),
    Wrapper {
        providers: Vec<OidcProviderBootstrapConfig>,
    },
}

/// Parse an OIDC bootstrap JSON document (either a JSON array or `{"providers": [...]}`).
pub fn parse_oidc_providers_json(raw: &str) -> Result<Vec<OidcProviderConfig>, String> {
    let parsed: OidcBootstrapFileFormat =
        serde_json::from_str(raw).map_err(|e| format!("Invalid OIDC provider config JSON: {e}"))?;
    let items = match parsed {
        OidcBootstrapFileFormat::List(v) | OidcBootstrapFileFormat::Wrapper { providers: v } => v,
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(item.into_provider_config().map_err(|e| e.to_string())?);
    }
    Ok(out)
}

/// Load and validate OIDC provider bootstrap definitions from a JSON file path.
pub fn load_oidc_providers_from_path(
    path: &std::path::Path,
) -> Result<Vec<OidcProviderConfig>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read OIDC config {}: {e}", path.display()))?;
    parse_oidc_providers_json(&raw)
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Cryptographically verified JWT claims and mapped Ket actor identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcClaims {
    pub issuer: String,
    pub subject: String,
    pub audience: Vec<String>,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub actor_id: String,
    pub org: String,
    pub mapped_repos: Vec<String>,
    pub repository_id: Option<String>,
    pub repository_owner_id: Option<String>,
    pub raw_claims: Value,
}

/// Verify a compact JWS JWT (`header.payload.signature`) against `jwks`, validating
/// cryptographic signature (`EdDSA`, `ES256`, or `RS256`), `iss`, `aud`, `exp`, `nbf`, and `sub`.
pub fn verify_jwt_with_jwks(
    token: &str,
    expected_issuer: &str,
    expected_audience: &str,
    jwks: &JwksDocument,
    now_unix: u64,
    clock_skew_secs: u64,
) -> Result<Value, CaError> {
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(CaError::InvalidToken("missing JWT header".into()));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(CaError::InvalidToken("missing JWT payload".into()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(CaError::InvalidToken("missing JWT signature".into()));
    };
    if parts.next().is_some() {
        return Err(CaError::InvalidToken(
            "unexpected trailing JWT segments".into(),
        ));
    }

    let header_bytes = B64URL
        .decode(header_b64)
        .map_err(|e| CaError::InvalidToken(format!("invalid header base64url: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| CaError::InvalidToken(format!("invalid header JSON: {e}")))?;
    if !matches!(header.alg.as_str(), "EdDSA" | "ES256" | "RS256") {
        return Err(CaError::InvalidToken(format!(
            "unsupported JWT alg '{}'",
            header.alg
        )));
    }

    let sig_bytes = B64URL
        .decode(sig_b64)
        .map_err(|e| CaError::InvalidToken(format!("invalid signature base64url: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let candidate_keys: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| match (&header.kid, &k.kid) {
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .collect();
    if candidate_keys.is_empty() {
        return Err(CaError::InvalidToken(
            "no matching JWK found for kid".into(),
        ));
    }

    let mut verified = false;
    for jwk in candidate_keys {
        if let Some(ref jwk_alg) = jwk.alg {
            if jwk_alg != &header.alg {
                continue;
            }
        }
        if verify_jwk_signature(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes) {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(CaError::InvalidToken(
            "JWT cryptographic signature verification failed".into(),
        ));
    }

    let payload_bytes = B64URL
        .decode(payload_b64)
        .map_err(|e| CaError::InvalidToken(format!("invalid payload base64url: {e}")))?;
    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CaError::InvalidToken(format!("invalid payload JSON: {e}")))?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| CaError::InvalidToken("missing iss claim".into()))?;
    if iss != expected_issuer {
        return Err(CaError::UntrustedIssuer(format!(
            "issuer '{iss}' does not match expected '{expected_issuer}'"
        )));
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CaError::InvalidToken("missing or empty sub claim".into()))?;
    let _ = sub;

    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == expected_audience,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected_audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(CaError::InvalidToken(format!(
            "JWT aud does not contain expected audience '{expected_audience}'"
        )));
    }

    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| CaError::InvalidToken("missing exp claim".into()))?;
    if now_unix > exp.saturating_add(clock_skew_secs) {
        return Err(CaError::InvalidToken("JWT has expired".into()));
    }

    if let Some(nbf) = claims.get("nbf").and_then(Value::as_u64) {
        if now_unix.saturating_add(clock_skew_secs) < nbf {
            return Err(CaError::InvalidToken("JWT is not yet valid (nbf)".into()));
        }
    }

    Ok(claims)
}

fn verify_jwk_signature(alg: &str, jwk: &Jwk, message: &[u8], sig: &[u8]) -> bool {
    match alg {
        "EdDSA" => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return false;
            }
            let Some(x_b64) = jwk.x.as_deref() else {
                return false;
            };
            let Ok(pk_bytes) = B64URL.decode(x_b64) else {
                return false;
            };
            UnparsedPublicKey::new(&signature::ED25519, &pk_bytes)
                .verify(message, sig)
                .is_ok()
        }
        "ES256" => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (B64URL.decode(x_b64), B64URL.decode(y_b64)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &uncompressed)
                .verify(message, sig)
                .is_ok()
        }
        "RS256" => {
            if jwk.kty != "RSA" {
                return false;
            }
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (B64URL.decode(n_b64), B64URL.decode(e_b64)) else {
                return false;
            };
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok()
        }
        _ => false,
    }
}

fn claim_matches(claims: &Value, key: &str, expected: &str) -> bool {
    match claims.get(key) {
        Some(Value::String(s)) => s == expected,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn sanitize_actor_fragment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn extract_claim_id(claims: &Value, key: &str) -> Option<String> {
    match claims.get(key) {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(Value::Number(n)) => n.as_u64().filter(|v| *v > 0).map(|v| v.to_string()),
        _ => None,
    }
}

fn validate_github_actions_audience(audience: &str) -> Result<(), CaError> {
    let trimmed = audience.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.starts_with("https://github.com/")
        || trimmed.starts_with("http://github.com/")
    {
        return Err(CaError::Forbidden(format!(
            "GitHubActions OIDC provider must configure a server-specific audience (got '{trimmed}')"
        )));
    }
    Ok(())
}

struct MappedProviderClaims {
    verified: VerifiedOidcClaims,
    ceiling: CapabilityPolicy,
    require_approval: bool,
    mapped_repos: Vec<String>,
    mapped_tracks: Vec<String>,
    mapped_modules: Vec<String>,
}

fn map_provider_claims(
    provider: &OidcProviderConfig,
    claims: &Value,
) -> Result<MappedProviderClaims, CaError> {
    let iss = claims["iss"].as_str().unwrap_or_default().to_string();
    let sub = claims["sub"].as_str().unwrap_or_default().to_string();
    if provider
        .allowed_subjects
        .as_ref()
        .is_some_and(|ids| sub.trim().is_empty() || !ids.contains(&sub))
    {
        return Err(CaError::Forbidden(
            "Subject outside provider allowlist".into(),
        ));
    }
    let aud = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    };
    let exp = claims["exp"].as_u64().unwrap_or(0);
    let nbf = claims.get("nbf").and_then(Value::as_u64);

    let (actor_id, org, mut mapped_repos, repository_id, repository_owner_id) = match provider.kind
    {
        OidcProviderKind::GitHubActions => {
            validate_github_actions_audience(&provider.audience)?;
            let repo_full = claims
                .get("repository")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CaError::InvalidToken(
                        "GitHub Actions OIDC token missing 'repository' claim".into(),
                    )
                })?;
            let (repo_org, _repo_name) = validate_namespace(repo_full).map_err(|_| {
                CaError::InvalidToken(format!(
                    "Malformed GitHub Actions 'repository' claim '{repo_full}'"
                ))
            })?;
            let repo_id = extract_claim_id(claims, "repository_id").ok_or_else(|| {
                CaError::InvalidToken(
                    "GitHub Actions OIDC token missing immutable 'repository_id' claim".into(),
                )
            })?;
            let repo_owner_id =
                extract_claim_id(claims, "repository_owner_id").ok_or_else(|| {
                    CaError::InvalidToken(
                        "GitHub Actions OIDC token missing immutable 'repository_owner_id' claim"
                            .into(),
                    )
                })?;
            if provider.allowed_repository_owner_ids.is_empty()
                || !provider
                    .allowed_repository_owner_ids
                    .iter()
                    .any(|id| id == &repo_owner_id)
            {
                return Err(CaError::Forbidden(format!(
                    "GitHub Actions repository_owner_id '{repo_owner_id}' is not authorized by provider '{}'",
                    provider.provider_id
                )));
            }
            if !provider.repo_id_bindings.is_empty() {
                match provider.repo_id_bindings.get(repo_full) {
                    Some(expected_id) if expected_id == &repo_id => {}
                    Some(expected_id) => {
                        return Err(CaError::Forbidden(format!(
                            "GitHub Actions repository_id '{repo_id}' does not match bound id '{expected_id}' for '{repo_full}'"
                        )));
                    }
                    None => {
                        return Err(CaError::Forbidden(format!(
                            "GitHub Actions repository '{repo_full}' (id '{repo_id}') is not bound in provider '{}'",
                            provider.provider_id
                        )));
                    }
                }
            }
            let intersected = intersect_patterns(&provider.allowed_repos, &[repo_full.to_string()]);
            if intersected.is_empty() {
                return Err(CaError::Forbidden(format!(
                    "GitHub Actions repository '{repo_full}' is outside provider allowedRepos"
                )));
            }
            let gha_actor = claims.get("actor").and_then(Value::as_str).unwrap_or(&sub);
            let actor = format!(
                "gha:{}:{}:{}",
                sanitize_actor_fragment(&repo_owner_id),
                sanitize_actor_fragment(&repo_id),
                sanitize_actor_fragment(gha_actor)
            );
            (
                actor,
                repo_org,
                intersected,
                Some(repo_id),
                Some(repo_owner_id),
            )
        }
        OidcProviderKind::GitHubSso => {
            let login = claims
                .get("preferred_username")
                .or_else(|| claims.get("login"))
                .or_else(|| claims.get("email"))
                .and_then(Value::as_str)
                .unwrap_or(&sub);
            (
                format!("github:{}", sanitize_actor_fragment(login)),
                provider.default_org.clone(),
                provider.allowed_repos.clone(),
                None,
                None,
            )
        }
        OidcProviderKind::GoogleSso => {
            let email = claims.get("email").and_then(Value::as_str).unwrap_or(&sub);
            (
                format!("google:{}", sanitize_actor_fragment(email)),
                provider.default_org.clone(),
                provider.allowed_repos.clone(),
                None,
                None,
            )
        }
        OidcProviderKind::OktaSso => {
            let user = claims
                .get("preferred_username")
                .or_else(|| claims.get("email"))
                .and_then(Value::as_str)
                .unwrap_or(&sub);
            (
                format!("okta:{}", sanitize_actor_fragment(user)),
                provider.default_org.clone(),
                provider.allowed_repos.clone(),
                None,
                None,
            )
        }
        OidcProviderKind::GenericOidc => (
            format!("oidc:{}", sanitize_actor_fragment(&sub)),
            provider.default_org.clone(),
            provider.allowed_repos.clone(),
            None,
            None,
        ),
    };

    let mut ceiling = provider.default_policy_ceiling.clone();
    let mut require_approval = provider.default_require_approval;
    let mut mapped_tracks = vec!["*".to_string()];
    let mut mapped_modules = vec!["*".to_string()];
    for rule in &provider.claim_rules {
        if claim_matches(claims, &rule.claim_key, &rule.claim_value) {
            ceiling = intersect_policies(&ceiling, &rule.policy_ceiling);
            require_approval |= rule.require_approval;
            if !rule.allowed_repos.is_empty() {
                mapped_repos = intersect_patterns(&mapped_repos, &rule.allowed_repos);
            }
            if !rule.allowed_tracks.is_empty() {
                mapped_tracks = intersect_patterns(&mapped_tracks, &rule.allowed_tracks);
            }
            if !rule.allowed_modules.is_empty() {
                mapped_modules = intersect_patterns(&mapped_modules, &rule.allowed_modules);
            }
            if !rule.allowed_read_modules.is_empty() {
                ceiling.allowed_read_modules =
                    intersect_patterns(&ceiling.allowed_read_modules, &rule.allowed_read_modules);
            }
            if !rule.allowed_secret_scopes.is_empty() {
                ceiling.allowed_secret_scopes =
                    intersect_patterns(&ceiling.allowed_secret_scopes, &rule.allowed_secret_scopes);
            }
        }
    }

    let verified = VerifiedOidcClaims {
        issuer: iss,
        subject: sub,
        audience: aud,
        exp,
        nbf,
        actor_id,
        org,
        mapped_repos: mapped_repos.clone(),
        repository_id,
        repository_owner_id,
        raw_claims: claims.clone(),
    };
    Ok(MappedProviderClaims {
        verified,
        ceiling,
        require_approval,
        mapped_repos,
        mapped_tracks,
        mapped_modules,
    })
}

/// Request payload for `POST /v1/ca/issue` to exchange an OIDC token for a short-lived ML-DSA-87 cert.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcIssueRequest {
    pub id_token: String,
    pub subject_public_key_b64: String,
    pub org: String,
    pub repo: String,
    #[serde(default = "default_requested_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "default_star_nodes")]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub requested_scope: CertScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id_hint: Option<String>,
}

const fn default_requested_ttl() -> u64 {
    900
}

fn default_star_nodes() -> Vec<String> {
    vec!["*".to_string()]
}

/// Response returned by `POST /v1/ca/issue`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcIssueResponse {
    pub cert: ShortLivedCert,
    pub ca_public_key: ActorKeyPair,
    pub crl: SignedCrl,
}

/// Request payload for `POST /v1/ca/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeCertRequest {
    pub cert_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default = "default_revoke_reason")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub excise_history: bool,
}

fn default_revoke_reason() -> String {
    "revoked_by_ca".to_string()
}

/// Request payload for `POST /v1/ca/delegate` (attenuated agent sub-delegation without hardcoded human-only gates).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubDelegateRequest {
    pub parent_cert: ShortLivedCert,
    /// Client-created child certificate signed by the parent's ML-DSA-87 key.
    pub child_cert: ShortLivedCert,
    /// Optional ancestor chain when `parent_cert` is itself a delegated certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain: Vec<ShortLivedCert>,
}

#[derive(Debug, Clone)]
struct IssuedCertMeta {
    certificate: ShortLivedCert,
    org: Option<String>,
    actor_id: String,
    not_after: u64,
}

/// Hosted ML-DSA-87 Certificate Authority and OIDC/SSO verifier.
pub struct CaService {
    ca_keys: ActorKeyPair,
    providers: RwLock<Vec<OidcProviderConfig>>,
    metadata: Arc<dyn MetadataStore>,
    crl: Mutex<SignedCrl>,
    delegated_certs: Mutex<BTreeMap<String, ShortLivedCert>>,
    issued_cert_meta: Mutex<BTreeMap<String, IssuedCertMeta>>,
}

impl fmt::Debug for CaService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaService")
            .field("ca_id", &self.ca_keys.actor_id)
            .finish_non_exhaustive()
    }
}

impl CaService {
    /// Initialize a CA service with an ML-DSA-87 root keypair and durable [`MetadataStore`].
    pub fn new(
        ca_keys: ActorKeyPair,
        providers: Vec<OidcProviderConfig>,
        metadata: Arc<dyn MetadataStore>,
    ) -> Result<Self, CaError> {
        ca_keys.validate_public().map_err(CaError::BadRequest)?;
        if ca_keys.private_key_b64.is_none() {
            return Err(CaError::Internal(
                "CA keypair must contain a private ML-DSA-87 signing key".into(),
            ));
        }
        let now = unix_now();
        let _lock = metadata
            .coordination()
            .map(|c| c.lock("/crl"))
            .transpose()
            .map_err(|e| CaError::Internal(e.to_string()))?;
        let initial_crl = match metadata
            .load_crl()
            .map_err(|e| CaError::Internal(e.to_string()))?
        {
            Some(ref existing)
                if metadata.coordination().is_some()
                    && !ket_crypto::verify_crl_signature(&ca_keys, existing) =>
            {
                return Err(CaError::Internal(
                    "shared CRL requires matching CA keys".into(),
                ))
            }
            Some(existing)
                if existing.issuer_id == ca_keys.actor_id && now <= existing.next_update =>
            {
                existing
            }
            Some(existing) if existing.issuer_id == ca_keys.actor_id => {
                let mut entries = existing.entries;
                prune_expired_crl_entries(&mut entries, now);
                let refreshed = sign_crl(
                    &ca_keys,
                    SignedCrl {
                        version: 1,
                        issuer_id: ca_keys.actor_id.clone(),
                        sequence: existing.sequence.saturating_add(1),
                        issued_at: now,
                        next_update: now + DEFAULT_CRL_TTL_SECS,
                        entries,
                        issuer_signature: None,
                    },
                )
                .map_err(CaError::Internal)?;
                metadata
                    .save_crl(refreshed.clone())
                    .map_err(|e| CaError::Internal(e.to_string()))?;
                refreshed
            }
            _ => {
                let fresh = sign_crl(
                    &ca_keys,
                    SignedCrl {
                        version: 1,
                        issuer_id: ca_keys.actor_id.clone(),
                        sequence: 1,
                        issued_at: now,
                        next_update: now + DEFAULT_CRL_TTL_SECS,
                        entries: Vec::new(),
                        issuer_signature: None,
                    },
                )
                .map_err(CaError::Internal)?;
                metadata
                    .save_crl(fresh.clone())
                    .map_err(|e| CaError::Internal(e.to_string()))?;
                fresh
            }
        };
        let loaded_delegated = metadata
            .load_delegated_certs()
            .map_err(|e| CaError::Internal(e.to_string()))?;
        let mut delegated_map = BTreeMap::new();
        let mut meta_map = BTreeMap::new();
        for cert in loaded_delegated {
            let org = infer_org_from_cert(&cert);
            meta_map.insert(
                cert.cert_id.clone(),
                IssuedCertMeta {
                    certificate: cert.clone(),
                    org,
                    actor_id: cert.actor_id.clone(),
                    not_after: cert.not_after,
                },
            );
            delegated_map.insert(cert.cert_id.clone(), cert);
        }
        Ok(Self {
            ca_keys,
            providers: RwLock::new(providers),
            metadata,
            crl: Mutex::new(initial_crl),
            delegated_certs: Mutex::new(delegated_map),
            issued_cert_meta: Mutex::new(meta_map),
        })
    }

    fn refresh_certificates(&self) -> Result<(), CaError> {
        let certs = self
            .metadata
            .load_delegated_certs()
            .map_err(|e| CaError::Internal(e.to_string()))?;
        let mut delegated = self
            .delegated_certs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut issued = self
            .issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for cert in certs {
            issued
                .entry(cert.cert_id.clone())
                .or_insert_with(|| IssuedCertMeta {
                    certificate: cert.clone(),
                    org: infer_org_from_cert(&cert),
                    actor_id: cert.actor_id.clone(),
                    not_after: cert.not_after,
                });
            delegated.insert(cert.cert_id.clone(), cert);
        }
        Ok(())
    }

    pub(crate) fn certificate(&self, id: &str) -> Option<ShortLivedCert> {
        self.refresh_certificates().ok()?;
        self.issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|meta| meta.certificate.clone())
    }

    /// Resolve the organization associated with a previously issued or delegated certificate ID.
    pub fn cert_org(&self, cert_id: &str) -> Option<String> {
        let _ = self.refresh_certificates();
        self.issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(cert_id)
            .and_then(|m| m.org.clone())
    }

    pub(crate) fn inspect_crl_and_cert(
        &self,
        cert_id: &str,
    ) -> Result<(SignedCrl, Option<ShortLivedCert>, Option<String>), CaError> {
        self.refresh_certificates()?;
        let crl = self.checked_crl()?;
        let (cert, org) = self
            .issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(cert_id)
            .map_or((None, None), |meta| {
                (Some(meta.certificate.clone()), meta.org.clone())
            });
        Ok((crl, cert, org))
    }

    /// Return `true` when this CA has issued or registered any certificate for `actor_id`.
    pub fn has_issued_cert_for_actor(&self, actor_id: &str) -> bool {
        self.issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|m| m.actor_id == actor_id)
    }

    pub(crate) fn cert_scoped_in_repo(&self, actor: &str, namespace: &str) -> bool {
        self.issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|meta| {
                meta.actor_id == actor
                    && meta.certificate.scope.as_ref().is_some_and(|scope| {
                        ket_crypto::allows_pattern(&scope.allowed_repos, namespace)
                    })
            })
    }

    /// Register an additional OIDC/SSO identity provider at runtime.
    pub fn register_provider(&self, provider: OidcProviderConfig) {
        self.providers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(provider);
    }

    /// Return the CA's public-only ML-DSA-87 keypair for offline verifiers.
    pub fn ca_public_key(&self) -> ActorKeyPair {
        self.ca_keys.public_only()
    }

    /// Sign an audit log tip with the hosted CA's ML-DSA-87 signing key.
    pub fn sign_log_tip(&self, log: &PatchLogStore) -> Result<LogTipAttestation, CaError> {
        log.sign_tip(&self.ca_keys).map_err(CaError::Internal)
    }

    /// Sign the canonical in-toto Statement digest of a SLSA v1.0 provenance bundle
    /// with the hosted CA's ML-DSA-87 signing key.
    pub fn sign_provenance_bundle(
        &self,
        bundle: &mut SlsaProvenanceBundle,
    ) -> Result<StatementSignature, CaError> {
        sign_slsa_provenance_bundle(bundle, &self.ca_keys).map_err(CaError::Internal)
    }

    /// Return the latest ML-DSA-87 signed CRL, refreshing and pruning expired entries when stale.
    pub fn current_crl(&self) -> SignedCrl {
        self.checked_crl().unwrap_or_else(|_| {
            self.crl
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    fn shared_crl(&self, cached: Option<&SignedCrl>) -> Result<Option<SignedCrl>, CaError> {
        let Some(crl) = self
            .metadata
            .load_crl()
            .map_err(|e| CaError::Internal(e.to_string()))?
        else {
            if self.metadata.coordination().is_some() {
                return Err(CaError::Internal("missing shared CRL".into()));
            }
            return Ok(None);
        };
        if let Some(cached) = cached {
            if crl.sequence == cached.sequence
                && crl.issuer_signature == cached.issuer_signature
                && crl.issuer_id == self.ca_keys.actor_id
            {
                return Ok(Some(cached.clone()));
            }
        }
        if !ket_crypto::verify_crl_signature(&self.ca_keys, &crl) {
            return Err(CaError::Internal("invalid shared CRL".into()));
        }
        Ok(Some(crl))
    }

    pub(crate) fn checked_crl(&self) -> Result<SignedCrl, CaError> {
        let cached_snapshot = self
            .crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(latest) = self.shared_crl(Some(&cached_snapshot))? {
            if latest.next_update > unix_now() && latest.next_update >= latest.issued_at {
                if latest.sequence != cached_snapshot.sequence {
                    *self
                        .crl
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = latest.clone();
                }
                return Ok(latest);
            }
        }
        let _lock = self
            .metadata
            .coordination()
            .map(|c| c.lock("/crl"))
            .transpose()
            .map_err(|e| CaError::Internal(e.to_string()))?;
        let mut guard = self
            .crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(crl) = self.shared_crl(Some(&*guard))? {
            *guard = crl;
        }
        let now = unix_now();
        if now >= guard.next_update || guard.next_update < guard.issued_at {
            let mut entries = guard.entries.clone();
            prune_expired_crl_entries(&mut entries, now);
            let next = SignedCrl {
                version: 1,
                issuer_id: self.ca_keys.actor_id.clone(),
                sequence: guard.sequence.saturating_add(1),
                issued_at: now,
                next_update: now + DEFAULT_CRL_TTL_SECS,
                entries,
                issuer_signature: None,
            };
            if let Ok(signed) = sign_crl(&self.ca_keys, next) {
                self.metadata
                    .save_crl(signed.clone())
                    .map_err(|e| CaError::Internal(e.to_string()))?;
                *guard = signed;
            }
        }
        Ok(guard.clone())
    }

    /// Verify an OIDC JWT and mint a scoped, offline-verifiable ML-DSA-87 [`ShortLivedCert`].
    pub fn issue_from_oidc(
        &self,
        req: &OidcIssueRequest,
        org: &OrgRecord,
        repo: &RepoRecord,
        now_unix: u64,
    ) -> Result<OidcIssueResponse, CaError> {
        self.issue_from_oidc_with_events(
            req,
            org,
            repo,
            now_unix,
            |_| Vec::new(),
            OutboxRetention::default(),
        )
        .map(|(resp, _)| resp)
    }

    /// Verify an OIDC JWT, mint a scoped [`ShortLivedCert`], and persist the certificate together
    /// with derived outbox events atomically.
    pub fn issue_from_oidc_with_events(
        &self,
        req: &OidcIssueRequest,
        org: &OrgRecord,
        repo: &RepoRecord,
        now_unix: u64,
        build_events: impl FnOnce(&ShortLivedCert) -> Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OidcIssueResponse, Vec<RepoSseEvent>), CaError> {
        let target_namespace = format!("{}/{}", req.org, req.repo);
        if req.org != org.org_id {
            return Err(CaError::Forbidden("org mismatch".into()));
        }
        if req.repo != repo.repo {
            return Err(CaError::Forbidden("repo mismatch".into()));
        }
        if repo.org != org.org_id {
            return Err(CaError::Forbidden("repo org mismatch".into()));
        }

        let providers = self
            .providers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let unverified_iss = extract_unverified_iss(&req.id_token)?;
        let provider = providers
            .iter()
            .find(|p| p.issuer == unverified_iss)
            .ok_or_else(|| {
                CaError::UntrustedIssuer(format!("unregistered OIDC issuer '{unverified_iss}'"))
            })?;

        if provider.kind == OidcProviderKind::GitHubActions {
            validate_github_actions_audience(&provider.audience)?;
        }

        let jwks = provider.jwks_provider.get_jwks()?;
        let claims = verify_jwt_with_jwks(
            &req.id_token,
            &provider.issuer,
            &provider.audience,
            &jwks,
            now_unix,
            provider.clock_skew_secs,
        )?;
        let mapped = map_provider_claims(provider, &claims)?;

        if provider.kind == OidcProviderKind::GitHubActions {
            if let Some(ref pinned_repo_id) = repo.github_repository_id {
                if mapped.verified.repository_id.as_deref() != Some(pinned_repo_id.as_str()) {
                    return Err(CaError::Forbidden(format!(
                        "GitHub Actions repository_id does not match pinned repository id '{pinned_repo_id}' for '{target_namespace}'"
                    )));
                }
            }
        }

        if !allows_pattern(&mapped.mapped_repos, &target_namespace) {
            return Err(CaError::Forbidden(format!(
                "OIDC identity '{}' is not authorized for repository '{target_namespace}'",
                mapped.verified.actor_id
            )));
        }

        let (org_repo_policy, org_repo_require_approval) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(CaError::Forbidden)?;
        let (org_repo_tracks, org_repo_modules) = org
            .policy
            .effective_scope_bounds(&repo.repo, &repo.repo_override)
            .map_err(CaError::Forbidden)?;

        let effective_ceiling = intersect_policies(&org_repo_policy, &mapped.ceiling);
        let effective_require_approval = org_repo_require_approval || mapped.require_approval;
        let effective_allowed_tracks = intersect_patterns(&org_repo_tracks, &mapped.mapped_tracks);
        let effective_allowed_modules =
            intersect_patterns(&org_repo_modules, &mapped.mapped_modules);

        let max_ttl = org.policy.max_cert_ttl_secs.clamp(1, 86_400);
        if req.ttl_secs == 0 || req.ttl_secs > max_ttl {
            return Err(CaError::Forbidden(format!(
                "Requested TTL {}s exceeds org maximum {}s",
                req.ttl_secs, max_ttl
            )));
        }

        let actor_id = req
            .actor_id_hint
            .as_deref()
            .filter(|h| *h == mapped.verified.actor_id)
            .map_or_else(|| mapped.verified.actor_id.clone(), String::from);

        let current_crl = self.checked_crl()?;
        if let Some(entry) = current_crl.entries.iter().find(|entry| {
            entry.actor_id.as_deref() == Some(actor_id.as_str()) && now_unix >= entry.revoked_at
        }) {
            return Err(CaError::Forbidden(format!(
                "Actor '{actor_id}' is revoked on CA CRL ({})",
                entry.reason
            )));
        }

        let subject_check = ActorKeyPair {
            actor_id: actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: req.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        subject_check
            .validate_public()
            .map_err(CaError::BadRequest)?;

        let mut scope = req.requested_scope.clone();
        if scope.allowed_repos.is_empty() {
            scope.allowed_repos = vec![target_namespace];
        } else if !patterns_attenuate(
            std::slice::from_ref(&target_namespace),
            &scope.allowed_repos,
        ) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedRepos escapes target repository '{target_namespace}'"
            )));
        }
        if !patterns_attenuate(&effective_allowed_tracks, &scope.allowed_tracks) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedTracks {:?} exceeds org/OIDC policy {:?}",
                scope.allowed_tracks, effective_allowed_tracks
            )));
        }
        if !patterns_attenuate(&effective_allowed_modules, &scope.allowed_modules) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedModules {:?} exceeds org/OIDC policy {:?}",
                scope.allowed_modules, effective_allowed_modules
            )));
        }
        if !patterns_attenuate(
            &effective_ceiling.allowed_read_modules,
            &scope.allowed_read_modules,
        ) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedReadModules {:?} exceeds org/OIDC policy {:?}",
                scope.allowed_read_modules, effective_ceiling.allowed_read_modules
            )));
        }
        if !patterns_attenuate(
            &effective_ceiling.allowed_secret_scopes,
            &scope.allowed_secret_scopes,
        ) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedSecretScopes {:?} exceeds org/OIDC policy {:?}",
                scope.allowed_secret_scopes, effective_ceiling.allowed_secret_scopes
            )));
        }
        if scope.can_issue_certs && !effective_ceiling.can_issue_certs {
            return Err(CaError::Forbidden(
                "Requested canIssueCerts capability is disallowed by org/OIDC policy".into(),
            ));
        }

        let mut ca_attenuation_ceiling = effective_ceiling;
        ca_attenuation_ceiling.can_issue_certs = true;

        let cert_id = self.ca_keys.new_cert_id().map_err(CaError::Internal)?;
        let unsigned = ShortLivedCert {
            cert_id,
            actor_id,
            issuer_id: self.ca_keys.actor_id.clone(),
            not_before: now_unix,
            not_after: now_unix.saturating_add(req.ttl_secs),
            subject_public_key_b64: req.subject_public_key_b64.clone(),
            allowed_nodes: req.allowed_nodes.clone(),
            scope: Some(scope),
            issuer_cert_id: None,
            issuer_signature: None,
        };

        verify_cert_attenuation(
            &ca_attenuation_ceiling,
            effective_require_approval,
            None,
            &unsigned,
        )
        .map_err(CaError::Forbidden)?;

        let signed = sign_cert(&self.ca_keys, unsigned).map_err(CaError::Internal)?;
        let staged_events = build_events(&signed);
        let committed_events = self
            .metadata
            .save_delegated_cert_with_events(signed.clone(), staged_events, retention)
            .map_err(|e| CaError::Internal(e.to_string()))?;
        self.issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                signed.cert_id.clone(),
                IssuedCertMeta {
                    certificate: signed.clone(),
                    org: Some(req.org.clone()),
                    actor_id: signed.actor_id.clone(),
                    not_after: signed.not_after,
                },
            );
        Ok((
            OidcIssueResponse {
                cert: signed,
                ca_public_key: self.ca_public_key(),
                crl: self.checked_crl()?,
            },
            committed_events,
        ))
    }

    /// Verify and persist a client-signed attenuated sub-delegation chain (`parent_cert` -> `child_cert`)
    /// against this CA, checking CRL freshness, root CA CRLs, and all `allowedRepos` scopes.
    pub fn verify_sub_delegation(
        &self,
        req: &SubDelegateRequest,
        now_unix: u64,
        target_repo: Option<&str>,
    ) -> Result<(), CaError> {
        self.verify_sub_delegation_with_events(
            req,
            now_unix,
            target_repo,
            Vec::new(),
            OutboxRetention::default(),
        )
        .map(|_| ())
    }

    /// Verify and persist a sub-delegation chain while committing `events` atomically with the
    /// leaf delegated certificate persistence.
    pub fn verify_sub_delegation_with_events(
        &self,
        req: &SubDelegateRequest,
        now_unix: u64,
        target_repo: Option<&str>,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, CaError> {
        let child_scope = req.child_cert.scope.as_ref().ok_or_else(|| {
            CaError::Forbidden("child certificate must declare explicit scope".into())
        })?;
        if child_scope.allowed_repos.is_empty() {
            return Err(CaError::Forbidden(
                "child certificate must specify non-empty allowedRepos".into(),
            ));
        }

        let mut presented_chain = req.cert_chain.clone();
        presented_chain.push(req.parent_cert.clone());

        let mut repos_to_check: Vec<&str> = child_scope
            .allowed_repos
            .iter()
            .map(String::as_str)
            .collect();
        if let Some(tr) = target_repo {
            if !repos_to_check.contains(&tr) {
                repos_to_check.push(tr);
            }
        }

        let verified_chain = self.verify_chain_internal(
            &req.child_cert,
            &presented_chain,
            now_unix,
            &repos_to_check,
        )?;

        let mut committed_events = Vec::new();
        {
            let mut delegated = self
                .delegated_certs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut meta = self
                .issued_cert_meta
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut pending_events = Some(events);
            let last_idx = verified_chain.len().saturating_sub(1);
            for (idx, cert) in verified_chain.iter().enumerate() {
                delegated.insert(cert.cert_id.clone(), cert.clone());
                meta.insert(
                    cert.cert_id.clone(),
                    IssuedCertMeta {
                        certificate: cert.clone(),
                        org: infer_org_from_cert(cert),
                        actor_id: cert.actor_id.clone(),
                        not_after: cert.not_after,
                    },
                );
                if idx == last_idx {
                    let evs = pending_events.take().unwrap_or_default();
                    committed_events = self
                        .metadata
                        .save_delegated_cert_with_events(cert.clone(), evs, retention)
                        .map_err(|e| CaError::Internal(e.to_string()))?;
                } else {
                    self.metadata
                        .save_delegated_cert(cert.clone())
                        .map_err(|e| CaError::Internal(e.to_string()))?;
                }
            }
        }

        Ok(committed_events)
    }

    /// Revoke a certificate (and optionally excise an actor ID), publishing a freshly signed CRL.
    pub fn revoke_cert(
        &self,
        cert_id: String,
        actor_id: Option<String>,
        reason: String,
    ) -> Result<SignedCrl, CaError> {
        self.revoke_cert_with_options(cert_id, actor_id, reason, None, false)
    }

    /// Revoke a certificate with optional expiration metadata and retroactive history excision flag,
    /// pruning expired cert-only entries before publishing a freshly signed CRL.
    pub fn revoke_cert_with_options(
        &self,
        cert_id: String,
        actor_id: Option<String>,
        reason: String,
        expires_at: Option<u64>,
        excise_history: bool,
    ) -> Result<SignedCrl, CaError> {
        self.revoke_cert_with_events(
            cert_id,
            actor_id,
            reason,
            expires_at,
            excise_history,
            |_| Vec::new(),
            OutboxRetention::default(),
        )
        .map(|(crl, _)| crl)
    }

    /// Revoke a certificate and persist the signed CRL together with derived outbox events in one
    /// atomic metadata transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_cert_with_events(
        &self,
        cert_id: String,
        actor_id: Option<String>,
        reason: String,
        expires_at: Option<u64>,
        excise_history: bool,
        build_events: impl FnOnce(&SignedCrl) -> Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(SignedCrl, Vec<RepoSseEvent>), CaError> {
        if cert_id.trim().is_empty() {
            return Err(CaError::BadRequest("certId must not be empty".into()));
        }
        let _lock = self
            .metadata
            .coordination()
            .map(|c| c.lock("/crl"))
            .transpose()
            .map_err(|e| CaError::Internal(e.to_string()))?;
        self.refresh_certificates()?;
        let resolved_expires = expires_at.or_else(|| {
            if actor_id.is_none() && !excise_history {
                self.issued_cert_meta
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&cert_id)
                    .map(|m| m.not_after)
            } else {
                None
            }
        });
        let mut guard = self
            .crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (expected_sequence, expected_signature) =
            if let Some(crl) = self.shared_crl(Some(&*guard))? {
                *guard = crl;
                (guard.sequence, guard.issuer_signature.clone())
            } else {
                (0, None)
            };
        let now = unix_now();
        let mut entries = guard.entries.clone();
        prune_expired_crl_entries(&mut entries, now);
        if let Some(existing) = entries.iter_mut().find(|e| e.cert_id == cert_id) {
            if actor_id.is_some() {
                existing.actor_id = actor_id;
            }
            existing.excise_history |= excise_history;
            existing.reason = reason;
            if resolved_expires.is_some() {
                existing.expires_at = resolved_expires;
            }
        } else {
            entries.push(CrlEntry {
                cert_id,
                actor_id,
                revoked_at: now,
                reason,
                expires_at: resolved_expires,
                excise_history,
            });
        }
        let next = SignedCrl {
            version: 1,
            issuer_id: self.ca_keys.actor_id.clone(),
            sequence: guard.sequence.saturating_add(1),
            issued_at: now,
            next_update: now + DEFAULT_CRL_TTL_SECS,
            entries,
            issuer_signature: None,
        };
        let signed = sign_crl(&self.ca_keys, next).map_err(CaError::Internal)?;
        let staged_events = build_events(&signed);
        let committed_events = self
            .metadata
            .compare_and_swap_crl_with_events(
                expected_sequence,
                expected_signature.as_deref(),
                signed.clone(),
                staged_events,
                retention,
            )
            .map_err(|e| CaError::Internal(e.to_string()))?;
        *guard = signed.clone();
        Ok((signed, committed_events))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn revoke_cert_atomic_with_events<P, FPlan, FEvents, FConflict>(
        &self,
        cert_id: &str,
        actor_id: Option<String>,
        reason: String,
        expires_at: Option<u64>,
        excise_history: bool,
        plan_and_validate: FPlan,
        build_events: FEvents,
        on_conflict: FConflict,
        retention: OutboxRetention,
    ) -> Result<(SignedCrl, Vec<RepoSseEvent>, P), crate::tenant::TenantError>
    where
        FPlan: FnOnce(
            &SignedCrl,
            Option<&ShortLivedCert>,
            Option<&str>,
        ) -> Result<P, crate::tenant::TenantError>,
        FEvents: FnOnce(&SignedCrl, &P) -> Vec<PendingRepoEvent>,
        FConflict: FnOnce(
            &SignedCrl,
            Option<&ShortLivedCert>,
            Option<&str>,
        ) -> crate::tenant::TenantError,
    {
        if cert_id.trim().is_empty() {
            return Err(crate::tenant::TenantError::BadRequest(
                "certId must not be empty".into(),
            ));
        }
        let _lock = self
            .metadata
            .coordination()
            .map(|c| c.lock("/crl"))
            .transpose()
            .map_err(crate::tenant::TenantError::Storage)?;
        self.refresh_certificates()
            .map_err(crate::tenant::TenantError::Ca)?;
        let mut guard = self
            .crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (expected_sequence, expected_signature) =
            if let Some(crl) = self
                .shared_crl(Some(&*guard))
                .map_err(crate::tenant::TenantError::Ca)?
            {
                *guard = crl;
                (guard.sequence, guard.issuer_signature.clone())
            } else {
                (0, None)
            };
        let (cert, cert_org) = self
            .issued_cert_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(cert_id)
            .map_or((None, None), |meta| {
                (Some(meta.certificate.clone()), meta.org.clone())
            });
        let plan_meta = plan_and_validate(&guard, cert.as_ref(), cert_org.as_deref())?;
        let resolved_expires = expires_at.or_else(|| {
            if actor_id.is_none() && !excise_history {
                cert.as_ref().map(|c| c.not_after)
            } else {
                None
            }
        });
        let now = unix_now();
        let mut entries = guard.entries.clone();
        prune_expired_crl_entries(&mut entries, now);
        if let Some(existing) = entries.iter_mut().find(|e| e.cert_id == cert_id) {
            if actor_id.is_some() {
                existing.actor_id = actor_id;
            }
            existing.excise_history |= excise_history;
            existing.reason = reason;
            if resolved_expires.is_some() {
                existing.expires_at = resolved_expires;
            }
        } else {
            entries.push(CrlEntry {
                cert_id: cert_id.to_owned(),
                actor_id,
                revoked_at: now,
                reason,
                expires_at: resolved_expires,
                excise_history,
            });
        }
        let next = SignedCrl {
            version: 1,
            issuer_id: self.ca_keys.actor_id.clone(),
            sequence: guard.sequence.saturating_add(1),
            issued_at: now,
            next_update: now + DEFAULT_CRL_TTL_SECS,
            entries,
            issuer_signature: None,
        };
        let signed = sign_crl(&self.ca_keys, next)
            .map_err(|e| crate::tenant::TenantError::Ca(CaError::Internal(e)))?;
        let staged_events = build_events(&signed, &plan_meta);
        match self.metadata.compare_and_swap_crl_with_events(
            expected_sequence,
            expected_signature.as_deref(),
            signed.clone(),
            staged_events,
            retention,
        ) {
            Ok(committed_events) => {
                *guard = signed.clone();
                Ok((signed, committed_events, plan_meta))
            }
            Err(crate::storage::StorageError::Conflict(_)) => {
                if let Ok(Some(fresh)) = self.shared_crl(None) {
                    *guard = fresh;
                }
                let _ = self.refresh_certificates();
                let (fresh_cert, fresh_org) = self
                    .issued_cert_meta
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(cert_id)
                    .map_or((None, None), |meta| {
                        (Some(meta.certificate.clone()), meta.org.clone())
                    });
                Err(on_conflict(&guard, fresh_cert.as_ref(), fresh_org.as_deref()))
            }
            Err(err) => Err(crate::tenant::TenantError::Storage(err)),
        }
    }

    /// Verify a [`ShortLivedCert`] against this CA's public key, TTL, signed CRL, persisted delegation
    /// chains, and optional tenant repo scope.
    pub fn verify_cert(
        &self,
        cert: &ShortLivedCert,
        now_unix: u64,
        target_repo: Option<&str>,
    ) -> Result<(), CaError> {
        self.verify_cert_with_chain(cert, &[], now_unix, target_repo)
    }

    /// Verify a [`ShortLivedCert`] with an optional caller-supplied delegation chain (`X-Ket-Cert-Chain`)
    /// plus persisted chains, applying root CA CRLs across every link in the chain.
    pub fn verify_cert_with_chain(
        &self,
        cert: &ShortLivedCert,
        presented_chain: &[ShortLivedCert],
        now_unix: u64,
        target_repo: Option<&str>,
    ) -> Result<(), CaError> {
        let repos: Vec<&str> = target_repo.into_iter().collect();
        self.verify_chain_internal(cert, presented_chain, now_unix, &repos)?;
        Ok(())
    }

    fn verify_chain_internal(
        &self,
        leaf: &ShortLivedCert,
        presented_chain: &[ShortLivedCert],
        now_unix: u64,
        required_repos: &[&str],
    ) -> Result<Vec<ShortLivedCert>, CaError> {
        let mut root_cas = BTreeMap::new();
        root_cas.insert(self.ca_keys.actor_id.clone(), self.ca_public_key());

        let mut combined_chain: Vec<ShortLivedCert> = if leaf.issuer_cert_id.is_some() {
            self.refresh_certificates()?;
            self.delegated_certs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        combined_chain.extend(presented_chain.iter().cloned());

        let crl = self.checked_crl()?;
        let verified_chain =
            verify_cert_chain_with_crl(&root_cas, &[], &[crl], now_unix, leaf, &combined_chain)
                .map_err(|err| {
                    if err.contains("exceeds")
                        || err.contains("cannot grant")
                        || err.contains("lacks canIssueCerts")
                        || err.contains("lacks explicit scope")
                        || err.contains("Approval-gated")
                        || err.contains("allowedRepos")
                    {
                        CaError::Forbidden(err)
                    } else {
                        CaError::InvalidCert(err)
                    }
                })?;

        for repo_ns in required_repos {
            for cert in &verified_chain {
                let allowed = cert
                    .scope
                    .as_ref()
                    .is_some_and(|s| allows_pattern(&s.allowed_repos, repo_ns));
                if !allowed {
                    return Err(CaError::Forbidden(format!(
                        "Certificate '{}' is not scoped for repository '{repo_ns}'",
                        cert.cert_id
                    )));
                }
            }
        }
        Ok(verified_chain)
    }
}

fn infer_org_from_cert(cert: &ShortLivedCert) -> Option<String> {
    let scope = cert.scope.as_ref()?;
    let mut org: Option<&str> = None;
    for pattern in &scope.allowed_repos {
        let candidate = pattern.split_once('/')?.0;
        if candidate.is_empty() || candidate == "*" {
            return None;
        }
        if let Some(prev) = org {
            if prev != candidate {
                return None;
            }
        } else {
            org = Some(candidate);
        }
    }
    org.map(String::from)
}

fn extract_unverified_iss(token: &str) -> Result<String, CaError> {
    let payload_b64 = token
        .split('.')
        .nth(1)
        .ok_or_else(|| CaError::InvalidToken("malformed JWT".into()))?;
    let payload_bytes = B64URL
        .decode(payload_b64)
        .map_err(|e| CaError::InvalidToken(format!("invalid JWT payload: {e}")))?;
    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CaError::InvalidToken(format!("invalid JWT payload JSON: {e}")))?;
    claims
        .get("iss")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| CaError::InvalidToken("missing iss claim".into()))
}

fn intersect_patterns(a: &[String], b: &[String]) -> Vec<String> {
    if a.iter().any(|p| p == "*") {
        return b.to_vec();
    }
    if b.iter().any(|p| p == "*") {
        return a.to_vec();
    }
    let mut out = Vec::new();
    for pa in a {
        for pb in b {
            let candidate = if pa == pb {
                Some(pa.clone())
            } else if allows_pattern(std::slice::from_ref(pa), pb) {
                Some(pb.clone())
            } else if allows_pattern(std::slice::from_ref(pb), pa) {
                Some(pa.clone())
            } else {
                None
            };
            if let Some(item) = candidate {
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
    }
    out
}

fn intersect_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    ket_crypto::intersect_capability_policies(a, b)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Cryptographic Ed25519 (`EdDSA`) OIDC Identity Provider signer for tests and local dev setups.
pub struct Ed25519OidcSigner {
    kid: String,
    keypair: Ed25519KeyPair,
}

impl fmt::Debug for Ed25519OidcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519OidcSigner")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl Ed25519OidcSigner {
    /// Generate a fresh Ed25519 OIDC signing keypair with key ID `kid`.
    pub fn generate(kid: impl Into<String>) -> Result<Self, CaError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| CaError::Internal("Ed25519 keygen failed".into()))?;
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| CaError::Internal("Ed25519 PKCS#8 parse failed".into()))?;
        Ok(Self {
            kid: kid.into(),
            keypair,
        })
    }

    /// Export this signer's public key as a standard [`JwksDocument`].
    pub fn jwks(&self) -> JwksDocument {
        JwksDocument {
            keys: vec![Jwk {
                kty: "OKP".to_string(),
                kid: Some(self.kid.clone()),
                alg: Some("EdDSA".to_string()),
                crv: Some("Ed25519".to_string()),
                x: Some(B64URL.encode(self.keypair.public_key().as_ref())),
                y: None,
                n: None,
                e: None,
            }],
        }
    }

    /// Sign arbitrary JSON `claims` into a standards-compliant `EdDSA` compact JWT.
    pub fn sign_jwt(&self, claims: &Value) -> Result<String, CaError> {
        let header = json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h_b64 = B64URL
            .encode(serde_json::to_vec(&header).map_err(|e| CaError::Internal(e.to_string()))?);
        let p_b64 = B64URL
            .encode(serde_json::to_vec(claims).map_err(|e| CaError::Internal(e.to_string()))?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", B64URL.encode(sig.as_ref())))
    }
}

/// Cryptographic ECDSA P-256 (`ES256`) OIDC Identity Provider signer for tests and local dev setups.
pub struct Es256OidcSigner {
    kid: String,
    keypair: EcdsaKeyPair,
}

impl fmt::Debug for Es256OidcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Es256OidcSigner")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl Es256OidcSigner {
    /// Generate a fresh ECDSA P-256 OIDC signing keypair with key ID `kid`.
    pub fn generate(kid: impl Into<String>) -> Result<Self, CaError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| CaError::Internal("ES256 keygen failed".into()))?;
        let keypair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .map_err(|_| CaError::Internal("ES256 PKCS#8 parse failed".into()))?;
        Ok(Self {
            kid: kid.into(),
            keypair,
        })
    }

    /// Export this signer's public key as a standard [`JwksDocument`].
    pub fn jwks(&self) -> JwksDocument {
        let pk = self.keypair.public_key().as_ref();
        JwksDocument {
            keys: vec![Jwk {
                kty: "EC".to_string(),
                kid: Some(self.kid.clone()),
                alg: Some("ES256".to_string()),
                crv: Some("P-256".to_string()),
                x: Some(B64URL.encode(&pk[1..33])),
                y: Some(B64URL.encode(&pk[33..65])),
                n: None,
                e: None,
            }],
        }
    }

    /// Sign arbitrary JSON `claims` into a standards-compliant `ES256` compact JWT.
    pub fn sign_jwt(&self, claims: &Value) -> Result<String, CaError> {
        let rng = SystemRandom::new();
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h_b64 = B64URL
            .encode(serde_json::to_vec(&header).map_err(|e| CaError::Internal(e.to_string()))?);
        let p_b64 = B64URL
            .encode(serde_json::to_vec(claims).map_err(|e| CaError::Internal(e.to_string()))?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self
            .keypair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| CaError::Internal("ES256 signing failed".into()))?;
        Ok(format!("{signing_input}.{}", B64URL.encode(sig.as_ref())))
    }
}
