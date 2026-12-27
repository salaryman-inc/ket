//! OIDC/SSO JWT verification, JWKS resolution, ML-DSA-87 CA, and signed CRLs.
//!
//! Verifies real cryptographic JWT signatures (`EdDSA` / `ES256` / `RS256`) using `ring`
//! against pinned or HTTP-fetched JWKS key sets, maps GitHub Actions OIDC and
//! GitHub/Google/Okta SSO claims onto scoped tenant identities, enforces org-wide
//! `OrgCapabilityPolicy` guardrails, and mints offline-verifiable ML-DSA-87
//! [`ShortLivedCert`]s and [`SignedCrl`]s without ever holding client private keys.

use crate::storage::{MetadataStore, OrgRecord, RepoRecord};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use ket_crypto::{
    allows_pattern, patterns_attenuate, sign_cert, sign_crl, sign_slsa_provenance_bundle,
    verify_cert_attenuation, verify_signed_cert_with_crl, ActorKeyPair, CapabilityPolicy,
    CertDecision, CertScope, CrlEntry, LogTipAttestation, PatchLogStore, ShortLivedCert, SignedCrl,
    SlsaProvenanceBundle, StatementSignature,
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
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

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

/// HTTP(S) JWKS provider that fetches and caches a remote JWKS URI.
#[derive(Debug)]
pub struct HttpJwksProvider {
    jwks_uri: String,
    cache_ttl_secs: u64,
    cache: Mutex<Option<(u64, JwksDocument)>>,
}

impl HttpJwksProvider {
    /// Create a provider targeting `jwks_uri` with cache TTL `cache_ttl_secs`.
    pub fn new(jwks_uri: impl Into<String>, cache_ttl_secs: u64) -> Self {
        Self {
            jwks_uri: jwks_uri.into(),
            cache_ttl_secs,
            cache: Mutex::new(None),
        }
    }
}

impl JwksProvider for HttpJwksProvider {
    fn get_jwks(&self) -> Result<JwksDocument, CaError> {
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
        let mut resp = ureq::get(&self.jwks_uri)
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcClaimPolicyRule {
    pub claim_key: String,
    pub claim_value: String,
    pub policy_ceiling: CapabilityPolicy,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub allowed_repos: Vec<String>,
}

/// Configuration for a trusted OIDC / SSO identity provider registered with the CA.
#[derive(Clone)]
pub struct OidcProviderConfig {
    pub provider_id: String,
    pub kind: OidcProviderKind,
    pub issuer: String,
    pub audience: String,
    pub default_org: String,
    pub default_policy_ceiling: CapabilityPolicy,
    pub default_require_approval: bool,
    pub allowed_repos: Vec<String>,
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
            .finish_non_exhaustive()
    }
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
        return Err(CaError::InvalidToken("unexpected trailing JWT segments".into()));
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
        return Err(CaError::InvalidToken("no matching JWK found for kid".into()));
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
        return Err(CaError::InvalidToken("JWT cryptographic signature verification failed".into()));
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
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_audience)),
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

fn map_provider_claims(
    provider: &OidcProviderConfig,
    claims: &Value,
) -> (VerifiedOidcClaims, CapabilityPolicy, bool, Vec<String>) {
    let iss = claims["iss"].as_str().unwrap_or_default().to_string();
    let sub = claims["sub"].as_str().unwrap_or_default().to_string();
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

    let (actor_id, org, mut mapped_repos) = match provider.kind {
        OidcProviderKind::GitHubActions => {
            let repo_full = claims
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let gha_actor = claims
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or(&sub);
            let org = repo_full
                .split_once('/')
                .map_or_else(|| provider.default_org.clone(), |(o, _)| o.to_string());
            let repos = if repo_full.contains('/') {
                vec![repo_full.to_string()]
            } else {
                provider.allowed_repos.clone()
            };
            let actor = format!(
                "gha:{}:{}",
                sanitize_actor_fragment(repo_full),
                sanitize_actor_fragment(gha_actor)
            );
            (actor, org, repos)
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
            )
        }
        OidcProviderKind::GoogleSso => {
            let email = claims
                .get("email")
                .and_then(Value::as_str)
                .unwrap_or(&sub);
            (
                format!("google:{}", sanitize_actor_fragment(email)),
                provider.default_org.clone(),
                provider.allowed_repos.clone(),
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
            )
        }
        OidcProviderKind::GenericOidc => (
            format!("oidc:{}", sanitize_actor_fragment(&sub)),
            provider.default_org.clone(),
            provider.allowed_repos.clone(),
        ),
    };

    let mut ceiling = provider.default_policy_ceiling.clone();
    let mut require_approval = provider.default_require_approval;
    for rule in &provider.claim_rules {
        if claim_matches(claims, &rule.claim_key, &rule.claim_value) {
            ceiling = rule.policy_ceiling.clone();
            require_approval = rule.require_approval;
            if !rule.allowed_repos.is_empty() {
                mapped_repos.clone_from(&rule.allowed_repos);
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
        raw_claims: claims.clone(),
    };
    (verified, ceiling, require_approval, mapped_repos)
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
}

/// Hosted ML-DSA-87 Certificate Authority and OIDC/SSO verifier.
pub struct CaService {
    ca_keys: ActorKeyPair,
    providers: RwLock<Vec<OidcProviderConfig>>,
    metadata: Arc<dyn MetadataStore>,
    crl: Mutex<SignedCrl>,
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
        ca_keys
            .validate_public()
            .map_err(CaError::BadRequest)?;
        if ca_keys.private_key_b64.is_none() {
            return Err(CaError::Internal(
                "CA keypair must contain a private ML-DSA-87 signing key".into(),
            ));
        }
        let now = unix_now();
        let initial_crl = match metadata
            .load_crl()
            .map_err(|e| CaError::Internal(e.to_string()))?
        {
            Some(existing) if existing.issuer_id == ca_keys.actor_id => existing,
            _ => {
                let fresh = sign_crl(
                    &ca_keys,
                    SignedCrl {
                        version: 1,
                        issuer_id: ca_keys.actor_id.clone(),
                        sequence: 1,
                        issued_at: now,
                        next_update: now + 3600,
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
        Ok(Self {
            ca_keys,
            providers: RwLock::new(providers),
            metadata,
            crl: Mutex::new(initial_crl),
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

    /// Return the latest ML-DSA-87 signed CRL.
    pub fn current_crl(&self) -> SignedCrl {
        self.crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Verify an OIDC JWT and mint a scoped, offline-verifiable ML-DSA-87 [`ShortLivedCert`].
    pub fn issue_from_oidc(
        &self,
        req: &OidcIssueRequest,
        org: &OrgRecord,
        repo: &RepoRecord,
        now_unix: u64,
    ) -> Result<OidcIssueResponse, CaError> {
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

        let jwks = provider.jwks_provider.get_jwks()?;
        let claims = verify_jwt_with_jwks(
            &req.id_token,
            &provider.issuer,
            &provider.audience,
            &jwks,
            now_unix,
            provider.clock_skew_secs,
        )?;
        let (verified, oidc_ceiling, oidc_require_approval, mapped_repos) =
            map_provider_claims(provider, &claims);

        if !allows_pattern(&mapped_repos, &target_namespace) {
            return Err(CaError::Forbidden(format!(
                "OIDC identity '{}' is not authorized for repository '{target_namespace}'",
                verified.actor_id
            )));
        }

        let (org_repo_policy, org_repo_require_approval) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(CaError::Forbidden)?;

        let effective_ceiling = intersect_policies(&org_repo_policy, &oidc_ceiling);
        let effective_require_approval = org_repo_require_approval || oidc_require_approval;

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
            .filter(|h| *h == verified.actor_id)
            .map_or_else(|| verified.actor_id.clone(), String::from);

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
        } else if !patterns_attenuate(std::slice::from_ref(&target_namespace), &scope.allowed_repos) {
            return Err(CaError::Forbidden(format!(
                "Requested allowedRepos escapes target repository '{target_namespace}'"
            )));
        }

        let mut issuer_policy_with_cert_cap = effective_ceiling;
        issuer_policy_with_cert_cap.can_issue_certs = true;

        let cert_id = self
            .ca_keys
            .new_cert_id()
            .map_err(CaError::Internal)?;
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
            &issuer_policy_with_cert_cap,
            effective_require_approval,
            None,
            &unsigned,
        )
        .map_err(CaError::Forbidden)?;

        let signed = sign_cert(&self.ca_keys, unsigned).map_err(CaError::Internal)?;
        Ok(OidcIssueResponse {
            cert: signed,
            ca_public_key: self.ca_public_key(),
            crl: self.current_crl(),
        })
    }

    /// Verify a client-signed attenuated sub-delegation chain (`parent_cert` -> `child_cert`)
    /// where any principal holding `canIssueCerts` can delegate without hardcoded human-only gates.
    pub fn verify_sub_delegation(
        &self,
        req: &SubDelegateRequest,
        now_unix: u64,
        target_repo: Option<&str>,
    ) -> Result<(), CaError> {
        self.verify_cert(&req.parent_cert, now_unix, target_repo)?;
        let parent_scope = req
            .parent_cert
            .scope
            .as_ref()
            .ok_or_else(|| CaError::Forbidden("parent certificate lacks explicit scope".into()))?;
        if !parent_scope.can_issue_certs {
            return Err(CaError::Forbidden(
                "parent certificate lacks canIssueCerts capability".into(),
            ));
        }

        let parent_key = ActorKeyPair {
            actor_id: req.parent_cert.actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: req.parent_cert.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        let mut trusted = BTreeMap::new();
        trusted.insert(parent_key.actor_id.clone(), parent_key);
        let crl = self.current_crl();
        let decision = verify_signed_cert_with_crl(&trusted, &[], &[crl], now_unix, &req.child_cert);
        if decision != CertDecision::Valid {
            return Err(CaError::InvalidCert(decision.as_oracle_str()));
        }

        let parent_policy = policy_from_cert(&req.parent_cert);
        verify_cert_attenuation(
            &parent_policy,
            parent_scope.require_approval,
            Some(&req.parent_cert),
            &req.child_cert,
        )
        .map_err(CaError::Forbidden)?;
        Ok(())
    }

    /// Revoke a certificate (and optionally excise an actor ID), publishing a freshly signed CRL.
    pub fn revoke_cert(
        &self,
        cert_id: String,
        actor_id: Option<String>,
        reason: String,
    ) -> Result<SignedCrl, CaError> {
        if cert_id.trim().is_empty() {
            return Err(CaError::BadRequest("certId must not be empty".into()));
        }
        let mut guard = self
            .crl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = unix_now();
        let mut entries = guard.entries.clone();
        if !entries.iter().any(|e| e.cert_id == cert_id) {
            entries.push(CrlEntry {
                cert_id,
                actor_id,
                revoked_at: now,
                reason,
            });
        }
        let next = SignedCrl {
            version: 1,
            issuer_id: self.ca_keys.actor_id.clone(),
            sequence: guard.sequence.saturating_add(1),
            issued_at: now,
            next_update: now + 3600,
            entries,
            issuer_signature: None,
        };
        let signed = sign_crl(&self.ca_keys, next).map_err(CaError::Internal)?;
        self.metadata
            .save_crl(signed.clone())
            .map_err(|e| CaError::Internal(e.to_string()))?;
        *guard = signed.clone();
        Ok(signed)
    }

    /// Verify a [`ShortLivedCert`] against this CA's public key, TTL, signed CRL, and optional tenant repo scope.
    pub fn verify_cert(
        &self,
        cert: &ShortLivedCert,
        now_unix: u64,
        target_repo: Option<&str>,
    ) -> Result<(), CaError> {
        let mut trusted = BTreeMap::new();
        trusted.insert(self.ca_keys.actor_id.clone(), self.ca_public_key());
        let crl = self.current_crl();
        let decision = verify_signed_cert_with_crl(&trusted, &[], &[crl], now_unix, cert);
        if decision != CertDecision::Valid {
            return Err(CaError::InvalidCert(decision.as_oracle_str()));
        }
        if let Some(repo_ns) = target_repo {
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
        Ok(())
    }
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
    a.iter()
        .filter(|p| b.iter().any(|q| q == *p))
        .cloned()
        .collect()
}

fn intersect_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    let mut protected = a.protected_witnesses.clone();
    for w in &b.protected_witnesses {
        if !protected.contains(w) {
            protected.push(w.clone());
        }
    }
    CapabilityPolicy {
        allowed_nodes: intersect_patterns(&a.allowed_nodes, &b.allowed_nodes),
        allow_new_network_effect: a.allow_new_network_effect && b.allow_new_network_effect,
        allow_new_db_effect: a.allow_new_db_effect && b.allow_new_db_effect,
        protected_witnesses: protected,
        allow_protected_witness_edits: a.allow_protected_witness_edits
            && b.allow_protected_witness_edits,
        can_approve_effects: a.can_approve_effects && b.can_approve_effects,
        can_approve_protected_witnesses: a.can_approve_protected_witnesses
            && b.can_approve_protected_witnesses,
        can_approve_previews: a.can_approve_previews && b.can_approve_previews,
        can_approve_envs: intersect_patterns(&a.can_approve_envs, &b.can_approve_envs),
        can_issue_certs: a.can_issue_certs && b.can_issue_certs,
        can_land_lens: a.can_land_lens && b.can_land_lens,
        can_sync_remote: a.can_sync_remote && b.can_sync_remote,
        can_excise_actors: a.can_excise_actors && b.can_excise_actors,
        can_manage_policy: a.can_manage_policy && b.can_manage_policy,
    }
}

fn policy_from_cert(cert: &ShortLivedCert) -> CapabilityPolicy {
    let mut policy = CapabilityPolicy {
        allowed_nodes: cert.allowed_nodes.clone(),
        ..CapabilityPolicy::default()
    };
    if let Some(scope) = &cert.scope {
        policy.allow_new_network_effect = scope.allow_network_effects;
        policy.allow_new_db_effect = scope.allow_db_effects;
        policy.allow_protected_witness_edits = scope.allow_protected_witness_edits;
        policy.can_approve_effects = scope.can_approve_effects;
        policy.can_approve_protected_witnesses = scope.can_approve_protected_witnesses;
        policy.can_approve_previews = scope.can_approve_previews;
        policy.can_approve_envs.clone_from(&scope.can_approve_envs);
        policy.can_issue_certs = scope.can_issue_certs;
        policy.can_land_lens = scope.can_land_lens;
        policy.can_sync_remote = scope.can_sync_remote;
        policy.can_excise_actors = scope.can_excise_actors;
    }
    policy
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
        let h_b64 = B64URL.encode(serde_json::to_vec(&header).map_err(|e| CaError::Internal(e.to_string()))?);
        let p_b64 = B64URL.encode(serde_json::to_vec(claims).map_err(|e| CaError::Internal(e.to_string()))?);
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
        let keypair =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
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
        let h_b64 = B64URL.encode(serde_json::to_vec(&header).map_err(|e| CaError::Internal(e.to_string()))?);
        let p_b64 = B64URL.encode(serde_json::to_vec(claims).map_err(|e| CaError::Internal(e.to_string()))?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self
            .keypair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| CaError::Internal("ES256 signing failed".into()))?;
        Ok(format!("{signing_input}.{}", B64URL.encode(sig.as_ref())))
    }
}
