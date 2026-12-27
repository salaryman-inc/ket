//! Multi-tenant repository orchestration and sync engine.
//!
//! Provides zero-trust sync verification, per-repo shared preview environments,
//! MCP Streamable HTTP dispatch, live SSE fanout, and SLSA v1.0 provenance export.

use crate::oidc::{CaError, CaService};
use crate::storage::{
    hash_bearer_token, validate_identifier, AuditIndexEntry, MetadataStore, ObjectStore, OrgRecord,
    RepoRecord, StorageError, TenantTokenRecord,
};
use ket_core::{
    validate_preview_url, EnvironmentManager, KetRepo, PreviewDeployStatus, PreviewEnvironment,
    SemanticGraph, SemanticNode, TelemetryCollector,
};
use ket_crypto::{
    build_slsa_provenance_bundle, verify_lms_release_against_pinned_roots,
    verify_patch_signature, ActorKeyPair, KeyRegistry, LmsReleaseAttestation, LogEntry,
    OrgCapabilityPolicy, PatchLogStore, ProvenanceBuildInput, ReleaseTrustRoot,
    RepoCapabilityOverride, ShortLivedCert, SignedCrl, SlsaProvenanceBundle,
};
use ket_daemon::object_store::FrontierCheckpoint;
use ket_daemon::remote::{SyncPushRequest, SyncPushResponse, SyncRefsResponse};
use ket_daemon::workspace::canonical_preview_approval_payload;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::broadcast;

const EVENT_CHANNEL_CAPACITY: usize = 128;

/// Tenant operation error mapped to structured HTTP status codes.
#[derive(Debug, Error)]
pub enum TenantError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("ca error: {0}")]
    Ca(#[from] CaError),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Authenticated caller identity scoped to a specific `<org>/<repo>` tenant.
#[derive(Debug, Clone)]
pub struct TenantCaller {
    pub actor_id: String,
    pub org: String,
    pub repo: String,
    pub can_write: bool,
    pub cert: Option<ShortLivedCert>,
}

/// Request to create a shared preview environment inside a hosted repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePreviewRequest {
    pub slug: String,
    pub author: String,
    #[serde(default = "default_preview_base_env")]
    pub base_env: String,
    #[serde(default)]
    pub patch_ids: Vec<String>,
}

fn default_preview_base_env() -> String {
    "prod".to_string()
}

/// Request to approve a shared preview environment (`approver != author`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovePreviewRequest {
    pub approver_id: String,
    pub approver_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_cert: Option<ShortLivedCert>,
}

/// Request to update a shared preview deployment URL and status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePreviewDeploymentRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    pub status: PreviewDeployStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Request to register a release trust root or attach an RFC 8554 LMS/HSS release attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachReleaseRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root: Option<ReleaseTrustRoot>,
    pub attestation: LmsReleaseAttestation,
}

/// Core multi-tenant coordinator holding pluggable storage, CA, telemetry, and per-repo SSE channels.
pub struct TenantManager {
    pub objects: Arc<dyn ObjectStore>,
    pub metadata: Arc<dyn MetadataStore>,
    pub ca: Arc<CaService>,
    pub telemetry: Arc<TelemetryCollector>,
    admin_token_sha256: String,
    repo_events: Mutex<BTreeMap<String, broadcast::Sender<(String, String)>>>,
    repo_write_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

impl fmt::Debug for TenantManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantManager")
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

impl TenantManager {
    /// Construct a new [`TenantManager`].
    pub fn new(
        objects: Arc<dyn ObjectStore>,
        metadata: Arc<dyn MetadataStore>,
        ca: Arc<CaService>,
        telemetry: Arc<TelemetryCollector>,
        admin_token: &str,
    ) -> Self {
        Self {
            objects,
            metadata,
            ca,
            telemetry,
            admin_token_sha256: hash_bearer_token(admin_token),
            repo_events: Mutex::new(BTreeMap::new()),
            repo_write_locks: Mutex::new(BTreeMap::new()),
        }
    }

    /// Check whether a raw bearer token matches the server admin token.
    pub fn is_admin_token(&self, bearer_token: &str) -> bool {
        use subtle::ConstantTimeEq;
        let cand = hash_bearer_token(bearer_token);
        bool::from(cand.as_bytes().ct_eq(self.admin_token_sha256.as_bytes()))
    }

    /// Create or update an organization record and its [`OrgCapabilityPolicy`].
    pub fn create_or_update_org(
        &self,
        org_id: &str,
        display_name: &str,
        policy: OrgCapabilityPolicy,
    ) -> Result<OrgRecord, TenantError> {
        validate_identifier(org_id, "org")?;
        if policy.org_id != org_id {
            return Err(TenantError::BadRequest(
                "org policy orgId does not match path org".into(),
            ));
        }
        let existing_repos = self.metadata.list_repos(org_id)?;
        for repo in &existing_repos {
            if let Err(err) = policy.merge_repo_override(&repo.repo, &repo.repo_override) {
                self.record_security_denial(
                    "capability_escalation",
                    "admin",
                    &err,
                    Some(repo.namespace()),
                );
                return Err(TenantError::Forbidden(err));
            }
        }
        let now = unix_now();
        let record = OrgRecord {
            org_id: org_id.to_string(),
            display_name: display_name.to_string(),
            policy,
            created_at: self
                .metadata
                .get_org(org_id)?
                .map_or(now, |existing| existing.created_at),
        };
        self.metadata.upsert_org(record.clone())?;
        Ok(record)
    }

    /// Create a repository namespace under `org` after verifying its [`RepoCapabilityOverride`]
    /// against the organization's [`OrgCapabilityPolicy`].
    pub fn create_repo(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: RepoCapabilityOverride,
    ) -> Result<RepoRecord, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        if let Err(err) = org.policy.merge_repo_override(repo_name, &repo_override) {
            self.record_security_denial(
                "capability_escalation",
                "admin",
                &err,
                Some(format!("{org_id}/{repo_name}")),
            );
            return Err(TenantError::Forbidden(err));
        }
        if self.metadata.get_repo(org_id, repo_name)?.is_some() {
            return Err(TenantError::Conflict(format!(
                "repo '{org_id}/{repo_name}' already exists"
            )));
        }
        let record = RepoRecord {
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            repo_override,
            head: None,
            inventory: None,
            latest_frontier: None,
            latest_merkle_root: None,
            audit_tip_hash: None,
            audit_entry_count: 0,
            release_trust_roots: Vec::new(),
            release_attestations: Vec::new(),
            env_state: EnvironmentManager::new(SemanticGraph::default()).export_persisted_state(),
            created_at: unix_now(),
        };
        self.metadata.upsert_repo(record.clone())?;
        Ok(record)
    }

    /// Update a repository's [`RepoCapabilityOverride`], failing closed on any escalation beyond org policy.
    pub fn update_repo_policy(
        &self,
        org_id: &str,
        repo_name: &str,
        repo_override: RepoCapabilityOverride,
    ) -> Result<RepoRecord, TenantError> {
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{org_id}/{repo_name}' not found")))?;
        if let Err(err) = org.policy.merge_repo_override(repo_name, &repo_override) {
            self.record_security_denial(
                "capability_escalation",
                "admin",
                &err,
                Some(format!("{org_id}/{repo_name}")),
            );
            return Err(TenantError::Forbidden(err));
        }
        repo.repo_override = repo_override;
        self.metadata.upsert_repo(repo.clone())?;
        Ok(repo)
    }

    /// Issue a repo-scoped bearer token strictly bound to `(org, repo)`.
    pub fn issue_tenant_token(
        &self,
        org_id: &str,
        repo_name: &str,
        actor_id: &str,
        can_write: bool,
    ) -> Result<String, TenantError> {
        if self.metadata.get_repo(org_id, repo_name)?.is_none() {
            return Err(TenantError::NotFound(format!(
                "repo '{org_id}/{repo_name}' not found"
            )));
        }
        let mut raw = [0u8; 24];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut raw)
            .map_err(|e| TenantError::Internal(e.to_string()))?;
        let token = format!("ket_tok_{}", hex::encode(raw));
        self.metadata.register_tenant_token(TenantTokenRecord {
            token_sha256: hash_bearer_token(&token),
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            actor_id: actor_id.to_string(),
            can_write,
            created_at: unix_now(),
        })?;
        Ok(token)
    }

    /// Authenticate a request targeting `<org>/<repo>` via either a CA-signed ML-DSA-87
    /// `ShortLivedCert` or a repo-scoped tenant bearer token, enforcing strict tenant isolation.
    pub fn authenticate_tenant(
        &self,
        org_id: &str,
        repo_name: &str,
        bearer_token: Option<&str>,
        cert: Option<ShortLivedCert>,
        require_write: bool,
    ) -> Result<TenantCaller, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        if self.metadata.get_repo(org_id, repo_name)?.is_none() {
            return Err(TenantError::NotFound(format!("repo '{ns}' not found")));
        }

        if let Some(cert) = cert {
            let now = unix_now();
            if let Err(err) = self.ca.verify_cert(&cert, now, Some(&ns)) {
                let category = match &err {
                    CaError::InvalidCert(msg) if msg.contains("revoked") => "revoked_crl",
                    CaError::Forbidden(_) => "unauthorized_tenant",
                    _ => "invalid_signature",
                };
                self.record_security_denial(
                    category,
                    &cert.actor_id,
                    &err.to_string(),
                    Some(ns),
                );
                return Err(match err {
                    CaError::Forbidden(msg) => TenantError::Forbidden(msg),
                    _ => TenantError::Unauthorized(err.to_string()),
                });
            }
            let can_write = cert.scope.as_ref().is_some_and(|s| s.can_sync_remote);
            if require_write && !can_write {
                let msg = format!(
                    "Certificate '{}' for '{}' lacks canSyncRemote capability",
                    cert.cert_id, cert.actor_id
                );
                self.record_security_denial("capability_escalation", &cert.actor_id, &msg, Some(ns));
                return Err(TenantError::Forbidden(msg));
            }
            return Ok(TenantCaller {
                actor_id: cert.actor_id.clone(),
                org: org_id.to_string(),
                repo: repo_name.to_string(),
                can_write,
                cert: Some(cert),
            });
        }

        let Some(token) = bearer_token else {
            self.record_security_denial(
                "unauthorized_tenant",
                "anonymous",
                "missing bearer token or certificate",
                Some(ns),
            );
            return Err(TenantError::Unauthorized(
                "missing Authorization bearer token or X-Ket-Cert".into(),
            ));
        };

        let digest = hash_bearer_token(token);
        let Some(record) = self.metadata.find_tenant_token(&digest)? else {
            self.record_security_denial(
                "unauthorized_tenant",
                "unknown",
                "invalid tenant token",
                Some(ns),
            );
            return Err(TenantError::Unauthorized("invalid tenant token".into()));
        };
        if record.org != org_id || record.repo != repo_name {
            let msg = format!(
                "Cross-tenant access denied: token for '{}/{}' cannot access '{ns}'",
                record.org, record.repo
            );
            self.record_security_denial("unauthorized_tenant", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        if require_write && !record.can_write {
            let msg = format!("Token for '{}' is read-only on '{ns}'", record.actor_id);
            self.record_security_denial("capability_escalation", &record.actor_id, &msg, Some(ns));
            return Err(TenantError::Forbidden(msg));
        }
        Ok(TenantCaller {
            actor_id: record.actor_id,
            org: record.org,
            repo: record.repo,
            can_write: record.can_write,
            cert: None,
        })
    }

    /// Store a content-addressed `SHA-384` object in `<org>/<repo>` after verifying its digest.
    pub fn put_sync_object(
        &self,
        caller: &TenantCaller,
        hash: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<bool, TenantError> {
        validate_sha384(hash)?;
        if !matches!(ext, "json" | "bin") {
            return Err(TenantError::BadRequest(format!(
                "unsupported object extension '{ext}'"
            )));
        }
        let actual = sha384_hex(bytes);
        if actual != hash {
            self.record_security_denial(
                "invalid_signature",
                &caller.actor_id,
                &format!("object SHA-384 mismatch for {hash}"),
                Some(format!("{}/{}", caller.org, caller.repo)),
            );
            return Err(TenantError::BadRequest(format!(
                "SHA-384 digest mismatch for object {hash}"
            )));
        }
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("{hash}.{ext}");
        Ok(self.objects.put_object(&ns, &key, bytes)?)
    }

    /// Retrieve a content-addressed `SHA-384` object from `<org>/<repo>`.
    pub fn get_sync_object(
        &self,
        caller: &TenantCaller,
        hash: &str,
        ext: &str,
    ) -> Result<Vec<u8>, TenantError> {
        validate_sha384(hash)?;
        if !matches!(ext, "json" | "bin") {
            return Err(TenantError::BadRequest(format!(
                "unsupported object extension '{ext}'"
            )));
        }
        let ns = format!("{}/{}", caller.org, caller.repo);
        let key = format!("{hash}.{ext}");
        let Some(bytes) = self.objects.get_object(&ns, &key)? else {
            return Err(TenantError::NotFound(format!("object {hash}.{ext} not found")));
        };
        if sha384_hex(&bytes) != hash {
            return Err(TenantError::Internal(format!(
                "corrupt stored object {hash}.{ext}"
            )));
        }
        Ok(bytes)
    }

    /// Return current signed head, inventory, latest Frontier ID, and signed CRL for `<org>/<repo>`.
    pub fn get_sync_refs(&self, caller: &TenantCaller) -> Result<SyncRefsResponse, TenantError> {
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        Ok(SyncRefsResponse {
            head: repo.head,
            inventory: repo.inventory,
            frontier: repo.latest_frontier,
            crl: Some(self.ca.current_crl()),
        })
    }

    /// Zero-trust verified push for `<org>/<repo>`.
    ///
    /// Validates `SyncHead` ML-DSA-87 signature, optional cert + CRL, fast-forward
    /// audit chain, every new `LogEntry`'s SHA-512 link & ML-DSA-87 patch signature,
    /// and checkpoint Merkle roots before advancing the repository head.
    pub fn commit_sync_push(
        &self,
        caller: &TenantCaller,
        req: SyncPushRequest,
    ) -> Result<SyncPushResponse, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let _span = tracing::info_span!(
            "ket.server.sync_push",
            tenant = %ns,
            actor = %caller.actor_id,
            signer = %req.head.signer,
        )
        .entered();

        let repo_lock = self.repo_lock(&ns);
        let _guard = repo_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;

        let crl = self.ca.current_crl();
        if let Some(cert) = req.signer_cert.as_ref().or(caller.cert.as_ref()) {
            let now = unix_now();
            if let Err(err) = self.ca.verify_cert(cert, now, Some(&ns)) {
                let cat = if err.to_string().contains("revoked") {
                    "revoked_crl"
                } else {
                    "invalid_signature"
                };
                self.record_security_denial(cat, &cert.actor_id, &err.to_string(), Some(ns));
                return Err(TenantError::Unauthorized(err.to_string()));
            }
            if cert.actor_id != req.head.signer {
                let msg = "HEAD signer does not match authenticated certificate actorId";
                self.record_security_denial("invalid_signature", &cert.actor_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
            if req.inventory.public_keys.get(&req.head.signer).map(String::as_str)
                != Some(cert.subject_public_key_b64.as_str())
            {
                let msg = "HEAD signer public key does not match certificate subject public key";
                self.record_security_denial("invalid_signature", &cert.actor_id, msg, Some(ns));
                return Err(TenantError::Forbidden(msg.into()));
            }
        }

        if crl
            .entries
            .iter()
            .any(|e| e.actor_id.as_deref() == Some(req.head.signer.as_str()))
        {
            let msg = format!("HEAD signer '{}' is revoked in CA CRL", req.head.signer);
            self.record_security_denial("revoked_crl", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        if req.inventory.version != 1 {
            return Err(TenantError::BadRequest(
                "unsupported Ket sync inventory version".into(),
            ));
        }
        let inv_bytes = serde_json::to_vec(&req.inventory)
            .map_err(|e| TenantError::Internal(e.to_string()))?;
        let expected_manifest = sha384_hex(&inv_bytes);
        if expected_manifest != req.head.manifest {
            return Err(TenantError::BadRequest(
                "HEAD manifest digest does not match inventory".into(),
            ));
        }

        let mut key_registry = KeyRegistry::default();
        for (actor, pk) in &req.inventory.public_keys {
            let check = ActorKeyPair {
                actor_id: actor.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: pk.clone(),
                private_key_b64: None,
            };
            if let Err(err) = check.validate_public() {
                self.record_security_denial("invalid_signature", actor, &err, Some(ns));
                return Err(TenantError::BadRequest(format!(
                    "invalid ML-DSA-87 public key for '{actor}': {err}"
                )));
            }
            key_registry.register_public_key(actor, pk);
        }

        let signer_key = key_registry.get(&req.head.signer).ok_or_else(|| {
            self.record_security_denial(
                "invalid_signature",
                &req.head.signer,
                "HEAD signer public key missing from inventory",
                Some(ns.clone()),
            );
            TenantError::Unauthorized("HEAD signer missing from inventory public keys".into())
        })?;
        if !signer_key.verify_bytes(
            format!("ket-sync-v1:{}", req.head.manifest).as_bytes(),
            &req.head.signature,
        ) {
            let msg = format!("invalid ML-DSA-87 HEAD signature for '{}'", req.head.signer);
            self.record_security_denial("invalid_signature", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        let prev_audit_len = if let Some(ref prev_inv) = repo.inventory {
            if prev_inv.genesis != req.inventory.genesis
                || !req.inventory.audit.starts_with(&prev_inv.audit)
                || (req.inventory.audit == prev_inv.audit && prev_inv.latest != req.inventory.latest)
            {
                return Err(TenantError::Conflict(
                    "push would rewrite existing repository history".into(),
                ));
            }
            for (actor, old_pk) in &prev_inv.public_keys {
                if req
                    .inventory
                    .public_keys
                    .get(actor)
                    .is_some_and(|new_pk| new_pk != old_pk)
                {
                    let msg = format!("push attempted to mutate audit public key for '{actor}'");
                    self.record_security_denial("invalid_signature", actor, &msg, Some(ns));
                    return Err(TenantError::Conflict(msg));
                }
            }
            if *prev_inv == req.inventory {
                return Ok(SyncPushResponse {
                    ok: true,
                    frontier: repo
                        .latest_frontier
                        .clone()
                        .unwrap_or_else(|| "F0".to_string()),
                    new_entries: 0,
                    unchanged: true,
                });
            }
            prev_inv.audit.len()
        } else {
            0
        };

        let genesis_cp: FrontierCheckpoint = self.load_verified_json_object(&ns, &req.inventory.genesis)?;
        let latest_cp: FrontierCheckpoint = self.load_verified_json_object(&ns, &req.inventory.latest)?;
        if genesis_cp.frontier_id != "F0"
            || genesis_cp.log_entry_count != 0
            || latest_cp.log_entry_count != req.inventory.audit.len()
            || latest_cp.frontier_id != format!("F{}", latest_cp.frontier_index)
        {
            return Err(TenantError::BadRequest(
                "inconsistent genesis or latest checkpoint metadata".into(),
            ));
        }

        let mut all_entries = Vec::with_capacity(req.inventory.audit.len());
        let mut unique_ids = BTreeSet::new();
        for hash in &req.inventory.audit {
            let entry: LogEntry = self.load_verified_json_object(&ns, hash)?;
            if crl
                .entries
                .iter()
                .any(|e| e.actor_id.as_deref() == Some(entry.patch.author.as_str()))
            {
                let msg = format!(
                    "Patch '{}' authored by CRL-revoked actor '{}'",
                    entry.patch.id, entry.patch.author
                );
                self.record_security_denial("revoked_crl", &entry.patch.author, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }
            if !unique_ids.insert(entry.patch.id.clone()) {
                return Err(TenantError::BadRequest(format!(
                    "duplicate patch id '{}'",
                    entry.patch.id
                )));
            }
            let author_kp = key_registry.get(&entry.patch.author).ok_or_else(|| {
                let msg = format!("missing public key for patch author '{}'", entry.patch.author);
                self.record_security_denial("invalid_signature", &entry.patch.author, &msg, Some(ns.clone()));
                TenantError::Unauthorized(msg)
            })?;
            if !verify_patch_signature(&entry.patch, author_kp) {
                let msg = format!(
                    "invalid ML-DSA-87 signature on patch '{}' by '{}'",
                    entry.patch.id, entry.patch.author
                );
                self.record_security_denial("invalid_signature", &entry.patch.author, &msg, Some(ns));
                return Err(TenantError::Unauthorized(msg));
            }
            all_entries.push(entry);
        }

        let log_store = PatchLogStore::from_entries(std::path::PathBuf::new(), all_entries.clone());
        let integrity = log_store.verify_integrity(Some(&key_registry));
        if !integrity.ok {
            let msg = format!("audit log integrity failed: {}", integrity.errors.join("; "));
            self.record_security_denial("invalid_signature", &req.head.signer, &msg, Some(ns));
            return Err(TenantError::Unauthorized(msg));
        }

        let genesis_graph = self.hydrate_checkpoint_graph(&ns, &genesis_cp)?;
        let latest_graph = self.hydrate_checkpoint_graph(&ns, &latest_cp)?;

        let mut replay_repo = KetRepo::new(genesis_graph.clone(), vec![]);
        let mut iter = all_entries.iter();
        for index in 1..=latest_cp.frontier_index {
            let fid = format!("F{index}");
            let tips = req
                .inventory
                .frontier_tips
                .get(&fid)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| TenantError::BadRequest(format!("missing frontier tips for {fid}")))?;
            for pid in tips {
                let entry = iter
                    .next()
                    .filter(|e| e.patch.id == *pid)
                    .ok_or_else(|| TenantError::BadRequest(format!("inconsistent frontier {fid}")))?;
                replay_repo.frontier_index = index - 1;
                replay_repo
                    .replay_committed_patch(entry.patch.clone())
                    .map_err(TenantError::BadRequest)?;
            }
            replay_repo.frontier_tips.insert(fid, tips.clone());
        }
        if iter.next().is_some() || replay_repo.graph.merkle_root_hex() != latest_graph.merkle_root_hex() {
            return Err(TenantError::BadRequest(
                "signed audit history does not reproduce pushed checkpoint Merkle root".into(),
            ));
        }

        self.objects
            .put_object(&ns, &format!("{}.json", req.head.manifest), &inv_bytes)?;

        let mut env_mgr = EnvironmentManager::new(genesis_graph);
        env_mgr.restore_persisted_state(repo.env_state.clone());
        for entry in all_entries.iter().skip(prev_audit_len) {
            env_mgr.record_patch(entry.patch.clone());
            let _ = env_mgr.land_in_env("dev", entry.patch.clone());
        }
        repo.env_state = env_mgr.export_persisted_state();

        let new_entries_count = all_entries.len().saturating_sub(prev_audit_len);
        let now = unix_now();
        let new_index_rows: Vec<AuditIndexEntry> = all_entries
            .iter()
            .skip(prev_audit_len)
            .map(|e| AuditIndexEntry {
                org: caller.org.clone(),
                repo: caller.repo.clone(),
                index: e.index,
                patch_id: e.patch.id.clone(),
                author: e.patch.author.clone(),
                entry_hash: e.entry_hash.clone(),
                recorded_at: now,
            })
            .collect();
        self.metadata.append_audit_entries(new_index_rows)?;

        let frontier = latest_cp.frontier_id.clone();
        repo.head = Some(req.head);
        repo.inventory = Some(req.inventory);
        repo.latest_frontier = Some(frontier.clone());
        repo.latest_merkle_root = Some(latest_cp.merkle_root_hex);
        repo.audit_tip_hash = Some(log_store.tip_hash());
        repo.audit_entry_count = all_entries.len();
        self.metadata.upsert_repo(repo)?;

        self.broadcast_repo_event(
            &ns,
            "frontier",
            json!({
                "tenant": ns,
                "frontier": frontier,
                "newEntries": new_entries_count,
                "auditTipHash": log_store.tip_hash(),
            })
            .to_string(),
        );

        Ok(SyncPushResponse {
            ok: true,
            frontier,
            new_entries: new_entries_count,
            unchanged: false,
        })
    }

    /// Subscribe to isolated live SSE events for `<org>/<repo>`.
    pub fn subscribe_repo_events(&self, org: &str, repo: &str) -> broadcast::Receiver<(String, String)> {
        let ns = format!("{org}/{repo}");
        self.repo_event_sender(&ns).subscribe()
    }

    /// Broadcast an emergency actor excision / CRL update across all active repo SSE channels.
    pub fn broadcast_crl_excision(&self, crl: &SignedCrl, excised_actor: Option<&str>) {
        let payload = json!({
            "sequence": crl.sequence,
            "issuerId": crl.issuer_id,
            "revokedCount": crl.entries.len(),
            "excisedActor": excised_actor,
        })
        .to_string();
        let senders: Vec<broadcast::Sender<(String, String)>> = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for tx in senders {
            let _ = tx.send(("excision".to_string(), payload.clone()));
        }
    }

    /// List shared preview environments for `<org>/<repo>`.
    pub fn list_previews(&self, caller: &TenantCaller) -> Result<Vec<PreviewEnvironment>, TenantError> {
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        Ok(repo.env_state.previews.into_values().collect())
    }

    /// Create a shared preview environment inside `<org>/<repo>`.
    pub fn create_preview(
        &self,
        caller: &TenantCaller,
        req: CreatePreviewRequest,
    ) -> Result<PreviewEnvironment, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.repo_lock(&ns);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let base_graph = self.load_repo_genesis_graph(&ns, &repo)?;
        let mut mgr = EnvironmentManager::new(base_graph);
        mgr.restore_persisted_state(repo.env_state.clone());
        let pv = mgr
            .create_preview(&req.slug, &req.author, &req.base_env, req.patch_ids)
            .map_err(TenantError::BadRequest)?;
        repo.env_state = mgr.export_persisted_state();
        self.metadata.upsert_repo(repo)?;
        self.broadcast_repo_event(
            &ns,
            "preview",
            json!({"tenant": ns, "kind": "created", "slug": pv.slug}).to_string(),
        );
        Ok(pv)
    }

    /// Approve a shared preview environment using separation of duties (`approver != author`)
    /// and ML-DSA-87 signature verification.
    pub fn approve_preview(
        &self,
        caller: &TenantCaller,
        slug: &str,
        req: &ApprovePreviewRequest,
    ) -> Result<PreviewEnvironment, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.repo_lock(&ns);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;

        let approver_key = if let Some(ref cert) = req.approver_cert {
            let now = unix_now();
            self.ca.verify_cert(cert, now, Some(&ns))?;
            if cert.actor_id != req.approver_id {
                return Err(TenantError::Forbidden(
                    "approver cert actorId mismatch".into(),
                ));
            }
            if !cert
                .scope
                .as_ref()
                .is_some_and(|s| s.can_approve_previews)
            {
                return Err(TenantError::Forbidden(
                    "approver certificate lacks canApprovePreviews capability".into(),
                ));
            }
            ActorKeyPair {
                actor_id: cert.actor_id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            }
        } else {
            let pk = repo
                .inventory
                .as_ref()
                .and_then(|inv| inv.public_keys.get(&req.approver_id))
                .ok_or_else(|| {
                    TenantError::Unauthorized(format!(
                        "unknown approver '{}' in repo '{ns}'",
                        req.approver_id
                    ))
                })?;
            ActorKeyPair {
                actor_id: req.approver_id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: pk.clone(),
                private_key_b64: None,
            }
        };

        let payload = canonical_preview_approval_payload(slug, &req.approver_id);
        if !approver_key.verify_bytes(&payload, &req.approver_signature) {
            self.record_security_denial(
                "invalid_signature",
                &req.approver_id,
                "invalid preview approval ML-DSA-87 signature",
                Some(ns),
            );
            return Err(TenantError::Unauthorized(
                "invalid preview approval ML-DSA-87 signature".into(),
            ));
        }

        let base_graph = self.load_repo_genesis_graph(&ns, &repo)?;
        let mut mgr = EnvironmentManager::new(base_graph);
        mgr.restore_persisted_state(repo.env_state.clone());
        let pv = mgr
            .approve_preview(slug, &req.approver_id)
            .map_err(TenantError::Forbidden)?;
        repo.env_state = mgr.export_persisted_state();
        self.metadata.upsert_repo(repo)?;
        self.broadcast_repo_event(
            &ns,
            "preview",
            json!({"tenant": ns, "kind": "approved", "slug": pv.slug, "approver": req.approver_id})
                .to_string(),
        );
        Ok(pv)
    }

    /// Update a shared preview environment's deployment URL and status.
    pub fn set_preview_deployment(
        &self,
        caller: &TenantCaller,
        slug: &str,
        req: UpdatePreviewDeploymentRequest,
    ) -> Result<PreviewEnvironment, TenantError> {
        let validated_url = req
            .preview_url
            .as_deref()
            .map(validate_preview_url)
            .transpose()
            .map_err(TenantError::BadRequest)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.repo_lock(&ns);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let base_graph = self.load_repo_genesis_graph(&ns, &repo)?;
        let mut mgr = EnvironmentManager::new(base_graph);
        mgr.restore_persisted_state(repo.env_state.clone());
        let pv = mgr
            .set_preview_deployment(slug, validated_url, req.status, req.message)
            .map_err(TenantError::NotFound)?;
        repo.env_state = mgr.export_persisted_state();
        self.metadata.upsert_repo(repo)?;
        Ok(pv)
    }

    /// Attach and verify an RFC 8554 / NIST SP 800-208 LMS/HSS release attestation to `<org>/<repo>`.
    pub fn attach_release_attestation(
        &self,
        caller: &TenantCaller,
        req: AttachReleaseRequest,
    ) -> Result<usize, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.repo_lock(&ns);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;

        if let Some(root) = req.trust_root {
            if !repo
                .release_trust_roots
                .iter()
                .any(|existing| existing.key_id == root.key_id)
            {
                repo.release_trust_roots.push(root);
            }
        }
        verify_lms_release_against_pinned_roots(&repo.release_trust_roots, &req.attestation)
            .map_err(|err| {
                self.record_security_denial("invalid_signature", &caller.actor_id, &err, Some(ns.clone()));
                TenantError::Unauthorized(err)
            })?;

        let entries = self.load_repo_audit_entries(&ns, &repo)?;
        let mut known_tips: BTreeSet<String> = entries.iter().map(|e| e.entry_hash.clone()).collect();
        known_tips.insert(PatchLogStore::genesis_hash());
        if !known_tips.contains(&req.attestation.manifest.log_tip_sha512) {
            return Err(TenantError::BadRequest(
                "Release attestation logTipSha512 does not match any verified audit entry in this repo".into(),
            ));
        }

        repo.release_attestations.push(req.attestation);
        let count = repo.release_attestations.len();
        self.metadata.upsert_repo(repo)?;
        Ok(count)
    }

    /// Export a SLSA v1.0 / audit provenance bundle for `<org>/<repo>` linking the verified
    /// `SHA-512` audit log and RFC 8554 / SP 800-208 LMS/HSS release attestations.
    pub fn export_provenance(&self, caller: &TenantCaller) -> Result<SlsaProvenanceBundle, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let entries = self.load_repo_audit_entries(&ns, &repo)?;
        let mut registry = KeyRegistry::default();
        if let Some(ref inv) = repo.inventory {
            for (actor, pk) in &inv.public_keys {
                registry.register_public_key(actor, pk);
            }
        }
        let frontier_id = repo
            .latest_frontier
            .clone()
            .unwrap_or_else(|| "F0".to_string());
        let frontier_index = frontier_id
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let merkle_root_hex = repo
            .latest_merkle_root
            .clone()
            .unwrap_or_else(|| SemanticGraph::default().merkle_root_hex());
        let node_count = match repo.inventory.as_ref() {
            Some(inv) => self
                .load_verified_json_object::<FrontierCheckpoint>(&ns, &inv.latest)
                .map_or(0, |cp| cp.node_headers.len()),
            None => 0,
        };
        let temp_log = PatchLogStore::from_entries(std::path::PathBuf::new(), entries.clone());
        let integrity = temp_log.verify_integrity(Some(&registry));
        if !integrity.ok {
            return Err(TenantError::Internal(format!(
                "refusing to sign provenance bundle for unverified audit log in '{ns}': {}",
                integrity.errors.join("; ")
            )));
        }
        let tip_attestation = self.ca.sign_log_tip(&temp_log)?;
        let mut bundle = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id: "https://ket.dev/ket-server/v1",
            repo_uri: &format!("ket://{ns}"),
            frontier_id: &frontier_id,
            frontier_index,
            merkle_root_hex: &merkle_root_hex,
            node_count,
            generated_at_unix: unix_now(),
            entries: &entries,
            registry: Some(&registry),
            tip_attestation: Some(tip_attestation),
            release_attestations: repo.release_attestations,
        });
        self.ca.sign_provenance_bundle(&mut bundle)?;
        Ok(bundle)
    }

    /// Handle a multi-tenant MCP JSON-RPC 2.0 request strictly isolated to `<org>/<repo>`.
    pub fn handle_mcp_rpc(&self, caller: &TenantCaller, req: &Value) -> Result<Value, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req["method"].as_str().unwrap_or_default();
        match method {
            "initialize" => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {
                        "name": "ket-server",
                        "version": env!("CARGO_PKG_VERSION"),
                        "tenant": ns,
                    },
                    "capabilities": {
                        "tools": {}
                    }
                }
            })),
            "tools/list" => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "ket_status",
                            "description": "Return tenant repository Frontier status, Merkle root, and audit count",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "ket_read",
                            "description": "Read a semantic node by ID or symbol name from this tenant repository",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "nodeId": { "type": "string" },
                                    "symbol": { "type": "string" }
                                }
                            }
                        },
                        {
                            "name": "ket_envs",
                            "description": "List environments and shared preview environments for this tenant repository",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "ket_provenance",
                            "description": "Export SLSA v1.0 / audit provenance bundle for this tenant repository",
                            "inputSchema": { "type": "object", "properties": {} }
                        }
                    ]
                }
            })),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or_default();
                let args = &req["params"]["arguments"];
                let payload = match name {
                    "ket_status" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
                        json!({
                            "tenant": ns,
                            "frontier": repo.latest_frontier.unwrap_or_else(|| "F0".to_string()),
                            "merkleRoot": repo.latest_merkle_root,
                            "auditEntryCount": repo.audit_entry_count,
                            "auditTipHash": repo.audit_tip_hash,
                            "previewCount": repo.env_state.previews.len(),
                        })
                    }
                    "ket_read" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
                        let graph = self.load_repo_latest_graph(&ns, &repo)?;
                        let node = if let Some(nid) = args["nodeId"].as_str() {
                            graph.get_node(nid)
                        } else if let Some(sym) = args["symbol"].as_str() {
                            graph.nodes.values().find(|n| {
                                n.name == sym || format!("{}::{}", n.module, n.name) == sym
                            })
                        } else {
                            None
                        };
                        match node {
                            Some(n) => json!({
                                "tenant": ns,
                                "nodeId": n.id,
                                "module": n.module,
                                "name": n.name,
                                "body": n.body,
                                "contract": n.contract,
                            }),
                            None => json!({ "error": "node_not_found", "tenant": ns }),
                        }
                    }
                    "ket_envs" => {
                        let repo = self
                            .metadata
                            .get_repo(&caller.org, &caller.repo)?
                            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
                        json!({
                            "tenant": ns,
                            "environments": repo.env_state.environments,
                            "previews": repo.env_state.previews,
                        })
                    }
                    "ket_provenance" => serde_json::to_value(self.export_provenance(caller)?)
                        .map_err(|e| TenantError::Internal(e.to_string()))?,
                    other => {
                        return Ok(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("Unknown tool '{other}'") }
                        }));
                    }
                };
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": payload.to_string()
                        }]
                    }
                }))
            }
            _ => Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Unsupported MCP method '{method}'") }
            })),
        }
    }

    fn record_security_denial(
        &self,
        category: &str,
        actor: &str,
        reason: &str,
        tenant: Option<String>,
    ) {
        let tenant_label = tenant.clone().unwrap_or_default();
        self.telemetry
            .record_security_denial(category, actor, reason, tenant);
        tracing::warn!(
            target: "ket.telemetry",
            event = "security_denial",
            category = category,
            actor = actor,
            reason = reason,
            tenant = %tenant_label,
        );
    }

    fn repo_lock(&self, ns: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .repo_write_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks
            .entry(ns.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn repo_event_sender(&self, ns: &str) -> broadcast::Sender<(String, String)> {
        let mut channels = self
            .repo_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        channels
            .entry(ns.to_string())
            .or_insert_with(|| broadcast::channel(EVENT_CHANNEL_CAPACITY).0)
            .clone()
    }

    fn broadcast_repo_event(&self, ns: &str, event: &str, data: String) {
        let tx = self.repo_event_sender(ns);
        let _ = tx.send((event.to_string(), data));
    }

    fn load_verified_json_object<T: serde::de::DeserializeOwned>(
        &self,
        ns: &str,
        hash: &str,
    ) -> Result<T, TenantError> {
        validate_sha384(hash)?;
        let key = format!("{hash}.json");
        let bytes = self
            .objects
            .get_object(ns, &key)?
            .ok_or_else(|| TenantError::BadRequest(format!("missing required object {hash}")))?;
        if sha384_hex(&bytes) != hash {
            return Err(TenantError::BadRequest(format!(
                "corrupt object {hash} in namespace {ns}"
            )));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| TenantError::BadRequest(format!("invalid JSON in object {hash}: {e}")))
    }

    fn hydrate_checkpoint_graph(
        &self,
        ns: &str,
        cp: &FrontierCheckpoint,
    ) -> Result<SemanticGraph, TenantError> {
        let mut nodes = Vec::with_capacity(cp.node_headers.len());
        for (id, header) in &cp.node_headers {
            let mut node: SemanticNode = self.load_verified_json_object(ns, &header.blob_hash)?;
            if node.id != *id || node.id != header.id {
                return Err(TenantError::BadRequest(format!(
                    "node id mismatch in checkpoint for '{id}'"
                )));
            }
            if let Some(asset_hash) = ket_lang::binary_asset_digest(&node) {
                validate_sha384(asset_hash)?;
                let asset_key = format!("{asset_hash}.bin");
                let asset_bytes = self
                    .objects
                    .get_object(ns, &asset_key)?
                    .ok_or_else(|| {
                        TenantError::BadRequest(format!("missing binary asset {asset_hash}"))
                    })?;
                if sha384_hex(&asset_bytes) != asset_hash {
                    return Err(TenantError::BadRequest(format!(
                        "corrupt binary asset {asset_hash}"
                    )));
                }
                let hydrated = ket_lang::asset_node(&node.name, &asset_bytes);
                node.body = hydrated.body;
            }
            nodes.push(node);
        }
        let graph = SemanticGraph::new(nodes);
        if graph.merkle_root_hex() != cp.merkle_root_hex {
            return Err(TenantError::BadRequest(
                "checkpoint Merkle root mismatch".into(),
            ));
        }
        Ok(graph)
    }

    fn load_repo_genesis_graph(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<SemanticGraph, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(SemanticGraph::default());
        };
        let cp: FrontierCheckpoint = self.load_verified_json_object(ns, &inv.genesis)?;
        self.hydrate_checkpoint_graph(ns, &cp)
    }

    fn load_repo_latest_graph(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<SemanticGraph, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(SemanticGraph::default());
        };
        let cp: FrontierCheckpoint = self.load_verified_json_object(ns, &inv.latest)?;
        self.hydrate_checkpoint_graph(ns, &cp)
    }

    fn load_repo_audit_entries(
        &self,
        ns: &str,
        repo: &RepoRecord,
    ) -> Result<Vec<LogEntry>, TenantError> {
        let Some(ref inv) = repo.inventory else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(inv.audit.len());
        for hash in &inv.audit {
            out.push(self.load_verified_json_object(ns, hash)?);
        }
        Ok(out)
    }
}

fn validate_sha384(hash: &str) -> Result<(), TenantError> {
    if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TenantError::BadRequest(format!(
            "invalid SHA-384 hash '{hash}'"
        )));
    }
    Ok(())
}

fn sha384_hex(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
