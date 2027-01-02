//! Hosted multi-tenant garbage collection, retention & storage quota enforcement,
//! upload-in-progress leases, and scope crypto-shredding for `ket-server`.

use crate::plan::{
    compute_server_plan_digest, sha256_canonical_json, verify_server_plan,
    ConfirmationRequiredError, ServerOrgRetentionUpdatePreview, ServerRepoRetentionUpdatePreview,
    StalePlanError,
};
use crate::storage::{
    validate_identifier, validate_object_key, BatchDeleteError, OrgRecord, RepoGcState,
    RepoRetentionQuotaOverride, RetentionQuotaPolicy, ServerGcMarkEntry, ServerRetiredProposal,
    ServerUploadLease, StorageError,
};
use crate::tenant::{TenantCaller, TenantError, TenantManager};
use ket_core::{validate_scope_id, BlobRef, CausalPatch, SemanticNode};
use ket_crypto::{KeyringManifest, LogEntry, ShreddedScopeRecord};
use ket_workspace::gc::{GcCategory, GcCategoryBreakdown};
use ket_workspace::object_store::FrontierCheckpoint;
use ket_lang::{legacy_binary_asset_digest, validate_sha512_hex, ChunkManifest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

/// Request payload for `POST /v1/repos/{org}/{repo}/gc`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerGcRequest {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_secs: Option<u64>,
    #[serde(default)]
    pub shred_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shred_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
}

/// Structured report returned by `POST /v1/repos/{org}/{repo}/gc`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerGcReport {
    pub org: String,
    pub repo: String,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_id: String,
    pub grace_secs: u64,
    pub evaluated_at_unix: u64,
    pub live_objects: usize,
    pub live_bytes: u64,
    pub marked_objects: usize,
    pub marked_bytes: u64,
    pub pending_grace_objects: usize,
    pub pending_grace_bytes: u64,
    pub swept_objects: usize,
    pub swept_bytes: u64,
    pub reclaimable: GcCategoryBreakdown,
    pub swept: GcCategoryBreakdown,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shredded_scopes: Vec<ShreddedScopeRecord>,
    pub active_leases: usize,
    pub expired_leases_cleaned: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_delete_errors: Vec<BatchDeleteError>,
    pub storage_used_bytes_after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_quota_bytes: Option<u64>,
}

/// Request payload for `POST /v1/repos/{org}/{repo}/gc/shred-scope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerShredScopeRequest {
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default = "default_true")]
    pub sweep_immediately: bool,
    #[serde(default)]
    pub ciphertext_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Summary returned after immediately crypto-shredding a confidentiality scope on `ket-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerShredScopeReport {
    pub org: String,
    pub repo: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_id: String,
    pub shredded: ShreddedScopeRecord,
    pub keyring_deks_destroyed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purged_keys: Vec<String>,
    pub purged_bytes: u64,
}

/// Request payload for `POST /v1/repos/{org}/{repo}/sync/leases`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquireUploadLeaseRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub chunks: Vec<String>,
    #[serde(default)]
    pub manifests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_unix: Option<u64>,
}

/// Response returned after acquiring or renewing a server upload-in-progress lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcquireUploadLeaseResponse {
    pub lease_id: String,
    pub owner: String,
    pub expires_at_unix: u64,
    pub pinned_keys: usize,
}

/// Current retention policy, quota limits, and measured storage usage for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoRetentionStatus {
    pub org: String,
    pub repo: String,
    pub org_policy: RetentionQuotaPolicy,
    pub repo_override: RepoRetentionQuotaOverride,
    pub effective_policy: RetentionQuotaPolicy,
    pub used_bytes: u64,
    pub object_count: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const fn map_storage_error(err: StorageError) -> TenantError {
    TenantError::Storage(err)
}

fn collect_manifest_closure_keys(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    manifest_hash: &str,
    target: &mut BTreeSet<String>,
) {
    if validate_sha512_hex(manifest_hash).is_err() {
        return;
    }
    let mut visited = BTreeSet::new();
    let mut stack = vec![manifest_hash.to_string()];
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let mf_key = format!("manifest-{cur}.json");
        target.insert(mf_key.clone());
        let Ok(Some(raw)) = objects.get_object(ns, &mf_key) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<ChunkManifest>(&raw) else {
            continue;
        };
        for ch in manifest.referenced_chunks() {
            target.insert(format!("chunk-{ch}.bin"));
        }
        if let Some(parent_mf) = manifest.recipe.parent_manifest() {
            stack.push(parent_mf.to_string());
        }
    }
}

fn collect_blob_ref_keys(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    blob_ref: &BlobRef,
    target: &mut BTreeSet<String>,
) {
    if let Some(mf_hash) = blob_ref.chunk_manifest.as_deref() {
        collect_manifest_closure_keys(objects, ns, mf_hash, target);
    }
}

fn collect_key_with_closure(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    key: &str,
    target: &mut BTreeSet<String>,
) {
    target.insert(key.to_string());
    if let Some(mf_hash) = key
        .strip_prefix("manifest-")
        .and_then(|s| s.strip_suffix(".json"))
    {
        collect_manifest_closure_keys(objects, ns, mf_hash, target);
    }
}

fn collect_checkpoint_keys(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    cp_hash: &str,
    target: &mut BTreeSet<String>,
) {
    let cp_key = format!("{cp_hash}.json");
    target.insert(cp_key.clone());
    let Ok(Some(raw)) = objects.get_object(ns, &cp_key) else {
        return;
    };
    let Ok(cp) = serde_json::from_slice::<FrontierCheckpoint>(&raw) else {
        return;
    };
    for header in cp.node_headers.values() {
        let blob_key = format!("{}.json", header.blob_hash);
        target.insert(blob_key.clone());
        if let Ok(Some(node_raw)) = objects.get_object(ns, &blob_key) {
            if let Ok(node) = serde_json::from_slice::<SemanticNode>(&node_raw) {
                if let Some(ref blob_ref) = node.blob_ref {
                    collect_blob_ref_keys(objects, ns, blob_ref, target);
                } else if let Some(bin_hash) = legacy_binary_asset_digest(&node) {
                    target.insert(format!("{bin_hash}.bin"));
                }
            }
        }
    }
}

fn collect_patch_keys(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    patch: &CausalPatch,
    target: &mut BTreeSet<String>,
) {
    for op in &patch.mutates {
        if let Some(blob_ref) = op.blob_ref() {
            collect_blob_ref_keys(objects, ns, blob_ref, target);
        }
        if let ket_core::GraphOp::AddNode { node } = op {
            if let Some(bin_hash) = legacy_binary_asset_digest(node) {
                target.insert(format!("{bin_hash}.bin"));
            }
        }
    }
}

struct PreparedKeyringShred {
    encoded_keyring: Option<Vec<u8>>,
    records: BTreeMap<String, ShreddedScopeRecord>,
}

fn prepare_shred_keyring_objects(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    scope_ids: &[String],
    actor_id: &str,
    reason: Option<&str>,
    now_unix: u64,
) -> Result<PreparedKeyringShred, TenantError> {
    const KEYRING_KEY: &str = "keyring.json";
    let Some(raw) = objects.get_object(ns, KEYRING_KEY)? else {
        return Ok(PreparedKeyringShred {
            encoded_keyring: None,
            records: BTreeMap::new(),
        });
    };
    let mut manifest: KeyringManifest = serde_json::from_slice(&raw)
        .map_err(|e| TenantError::Internal(format!("corrupt keyring.json in '{ns}': {e}")))?;
    let mut records = BTreeMap::new();
    for scope_id in scope_ids {
        if !manifest.scopes.contains_key(scope_id)
            && !manifest.shredded_scopes.contains_key(scope_id)
        {
            continue;
        }
        let rec = manifest
            .shred_scope(scope_id, actor_id, reason.map(str::to_owned), now_unix)
            .map_err(TenantError::BadRequest)?;
        records.insert(scope_id.clone(), rec);
    }
    if records.is_empty() {
        return Ok(PreparedKeyringShred {
            encoded_keyring: None,
            records,
        });
    }
    let encoded =
        serde_json::to_vec_pretty(&manifest).map_err(|e| TenantError::Internal(e.to_string()))?;
    Ok(PreparedKeyringShred {
        encoded_keyring: Some(encoded),
        records,
    })
}

fn commit_shredded_keyring(
    objects: &dyn crate::storage::ObjectStore,
    ns: &str,
    encoded: &[u8],
) -> Result<(), TenantError> {
    const KEYRING_KEY: &str = "keyring.json";
    objects.delete_object(ns, KEYRING_KEY)?;
    objects.put_object(ns, KEYRING_KEY, encoded)?;
    Ok(())
}

type OrgRetentionUpdateState = (
    OrgRecord,
    Vec<(String, u64)>,
    ServerOrgRetentionUpdatePreview,
);

impl TenantManager {
    /// Retrieve an organization's [`RetentionQuotaPolicy`].
    pub fn get_org_retention_policy(
        &self,
        org_id: &str,
    ) -> Result<RetentionQuotaPolicy, TenantError> {
        validate_identifier(org_id, "org")?;
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        Ok(org.retention_policy)
    }

    fn compute_org_retention_update_state(
        &self,
        org_id: &str,
        policy: &RetentionQuotaPolicy,
    ) -> Result<OrgRetentionUpdateState, TenantError> {
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut existing_repos = self.metadata.list_repos(org_id)?;
        existing_repos.sort_by(|a, b| a.repo.cmp(&b.repo));
        for repo in &existing_repos {
            if let Err(err) = repo.retention_override.merge_with_org(policy) {
                self.record_security_denial_metric(
                    "quota_escalation",
                    "admin",
                    &err,
                    Some(repo.namespace()),
                );
                return Err(TenantError::Forbidden(err));
            }
        }
        let expected_repo_versions: Vec<(String, u64)> = existing_repos
            .iter()
            .map(|r| (r.repo.clone(), r.version))
            .collect();
        let repo_states: Vec<serde_json::Value> = existing_repos
            .iter()
            .map(|r| {
                json!({
                    "repo": r.repo,
                    "version": r.version,
                    "retentionOverrideDigest": sha256_canonical_json(&r.retention_override),
                })
            })
            .collect();
        let affected_repos: Vec<String> = existing_repos
            .iter()
            .map(crate::storage::RepoRecord::namespace)
            .collect();
        let canonical = json!({
            "org": org_id,
            "orgVersion": org.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "currentRetentionDigest": sha256_canonical_json(&org.retention_policy),
            "proposedRetentionDigest": sha256_canonical_json(policy),
            "repos": repo_states,
        });
        let plan_id = compute_server_plan_digest("server-org-retention-update", &canonical);
        let preview = ServerOrgRetentionUpdatePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            org_version: org.version,
            unchanged: org.retention_policy == *policy,
            current_retention_policy: org.retention_policy.clone(),
            proposed_retention_policy: policy.clone(),
            affected_repo_count: affected_repos.len(),
            affected_repos,
        };
        Ok((org, expected_repo_versions, preview))
    }

    /// Preview updating an organization's [`RetentionQuotaPolicy`], validating all existing
    /// repository quota ceilings and returning a deterministic server-side `planId`.
    pub fn preview_update_org_retention_policy(
        &self,
        org_id: &str,
        policy: &RetentionQuotaPolicy,
    ) -> Result<ServerOrgRetentionUpdatePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let (_, _, preview) = self.compute_org_retention_update_state(org_id, policy)?;
        Ok(preview)
    }

    /// Update an organization's [`RetentionQuotaPolicy`], failing closed if any existing
    /// repository override violates the new organization storage quota ceiling.
    #[allow(clippy::needless_pass_by_value)]
    pub fn update_org_retention_policy(
        &self,
        org_id: &str,
        policy: RetentionQuotaPolicy,
    ) -> Result<OrgRecord, TenantError> {
        self.update_org_retention_policy_with_plan(org_id, &policy, None)
            .map(|(org, _)| org)
    }

    /// Update an organization's [`RetentionQuotaPolicy`], atomically revalidating repo quota
    /// ceilings and `expected_plan_id` (when supplied) under versioned org CAS.
    pub fn update_org_retention_policy_with_plan(
        &self,
        org_id: &str,
        policy: &RetentionQuotaPolicy,
        expected_plan_id: Option<&str>,
    ) -> Result<(OrgRecord, String), TenantError> {
        validate_identifier(org_id, "org")?;
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let (mut org, expected_repo_versions, preview) =
            self.compute_org_retention_update_state(org_id, policy)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server org retention", supplied, &preview.plan_id)?;
        }
        let expected_version = org.version;
        org.retention_policy = policy.clone();
        let (updated, _) = match self
            .metadata
            .compare_and_swap_org_with_repo_checks_and_events(
                expected_version,
                org,
                &expected_repo_versions,
                Vec::new(),
                self.outbox_retention(),
            ) {
            Ok(res) => res,
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let (_, _, fresh) = self.compute_org_retention_update_state(org_id, policy)?;
                verify_server_plan(
                    "server org retention",
                    expected_plan_id.unwrap_or_default(),
                    &fresh.plan_id,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on org '{org_id}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        };
        Ok((updated, preview.plan_id))
    }

    /// Retrieve effective retention policy, quota limits, and current storage usage for `<org>/<repo>`.
    pub fn get_repo_retention_status(
        &self,
        org_id: &str,
        repo_name: &str,
    ) -> Result<RepoRetentionStatus, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let effective = repo
            .retention_override
            .merge_with_org(&org.retention_policy)
            .map_err(TenantError::Forbidden)?;
        let objs = self.objects.list_objects_with_sizes(&ns, "")?;
        let object_count = objs.len() as u64;
        let used_bytes: u64 = objs.iter().map(|(_, s)| *s).sum();
        self.telemetry.record_storage_usage(
            &ns,
            used_bytes,
            object_count,
            effective.max_storage_bytes,
        );
        Ok(RepoRetentionStatus {
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            org_policy: org.retention_policy,
            repo_override: repo.retention_override,
            effective_policy: effective,
            used_bytes,
            object_count,
        })
    }

    fn compute_repo_retention_update_state(
        &self,
        org_id: &str,
        repo_name: &str,
        retention_override: &RepoRetentionQuotaOverride,
    ) -> Result<
        (
            OrgRecord,
            crate::storage::RepoRecord,
            RetentionQuotaPolicy,
            ServerRepoRetentionUpdatePreview,
        ),
        TenantError,
    > {
        let ns = format!("{org_id}/{repo_name}");
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let effective = retention_override
            .merge_with_org(&org.retention_policy)
            .map_err(|err| {
                self.record_security_denial_metric(
                    "quota_escalation",
                    "admin",
                    &err,
                    Some(ns),
                );
                TenantError::Forbidden(err)
            })?;
        let canonical = json!({
            "org": org_id,
            "repo": repo_name,
            "orgVersion": org.version,
            "orgRetentionDigest": sha256_canonical_json(&org.retention_policy),
            "repoVersion": repo.version,
            "currentRepoRetentionDigest": sha256_canonical_json(&repo.retention_override),
            "proposedRepoRetentionDigest": sha256_canonical_json(retention_override),
        });
        let plan_id = compute_server_plan_digest("server-repo-retention-update", &canonical);
        let preview = ServerRepoRetentionUpdatePreview {
            ok: true,
            dry_run: true,
            plan_id,
            org: org_id.to_owned(),
            repo: repo_name.to_owned(),
            org_version: org.version,
            repo_version: repo.version,
            unchanged: repo.retention_override == *retention_override,
            org_policy: org.retention_policy.clone(),
            current_repo_override: repo.retention_override.clone(),
            proposed_repo_override: retention_override.clone(),
            effective_policy: effective.clone(),
        };
        Ok((org, repo, effective, preview))
    }

    /// Preview updating a repository's [`RepoRetentionQuotaOverride`], validating against the live
    /// organization quota ceiling and returning a deterministic server-side `planId`.
    pub fn preview_update_repo_retention_override(
        &self,
        org_id: &str,
        repo_name: &str,
        retention_override: &RepoRetentionQuotaOverride,
    ) -> Result<ServerRepoRetentionUpdatePreview, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (_, _, _, preview) =
            self.compute_repo_retention_update_state(org_id, repo_name, retention_override)?;
        Ok(preview)
    }

    /// Update a repository's [`RepoRetentionQuotaOverride`], failing closed on quota escalation.
    pub fn update_repo_retention_override(
        &self,
        org_id: &str,
        repo_name: &str,
        retention_override: RepoRetentionQuotaOverride,
    ) -> Result<RepoRetentionStatus, TenantError> {
        self.update_repo_retention_override_with_plan(org_id, repo_name, retention_override, None)
            .map(|(status, _)| status)
    }

    /// Update a repository's [`RepoRetentionQuotaOverride`], atomically revalidating org quota
    /// ceilings and `expected_plan_id` (when supplied) against live org and repository versions.
    pub fn update_repo_retention_override_with_plan(
        &self,
        org_id: &str,
        repo_name: &str,
        retention_override: RepoRetentionQuotaOverride,
        expected_plan_id: Option<&str>,
    ) -> Result<(RepoRetentionStatus, String), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        let ns = format!("{org_id}/{repo_name}");
        let org_lock = self.write_lock(org_id)?;
        let _org_guard = org_lock.enter();
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let (org, mut repo, effective, preview) =
            self.compute_repo_retention_update_state(org_id, repo_name, &retention_override)?;
        if let Some(supplied) = expected_plan_id {
            verify_server_plan("server repo retention", supplied, &preview.plan_id)?;
        }
        let expected_version = repo.version;
        let expected_org_version = org.version;
        repo.retention_override = retention_override.clone();
        match self
            .metadata
            .compare_and_swap_repo_with_org_check_and_events(
                expected_version,
                expected_org_version,
                repo,
                Vec::new(),
                self.outbox_retention(),
            ) {
            Ok(_) => {}
            Err(StorageError::Conflict(_)) if expected_plan_id.is_some() => {
                let (_, _, _, fresh) = self.compute_repo_retention_update_state(
                    org_id,
                    repo_name,
                    &retention_override,
                )?;
                verify_server_plan(
                    "server repo retention",
                    expected_plan_id.unwrap_or_default(),
                    &fresh.plan_id,
                )?;
                return Err(TenantError::Conflict(format!(
                    "concurrent metadata update on '{ns}'"
                )));
            }
            Err(err) => return Err(map_storage_error(err)),
        }
        let objs = self.objects.list_objects_with_sizes(&ns, "")?;
        let object_count = objs.len() as u64;
        let used_bytes: u64 = objs.iter().map(|(_, s)| *s).sum();
        self.telemetry.record_storage_usage(
            &ns,
            used_bytes,
            object_count,
            effective.max_storage_bytes,
        );
        Ok((
            RepoRetentionStatus {
                org: org_id.to_string(),
                repo: repo_name.to_string(),
                org_policy: org.retention_policy,
                repo_override: retention_override,
                effective_policy: effective,
                used_bytes,
                object_count,
            },
            preview.plan_id,
        ))
    }

    /// Atomically enforce the repository's effective `max_storage_bytes` quota, store `bytes`
    /// under `(ns, key)`, register an automatic in-flight upload lease protecting `key` from
    /// concurrent GC sweeps, and refresh Prometheus storage usage metrics.
    pub(crate) fn put_object_with_quota_and_lease(
        &self,
        caller: &TenantCaller,
        key: &str,
        bytes: &[u8],
    ) -> Result<bool, TenantError> {
        self.store_upload(caller, &[(key.to_string(), bytes.len() as u64)], |ns, _| {
            Ok(self.objects.put_object(ns, key, bytes)?)
        })
    }

    pub(crate) fn store_upload(
        &self,
        caller: &TenantCaller,
        entries: &[(String, u64)],
        store: impl FnOnce(&str, &BTreeSet<String>) -> Result<bool, TenantError>,
    ) -> Result<bool, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let org = self
            .metadata
            .get_org(&caller.org)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{}' not found", caller.org)))?;
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let effective = repo
            .retention_override
            .merge_with_org(&org.retention_policy)
            .map_err(TenantError::Forbidden)?;

        let objs = self.objects.list_objects_with_sizes(&ns, "")?;
        let used = objs.iter().map(|(_, size)| *size).sum::<u64>();
        let count = objs.len() as u64;
        let present: BTreeSet<_> = objs.into_iter().map(|(key, _)| key).collect();
        let missing: BTreeSet<_> = entries
            .iter()
            .filter(|(key, _)| !present.contains(key))
            .map(|(key, _)| key.clone())
            .collect();
        let incoming_len = entries
            .iter()
            .filter(|(key, _)| missing.contains(key))
            .map(|(_, size)| size)
            .sum::<u64>();
        if let Some(quota) = effective.max_storage_bytes {
            if !missing.is_empty() && used.saturating_add(incoming_len) > quota {
                let msg = format!("repository '{ns}' storage quota exceeded: used={used} bytes, incoming={incoming_len} bytes, maxStorageBytes={quota}");
                self.record_security_denial_metric(
                    "quota_exceeded",
                    &caller.actor_id,
                    &msg,
                    Some(ns.clone()),
                );
                self.telemetry
                    .record_storage_usage(&ns, used, count, Some(quota));
                return Err(TenantError::QuotaExceeded(msg));
            }
        }
        let lease_exp = unix_now().saturating_add(effective.abandoned_upload_ttl_secs);
        if let Some(shared) = self.metadata.coordination() {
            let keys: Vec<_> = entries.iter().map(|(key, _)| key.clone()).collect();
            shared.pin(&ns, &keys, lease_exp)?;
        } else {
            for (key, _) in entries {
                self.record_auto_upload_lease(&ns, key, lease_exp);
            }
        }
        let created = store(&ns, &missing)?;
        self.telemetry.record_storage_usage(
            &ns,
            used.saturating_add(incoming_len),
            count + missing.len() as u64,
            effective.max_storage_bytes,
        );
        Ok(created)
    }

    /// Acquire or renew an explicit persisted upload-in-progress lease for `<org>/<repo>`.
    pub fn acquire_upload_lease(
        &self,
        caller: &TenantCaller,
        req: AcquireUploadLeaseRequest,
    ) -> Result<AcquireUploadLeaseResponse, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let org = self
            .metadata
            .get_org(&caller.org)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{}' not found", caller.org)))?;
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        let effective = repo
            .retention_override
            .merge_with_org(&org.retention_policy)
            .map_err(TenantError::Forbidden)?;

        let mut pinned = BTreeSet::new();
        for key in req.keys {
            validate_object_key(&key, "object key")?;
            pinned.insert(key);
        }
        for ch in req.chunks {
            validate_sha512_hex(&ch).map_err(TenantError::BadRequest)?;
            pinned.insert(format!("chunk-{ch}.bin"));
        }
        for mf in req.manifests {
            validate_sha512_hex(&mf).map_err(TenantError::BadRequest)?;
            pinned.insert(format!("manifest-{mf}.json"));
        }

        let lease_id = if let Some(id) = req.lease_id {
            validate_identifier(&id, "leaseId")?;
            id
        } else {
            let mut raw = [0u8; 12];
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut raw)
                .map_err(|e| TenantError::Internal(e.to_string()))?;
            format!("lease_{}", hex::encode(raw))
        };

        let now = req.now_unix.unwrap_or_else(unix_now);
        let ttl = req.ttl_secs.unwrap_or(effective.abandoned_upload_ttl_secs);
        let expires_at_unix = now.saturating_add(ttl);
        let lease = ServerUploadLease {
            lease_id: lease_id.clone(),
            owner: caller.actor_id.clone(),
            created_at_unix: now,
            expires_at_unix,
            keys: pinned,
        };
        let pinned_keys = lease.keys.len();
        repo.gc_state.upload_leases.insert(lease_id.clone(), lease);
        self.metadata
            .compare_and_swap_repo(expected_version, repo)
            .map_err(map_storage_error)?;
        Ok(AcquireUploadLeaseResponse {
            lease_id,
            owner: caller.actor_id.clone(),
            expires_at_unix,
            pinned_keys,
        })
    }

    /// Release an explicit upload-in-progress lease by `lease_id`.
    pub fn release_upload_lease(
        &self,
        caller: &TenantCaller,
        lease_id: &str,
    ) -> Result<bool, TenantError> {
        validate_identifier(lease_id, "leaseId")?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        let removed = repo.gc_state.upload_leases.remove(lease_id).is_some();
        if removed {
            self.metadata
                .compare_and_swap_repo(expected_version, repo)
                .map_err(map_storage_error)?;
        }
        Ok(removed)
    }

    /// Associate ciphertext object keys with a confidentiality scope so crypto-shredding
    /// can categorize and physically purge them during GC sweep.
    pub fn register_scope_ciphertext_keys(
        &self,
        org_id: &str,
        repo_name: &str,
        scope_id: &str,
        keys: Vec<String>,
    ) -> Result<(), TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        validate_scope_id(scope_id).map_err(TenantError::BadRequest)?;
        for key in &keys {
            validate_object_key(key, "object key")?;
        }
        let ns = format!("{org_id}/{repo_name}");
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        repo.gc_state
            .scope_object_keys
            .entry(scope_id.to_string())
            .or_default()
            .extend(keys);
        self.metadata
            .compare_and_swap_repo(expected_version, repo)
            .map_err(map_storage_error)?;
        Ok(())
    }

    /// Retire an active proposal in `<org>/<repo>`, moving its patches/objects into
    /// `gc_state.retired_proposals` so they are preserved during `retired_proposal_retention_secs`
    /// and later reclaimed under `expired_proposals`.
    pub fn retire_proposal(
        &self,
        caller: &TenantCaller,
        slug: &str,
        now_unix: Option<u64>,
    ) -> Result<ServerRetiredProposal, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        if repo.intake.items.contains_key(slug) {
            return Err(TenantError::Forbidden(
                "Use revision-bound intake rejection".into(),
            ));
        }
        let proposal = repo
            .track_state
            .proposals
            .remove(slug)
            .ok_or_else(|| TenantError::NotFound(format!("proposal '{slug}' not found")))?;
        let mut keys = BTreeSet::new();
        for pid in &proposal.patch_ids {
            if let Some(patch) = repo.track_state.patch_catalog.get(pid) {
                collect_patch_keys(self.objects.as_ref(), &ns, patch, &mut keys);
            }
        }
        let retired = ServerRetiredProposal {
            slug: slug.to_string(),
            retired_at_unix: now_unix.unwrap_or_else(unix_now),
            patch_ids: proposal.patch_ids,
            keys,
        };
        repo.gc_state.retired_proposals.retain(|r| r.slug != slug);
        repo.gc_state.retired_proposals.push(retired.clone());
        let staged = vec![crate::outbox::PendingRepoEvent::public(
            ns,
            ket_core::event_types::PROPOSAL_DELETED,
            Some(caller.actor_id.clone()),
            None,
            serde_json::json!({
                "kind": "deleted",
                "slug": retired.slug,
                "patchIds": retired.patch_ids,
            }),
        )];
        let (_, committed_events) = self
            .metadata
            .compare_and_swap_repo_with_events(
                expected_version,
                repo,
                staged,
                self.outbox_retention(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed_events);
        Ok(retired)
    }

    /// Immediately crypto-shred a confidentiality scope on `ket-server`: destroys all wrapped DEK
    /// entries for `scope_id` in any stored keyring manifest, records a `ShreddedScopeRecord`
    /// tombstone on the repository, and optionally sweeps unreferenced ciphertext objects immediately.
    pub fn shred_repo_scope(
        &self,
        org_id: &str,
        repo_name: &str,
        req: ServerShredScopeRequest,
    ) -> Result<ServerShredScopeReport, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        if req.dry_run && req.plan_id.is_some() {
            return Err(TenantError::BadRequest(
                "cannot specify both dryRun and planId".into(),
            ));
        }
        validate_scope_id(&req.scope_id).map_err(TenantError::BadRequest)?;
        for key in &req.ciphertext_keys {
            validate_object_key(key, "object key")?;
        }
        let ns = format!("{org_id}/{repo_name}");
        let actor = req.actor_id.unwrap_or_else(|| "admin".to_string());
        let now = req.now_unix.unwrap_or_else(unix_now);
        let mut sorted_ct_keys = req.ciphertext_keys.clone();
        sorted_ct_keys.sort();
        sorted_ct_keys.dedup();

        let (plan_id, shredded_record, keyring_destroyed) = {
            let repo_lock = self.write_lock(&ns)?;
            let _repo_guard = repo_lock.enter();
            let org = self
                .metadata
                .get_org(org_id)?
                .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
            let mut repo = self
                .metadata
                .get_repo(org_id, repo_name)?
                .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
            let expected_version = repo.version;
            let keyring_sha256 = self
                .objects
                .get_object(&ns, "keyring.json")?
                .map(|bytes| hex::encode(Sha256::digest(&bytes)));
            let tracked_scope_keys: Vec<String> = repo
                .gc_state
                .scope_object_keys
                .get(&req.scope_id)
                .map_or_default(|s| s.iter().cloned().collect());
            let existing_shredded: Vec<(&str, u64)> = repo
                .gc_state
                .shredded_scopes
                .iter()
                .map(|(k, v)| (k.as_str(), v.last_epoch))
                .collect();
            let canonical = json!({
                "org": org_id,
                "repo": repo_name,
                "repoVersion": repo.version,
                "orgPolicyDigest": sha256_canonical_json(&org.policy),
                "orgRetentionDigest": sha256_canonical_json(&org.retention_policy),
                "repoOverrideDigest": sha256_canonical_json(&repo.repo_override),
                "repoRetentionDigest": sha256_canonical_json(&repo.retention_override),
                "scopeId": req.scope_id,
                "sweepImmediately": req.sweep_immediately,
                "ciphertextKeys": sorted_ct_keys,
                "trackedScopeKeys": tracked_scope_keys,
                "existingShreddedScopes": existing_shredded,
                "keyringSha256": keyring_sha256,
            });
            let plan_id = compute_server_plan_digest("server-shred-scope", &canonical);

            if req.dry_run {
                let preview_record = repo
                    .gc_state
                    .shredded_scopes
                    .get(&req.scope_id)
                    .cloned()
                    .unwrap_or_else(|| ShreddedScopeRecord {
                        scope_id: req.scope_id.clone(),
                        last_epoch: 0,
                        destroyed_epochs: Vec::new(),
                        shredded_at_unix: now,
                        shredded_by: actor.clone(),
                        reason: req.reason.clone(),
                    });
                return Ok(ServerShredScopeReport {
                    org: org_id.to_string(),
                    repo: repo_name.to_string(),
                    dry_run: true,
                    plan_id,
                    shredded: preview_record,
                    keyring_deks_destroyed: false,
                    purged_keys: Vec::new(),
                    purged_bytes: 0,
                });
            }

            match req.plan_id.as_deref() {
                Some(supplied) => verify_server_plan("server gc shred-scope", supplied, &plan_id)?,
                None => {
                    return Err(TenantError::ConfirmationRequired(
                        ConfirmationRequiredError {
                            operation: "server gc shred-scope".to_owned(),
                            plan_id: plan_id.clone(),
                            message: format!(
                                "Refusing irreversible crypto-shredding of scope '{}' without explicit plan authorization",
                                req.scope_id
                            ),
                            details: json!({
                                "planId": plan_id,
                                "scopeId": req.scope_id,
                                "sweepImmediately": req.sweep_immediately,
                                "ciphertextKeys": sorted_ct_keys,
                            }),
                        },
                    ));
                }
            }

            if !req.ciphertext_keys.is_empty() {
                repo.gc_state
                    .scope_object_keys
                    .entry(req.scope_id.clone())
                    .or_default()
                    .extend(req.ciphertext_keys.iter().cloned());
            }

            let mut prepared = prepare_shred_keyring_objects(
                self.objects.as_ref(),
                &ns,
                std::slice::from_ref(&req.scope_id),
                &actor,
                req.reason.as_deref(),
                now,
            )?;
            let keyring_rec = prepared.records.remove(&req.scope_id);
            let encoded_keyring = prepared.encoded_keyring;
            let destroyed = encoded_keyring.is_some();

            let record = keyring_rec.unwrap_or_else(|| {
                repo.gc_state
                    .shredded_scopes
                    .get(&req.scope_id)
                    .cloned()
                    .unwrap_or_else(|| ShreddedScopeRecord {
                        scope_id: req.scope_id.clone(),
                        last_epoch: 0,
                        destroyed_epochs: Vec::new(),
                        shredded_at_unix: now,
                        shredded_by: actor.clone(),
                        reason: req.reason.clone(),
                    })
            });
            repo.gc_state
                .shredded_scopes
                .insert(req.scope_id.clone(), record.clone());
            match self.metadata.compare_and_swap_repo(expected_version, repo) {
                Ok(_) => {}
                Err(StorageError::Conflict(_)) => {
                    return Err(TenantError::StalePlan(StalePlanError {
                        operation: "server gc shred-scope".to_owned(),
                        supplied_plan_id: req.plan_id.unwrap_or_default(),
                        current_plan_id: "changed".to_owned(),
                        message: format!(
                            "Stale server gc shred-scope plan: concurrent metadata update on '{ns}'"
                        ),
                    }));
                }
                Err(err) => return Err(map_storage_error(err)),
            }
            if let Some(ref encoded) = encoded_keyring {
                commit_shredded_keyring(self.objects.as_ref(), &ns, encoded)?;
            }
            (plan_id, record, destroyed)
        };

        let mut purged_keys = Vec::new();
        let mut purged_bytes = 0u64;
        if req.sweep_immediately {
            let gc_report = self.run_repo_gc(
                org_id,
                repo_name,
                &ServerGcRequest {
                    dry_run: false,
                    grace_secs: Some(0),
                    shred_scopes: Vec::new(),
                    shred_reason: None,
                    actor_id: Some(actor),
                    now_unix: Some(now),
                    plan_id: None,
                },
            )?;
            purged_bytes = gc_report.swept.excised_patches.bytes;
            if let Some(repo_after) = self.metadata.get_repo(org_id, repo_name)? {
                if let Some(tracked) = repo_after.gc_state.scope_object_keys.get(&req.scope_id) {
                    for k in tracked {
                        if !self.objects.has_object(&ns, k)? {
                            purged_keys.push(k.clone());
                        }
                    }
                }
            }
            self.telemetry.record_gc_sweep(
                &ns,
                true,
                0,
                0,
                gc_report.marked_objects as u64,
                gc_report.marked_bytes,
                1,
            );
        } else {
            self.telemetry.record_gc_sweep(&ns, true, 0, 0, 0, 0, 1);
        }

        Ok(ServerShredScopeReport {
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            dry_run: false,
            plan_id,
            shredded: shredded_record,
            keyring_deks_destroyed: keyring_destroyed,
            purged_keys,
            purged_bytes,
        })
    }

    /// Execute reachability-based two-phase mark-and-sweep GC for `<org>/<repo>`, using
    /// [`ObjectStore::delete_objects`] for S3/filesystem/in-memory batch deletion and updating
    /// Prometheus storage & GC sweep metrics.
    pub fn run_repo_gc(
        &self,
        org_id: &str,
        repo_name: &str,
        req: &ServerGcRequest,
    ) -> Result<ServerGcReport, TenantError> {
        validate_identifier(org_id, "org")?;
        validate_identifier(repo_name, "repo")?;
        if req.dry_run && req.plan_id.is_some() {
            return Err(TenantError::BadRequest(
                "cannot specify both dryRun and planId".into(),
            ));
        }
        let mut sorted_shred_scopes = Vec::with_capacity(req.shred_scopes.len());
        for scope_id in &req.shred_scopes {
            validate_scope_id(scope_id).map_err(TenantError::BadRequest)?;
            sorted_shred_scopes.push(scope_id.clone());
        }
        sorted_shred_scopes.sort();
        sorted_shred_scopes.dedup();

        let ns = format!("{org_id}/{repo_name}");
        let now_unix = req.now_unix.unwrap_or_else(unix_now);
        let actor = req.actor_id.clone().unwrap_or_else(|| "admin".to_string());

        let repo_lock = self.write_lock(&ns)?;
        let _repo_guard = repo_lock.enter();
        let org = self
            .metadata
            .get_org(org_id)?
            .ok_or_else(|| TenantError::NotFound(format!("org '{org_id}' not found")))?;
        let mut repo = self
            .metadata
            .get_repo(org_id, repo_name)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        let expected_version = repo.version;
        let effective = repo
            .retention_override
            .merge_with_org(&org.retention_policy)
            .map_err(TenantError::Forbidden)?;
        let grace_secs = req.grace_secs.unwrap_or(effective.gc_grace_secs);
        let keyring_sha256 = self
            .objects
            .get_object(&ns, "keyring.json")?
            .map(|bytes| hex::encode(Sha256::digest(&bytes)));

        let mut live_keys: BTreeSet<String> = BTreeSet::new();
        let mut abandoned_keys: BTreeSet<String> = BTreeSet::new();
        let mut expired_proposal_keys: BTreeSet<String> = BTreeSet::new();
        let mut excised_keys: BTreeSet<String> = BTreeSet::new();

        live_keys.insert("keyring.json".to_string());

        if let Some(ref head) = repo.head {
            live_keys.insert(format!("{}.json", head.manifest));
        }

        if let Some(ref inv) = repo.inventory {
            collect_checkpoint_keys(self.objects.as_ref(), &ns, &inv.genesis, &mut live_keys);
            collect_checkpoint_keys(self.objects.as_ref(), &ns, &inv.latest, &mut live_keys);
            let retain_start = effective
                .retained_audit_entries
                .map_or(0, |keep| inv.audit.len().saturating_sub(keep));
            for (idx, entry_hash) in inv.audit.iter().enumerate() {
                let entry_key = format!("{entry_hash}.json");
                live_keys.insert(entry_key.clone());
                if let Ok(Some(raw)) = self.objects.get_object(&ns, &entry_key) {
                    if let Ok(entry) = serde_json::from_slice::<LogEntry>(&raw) {
                        if repo.track_state.excised_patch_ids.contains(&entry.patch.id) {
                            collect_patch_keys(
                                self.objects.as_ref(),
                                &ns,
                                &entry.patch,
                                &mut excised_keys,
                            );
                        } else if idx >= retain_start || !inv.releases.is_empty() {
                            collect_patch_keys(
                                self.objects.as_ref(),
                                &ns,
                                &entry.patch,
                                &mut live_keys,
                            );
                        }
                    }
                }
            }
        }

        if let Some(ref tip) = repo.tip_state {
            if !tip.tip_checkpoint_hash.is_empty() {
                collect_checkpoint_keys(
                    self.objects.as_ref(),
                    &ns,
                    &tip.tip_checkpoint_hash,
                    &mut live_keys,
                );
            }
        }

        for proposal in repo.track_state.proposals.values() {
            for pid in &proposal.patch_ids {
                if let Some(patch) = repo.track_state.patch_catalog.get(pid) {
                    collect_patch_keys(self.objects.as_ref(), &ns, patch, &mut live_keys);
                }
            }
        }
        for track_state in repo.track_state.tracks.values() {
            for pid in &track_state.patch_ids {
                if !repo.track_state.excised_patch_ids.contains(pid) {
                    if let Some(patch) = repo.track_state.patch_catalog.get(pid) {
                        collect_patch_keys(self.objects.as_ref(), &ns, patch, &mut live_keys);
                    }
                }
            }
        }

        let mut surviving_retired_proposals = Vec::new();
        for rp in &repo.gc_state.retired_proposals {
            let expired = now_unix.saturating_sub(rp.retired_at_unix)
                >= effective.retired_proposal_retention_secs;
            let target = if expired {
                &mut expired_proposal_keys
            } else {
                &mut live_keys
            };
            for pid in &rp.patch_ids {
                if let Some(patch) = repo.track_state.patch_catalog.get(pid) {
                    collect_patch_keys(self.objects.as_ref(), &ns, patch, target);
                }
            }
            for k in &rp.keys {
                collect_key_with_closure(self.objects.as_ref(), &ns, k, target);
            }
            if !expired {
                surviving_retired_proposals.push(rp.clone());
            }
        }

        let mut effective_shredded_scopes: BTreeSet<&str> = repo
            .gc_state
            .shredded_scopes
            .keys()
            .map(String::as_str)
            .collect();
        for scope_id in &sorted_shred_scopes {
            effective_shredded_scopes.insert(scope_id.as_str());
        }
        for scope_id in effective_shredded_scopes {
            if let Some(keys) = repo.gc_state.scope_object_keys.get(scope_id) {
                for k in keys {
                    collect_key_with_closure(self.objects.as_ref(), &ns, k, &mut excised_keys);
                }
            }
        }

        let mut active_leases = 0usize;
        let mut expired_persisted_lease_ids = Vec::new();
        for (lease_id, lease) in &repo.gc_state.upload_leases {
            if lease.expires_at_unix > now_unix {
                active_leases += 1;
                for k in &lease.keys {
                    collect_key_with_closure(self.objects.as_ref(), &ns, k, &mut live_keys);
                }
            } else {
                expired_persisted_lease_ids.push(lease_id.clone());
                for k in &lease.keys {
                    collect_key_with_closure(self.objects.as_ref(), &ns, k, &mut abandoned_keys);
                }
            }
        }

        let auto_leases_snapshot = if let Some(shared) = self.metadata.coordination() {
            shared.leases(&ns)?
        } else {
            self.snapshot_auto_upload_leases(&ns)
        };
        let mut expired_auto_lease_keys = Vec::new();
        for (k, exp) in &auto_leases_snapshot {
            if *exp > now_unix {
                active_leases += 1;
                collect_key_with_closure(self.objects.as_ref(), &ns, k, &mut live_keys);
            } else {
                expired_auto_lease_keys.push(k.clone());
                collect_key_with_closure(self.objects.as_ref(), &ns, k, &mut abandoned_keys);
            }
        }

        let all_objects = self.objects.list_objects_with_sizes(&ns, "")?;
        live_keys.extend(
            all_objects
                .iter()
                .filter(|(key, _)| key.starts_with("plugin-"))
                .map(|(key, _)| key.clone()),
        );
        let has_releases = !repo.release_attestations.is_empty();
        if has_releases {
            for (k, _) in &all_objects {
                if k.starts_with("release-") || k.starts_with("provenance-") {
                    live_keys.insert(k.clone());
                }
            }
        }

        let mut marks: BTreeMap<String, ServerGcMarkEntry> = repo.gc_state.marks.clone();
        let mut report = ServerGcReport {
            org: org_id.to_string(),
            repo: repo_name.to_string(),
            dry_run: req.dry_run,
            grace_secs,
            evaluated_at_unix: now_unix,
            active_leases,
            storage_quota_bytes: effective.max_storage_bytes,
            ..ServerGcReport::default()
        };

        let mut unreachable_keys = BTreeSet::new();
        let mut unreachable_summary: Vec<(&str, u64)> = Vec::new();
        let mut eligible_keys: Vec<(String, GcCategory, u64)> = Vec::new();
        let mut total_bytes_before = 0u64;

        for (key, byte_len) in &all_objects {
            total_bytes_before = total_bytes_before.saturating_add(*byte_len);
            if live_keys.contains(key) {
                report.live_objects += 1;
                report.live_bytes = report.live_bytes.saturating_add(*byte_len);
                marks.remove(key);
                continue;
            }
            unreachable_keys.insert(key.clone());
            unreachable_summary.push((key.as_str(), *byte_len));
            let computed_category = if excised_keys.contains(key) {
                GcCategory::ExcisedPatches
            } else if expired_proposal_keys.contains(key) {
                GcCategory::ExpiredProposals
            } else if abandoned_keys.contains(key) {
                GcCategory::AbandonedUploads
            } else {
                GcCategory::OrphanedChunks
            };

            let entry = marks.entry(key.clone()).or_insert(ServerGcMarkEntry {
                marked_at_unix: now_unix,
                category: computed_category,
                byte_len: *byte_len,
            });
            if computed_category != GcCategory::OrphanedChunks {
                entry.category = computed_category;
            }
            let category = entry.category;
            entry.byte_len = *byte_len;
            report.reclaimable.record(category, *byte_len);

            if now_unix.saturating_sub(entry.marked_at_unix) >= grace_secs {
                eligible_keys.push((key.clone(), category, *byte_len));
            } else {
                report.pending_grace_objects += 1;
                report.pending_grace_bytes = report.pending_grace_bytes.saturating_add(*byte_len);
            }
        }

        marks.retain(|k, _| unreachable_keys.contains(k));
        unreachable_summary.sort_unstable();
        let mut eligible_summary: Vec<(&str, GcCategory, u64)> = eligible_keys
            .iter()
            .map(|(k, c, b)| (k.as_str(), *c, *b))
            .collect();
        eligible_summary.sort_by(|a, b| a.0.cmp(b.0));
        let existing_shredded: Vec<(&str, u64)> = repo
            .gc_state
            .shredded_scopes
            .iter()
            .map(|(k, v)| (k.as_str(), v.last_epoch))
            .collect();
        let canonical_plan = json!({
            "org": org_id,
            "repo": repo_name,
            "repoVersion": repo.version,
            "orgPolicyDigest": sha256_canonical_json(&org.policy),
            "orgRetentionDigest": sha256_canonical_json(&org.retention_policy),
            "repoOverrideDigest": sha256_canonical_json(&repo.repo_override),
            "repoRetentionDigest": sha256_canonical_json(&repo.retention_override),
            "headManifest": repo.head.as_ref().map(|h| h.manifest.as_str()),
            "auditTipHash": repo.audit_tip_hash.as_deref(),
            "auditEntryCount": repo.audit_entry_count,
            "keyringSha256": keyring_sha256,
            "existingShreddedScopes": existing_shredded,
            "shredScopes": sorted_shred_scopes,
            "graceSecs": grace_secs,
            "liveObjects": report.live_objects,
            "liveBytes": report.live_bytes,
            "activeLeases": active_leases,
            "reclaimable": report.reclaimable,
            "eligibleKeysDigest": sha256_canonical_json(&eligible_summary),
            "unreachableKeysDigest": sha256_canonical_json(&unreachable_summary),
        });
        let plan_id = compute_server_plan_digest("server-gc", &canonical_plan);
        report.plan_id.clone_from(&plan_id);

        let mut total_bytes_after = total_bytes_before;
        let mut object_count_after = all_objects.len() as u64;
        let mut shredded_records = Vec::new();

        if !req.dry_run {
            if let Some(ref supplied) = req.plan_id {
                verify_server_plan("server gc", supplied, &plan_id)?;
            } else if !sorted_shred_scopes.is_empty() {
                return Err(TenantError::ConfirmationRequired(
                    ConfirmationRequiredError {
                        operation: "server gc --shred-scope".to_owned(),
                        plan_id: plan_id.clone(),
                        message: format!(
                            "Refusing irreversible crypto-shredding of scope(s) [{}] without explicit plan authorization",
                            sorted_shred_scopes.join(", ")
                        ),
                        details: json!({
                            "planId": plan_id,
                            "shredScopes": sorted_shred_scopes,
                            "reclaimableObjects": report.reclaimable.total_objects(),
                            "reclaimableBytes": report.reclaimable.total_bytes(),
                        }),
                    },
                ));
            }

            let expired_intake = repo.expire_submissions(now_unix);
            let prepared = if sorted_shred_scopes.is_empty() {
                PreparedKeyringShred {
                    encoded_keyring: None,
                    records: BTreeMap::new(),
                }
            } else {
                prepare_shred_keyring_objects(
                    self.objects.as_ref(),
                    &ns,
                    &sorted_shred_scopes,
                    &actor,
                    req.shred_reason.as_deref(),
                    now_unix,
                )?
            };
            let encoded_keyring = prepared.encoded_keyring;
            let mut keyring_recs = prepared.records;
            for scope_id in &sorted_shred_scopes {
                let record = keyring_recs.remove(scope_id).unwrap_or_else(|| {
                    repo.gc_state
                        .shredded_scopes
                        .get(scope_id)
                        .cloned()
                        .unwrap_or_else(|| ShreddedScopeRecord {
                            scope_id: scope_id.clone(),
                            last_epoch: 0,
                            destroyed_epochs: Vec::new(),
                            shredded_at_unix: now_unix,
                            shredded_by: actor.clone(),
                            reason: req.shred_reason.clone(),
                        })
                });
                repo.gc_state
                    .shredded_scopes
                    .insert(scope_id.clone(), record.clone());
                shredded_records.push(record);
            }

            let mut planned_marks = marks.clone();
            for (key, _, _) in &eligible_keys {
                planned_marks.remove(key);
            }
            for lease_id in &expired_persisted_lease_ids {
                repo.gc_state.upload_leases.remove(lease_id);
                report.expired_leases_cleaned += 1;
            }
            repo.gc_state.marks = planned_marks;
            repo.gc_state.retired_proposals = surviving_retired_proposals;

            let updated_gc_state: RepoGcState = repo.gc_state.clone();
            repo.gc_state = updated_gc_state;
            let committed_repo = match self
                .metadata
                .compare_and_swap_repo_with_events_and_intake_wakes(
                    expected_version,
                    repo,
                    Vec::new(),
                    self.outbox_retention(),
                    expired_intake.clone(),
                ) {
                Ok((updated, _)) => updated,
                Err(StorageError::Conflict(_)) if req.plan_id.is_some() => {
                    return Err(TenantError::StalePlan(StalePlanError {
                        operation: "server gc".to_owned(),
                        supplied_plan_id: req.plan_id.clone().unwrap_or_default(),
                        current_plan_id: "changed".to_owned(),
                        message: format!(
                            "Stale server gc plan: concurrent metadata update on '{ns}'"
                        ),
                    }));
                }
                Err(err) => return Err(map_storage_error(err)),
            };
            self.notify_intake_slugs(&ns, &expired_intake);

            if let Some(ref encoded) = encoded_keyring {
                commit_shredded_keyring(self.objects.as_ref(), &ns, encoded)?;
            }

            let delete_key_list: Vec<String> =
                eligible_keys.iter().map(|(k, _, _)| k.clone()).collect();
            let batch_res = if delete_key_list.is_empty() {
                crate::storage::BatchDeleteResult::default()
            } else {
                self.objects.delete_objects(&ns, &delete_key_list)?
            };
            let deleted_set: BTreeSet<String> = batch_res.deleted.into_iter().collect();
            let mut undeleted_marks = Vec::new();
            for (key, category, byte_len) in &eligible_keys {
                if deleted_set.contains(key) {
                    report.swept_objects += 1;
                    report.swept_bytes = report.swept_bytes.saturating_add(*byte_len);
                    report.swept.record(*category, *byte_len);
                    marks.remove(key);
                    total_bytes_after = total_bytes_after.saturating_sub(*byte_len);
                    object_count_after = object_count_after.saturating_sub(1);
                } else if let Some(entry) = marks.get(key) {
                    undeleted_marks.push((key.clone(), entry.clone()));
                }
            }
            report.batch_delete_errors = batch_res.errors;

            if !undeleted_marks.is_empty() {
                let mut patched = committed_repo;
                let patched_version = patched.version;
                for (k, entry) in undeleted_marks {
                    patched.gc_state.marks.insert(k, entry);
                }
                let _ = self
                    .metadata
                    .compare_and_swap_repo(patched_version, patched);
            }

            if !expired_auto_lease_keys.is_empty() {
                report.expired_leases_cleaned +=
                    self.prune_expired_auto_upload_leases(&ns, now_unix);
            }
        }

        report.shredded_scopes = shredded_records;
        report.marked_objects = marks.len();
        report.marked_bytes = marks.values().map(|m| m.byte_len).sum();
        report.storage_used_bytes_after = total_bytes_after;

        self.telemetry.record_storage_usage(
            &ns,
            total_bytes_after,
            object_count_after,
            effective.max_storage_bytes,
        );
        self.telemetry.record_gc_sweep(
            &ns,
            req.dry_run,
            report.swept_objects as u64,
            report.swept_bytes,
            report.marked_objects as u64,
            report.marked_bytes,
            report.shredded_scopes.len() as u64,
        );

        Ok(report)
    }
}
