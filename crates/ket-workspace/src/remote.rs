//! Ket object protocol v1 for local filesystem and hosted HTTP(S) `ket-server` remotes.
//!
//! `HEAD` authenticates an immutable inventory. Each signed audit entry is also
//! its DAG node (patch ID, parent IDs, and operations), addressed once by `SHA-384`.

pub mod change_set;
pub mod pack;
use crate::workspace::RemoteConfig;
use crate::{write_atomic, ContentObjectStore, FrontierCheckpoint, KetWorkspaceServer};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    apply_patch_set, ActorType, BlobRef, CausalPatch, FinalityState, FrontierId, GraphOp, KetRepo,
    LandingAuthorization, NodeKind, Principal, SemanticGraph, SemanticNode, TrackManager,
    TracksConfig,
};
use ket_crypto::change_set::{
    encode_audit_log_object, log_entry_v2_hash, mixed_log_tip_hash, parse_audit_log_object,
    verify_downgrade_guard, verify_mixed_audit_log_integrity, AuditLogEntry, FormatActivationRecord,
    LogEntryV2, LogEntryV2Body, RepositoryBinding, AUDIT_LOG_SCHEMA_VERSION_V2, DOMAIN_SYNC_V2,
};
use ket_crypto::{
    allows_pattern, authorize_cosigner_with_context, authorize_patch_with_context,
    canonical_cert_pop_payload, canonical_rpc_action_payload, patch_digest_sha512,
    persistence::sync_directory, sign_cert_pop_request, sign_patch, verify_cert_chain_with_crl,
    verify_crl_offline, verify_landing_approval, verify_patch_signature, ActorKeyPair,
    AuthDecision, CapabilityPolicy, KeyRegistry, LogEntry, PatchLogStore, ShortLivedCert,
    SignedCrl, SlsaProvenanceBundle,
};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Environment variable that explicitly opts into plaintext `http://` for non-loopback remote/CRL URLs
/// in local development or test environments.
pub const KET_ALLOW_INSECURE_HTTP_ENV: &str = "KET_ALLOW_INSECURE_HTTP";
/// Default TCP/TLS connect timeout for remote HTTP(S) sync and provenance requests.
pub const DEFAULT_REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default request/read timeout for remote HTTP(S) sync and provenance requests.
pub const DEFAULT_REMOTE_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Default TCP/TLS connect timeout for CRL fetch requests.
pub const DEFAULT_CRL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default request/read timeout for CRL fetch requests.
pub const DEFAULT_CRL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default lease TTL (in seconds) for filesystem remote `LOCK` metadata.
pub const DEFAULT_REMOTE_LOCK_LEASE_TTL_SECS: u64 = 120;

type Result<T> = std::result::Result<T, String>;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Metadata persisted in a filesystem remote's `LOCK` file so crashed writers can be
/// detected and reclaimed safely without permanently wedging the remote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteLockInfo {
    pub pid: u32,
    pub host: String,
    pub owner_id: String,
    pub acquired_at_unix: u64,
    pub heartbeat_at_unix: u64,
    pub lease_ttl_secs: u64,
}

/// Cryptographically signed record authorizing a post-excision Frontier rewrite / sync epoch.
///
/// Created by an authorized principal (holding `can_excise_actors` and distinct from the
/// excised actor or selected patch authors) during `ket_excise_actor` and verified by peers
/// and hosted remotes before accepting any post-excision history rewrite.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExcisionSyncRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole_goals: bool,
    pub epoch: u64,
    pub workspace_id: String,
    pub pre_excision_frontier: String,
    pub excised_actor: String,
    pub excised_patch_ids: BTreeSet<String>,
    pub audit_entry_count: usize,
    pub audit_tip_hash: String,
    pub signer_id: String,
    pub nonce: String,
    pub timestamp: u64,
    pub signature: String,
    /// Optional explicit excision scope (`"actor"`, `"goal"`, `"selected_patches"`, `"change_sets"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional operator reason bound into the signed excision authorization payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Directly selected original patch IDs for selective patch excision.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub selected_patch_ids: BTreeSet<String>,
    /// Directly selected original change-set IDs for whole change-set excision.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub selected_change_set_ids: BTreeSet<String>,
    /// Additional unsafe-dependent patch IDs explicitly authorized for removal.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub additional_excised_patch_ids: BTreeSet<String>,
    /// SHA-512 patch digests (`patchId -> patchDigestSha512`) bound into the excision record.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub excised_patch_digests: BTreeMap<String, String>,
    /// Optional policy for handling unsafe surviving dependents (`"block"` or `"quarantine"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsafe_dependent_policy: Option<String>,
    /// Unsafe dependent patch IDs quarantined out of the active frontier when policy is `"quarantine"`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub quarantined_dependent_ids: BTreeSet<String>,
    /// Optional dry-run plan digest rechecked atomically under workspace lock at execution time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
}

impl ExcisionSyncRecord {
    /// Return whether this excision record targets explicitly selected patches or change sets.
    pub fn is_selected_scope(&self) -> bool {
        matches!(
            self.scope.as_deref(),
            Some("selected_patches" | "change_sets")
        ) || !self.selected_patch_ids.is_empty()
            || !self.selected_change_set_ids.is_empty()
    }

    /// Return every patch ID removed from the active frontier by this excision epoch,
    /// including both causally excised patches and explicitly quarantined unsafe dependents.
    pub fn all_removed_patch_ids(&self) -> BTreeSet<String> {
        self.excised_patch_ids
            .iter()
            .chain(self.quarantined_dependent_ids.iter())
            .cloned()
            .collect()
    }

    /// Return `true` if `patch_id` was removed or quarantined by this excision epoch.
    pub fn removes_patch(&self, patch_id: &str) -> bool {
        self.excised_patch_ids.contains(patch_id)
            || self.quarantined_dependent_ids.contains(patch_id)
    }

    /// Return whether any extended #393 fields are bound into the signed RPC target payload.
    pub const fn has_extended_binding(&self) -> bool {
        self.scope.is_some()
            || self.reason.is_some()
            || !self.selected_patch_ids.is_empty()
            || !self.selected_change_set_ids.is_empty()
            || !self.additional_excised_patch_ids.is_empty()
            || !self.excised_patch_digests.is_empty()
            || self.unsafe_dependent_policy.is_some()
            || !self.quarantined_dependent_ids.is_empty()
            || self.plan_id.is_some()
    }

    /// Construct the exact canonical RPC `target` JSON bound under the ML-DSA-87 signature.
    pub fn canonical_rpc_target(&self) -> serde_json::Value {
        let mut target = serde_json::json!({ "actorId": self.excised_actor });
        if let Some(id) = &self.goal_id {
            target["goalId"] = serde_json::json!(id);
        }
        if self.whole_goals {
            target["wholeGoals"] = serde_json::json!(true);
        }
        if let Some(scope) = &self.scope {
            target["scope"] = serde_json::json!(scope);
        }
        if let Some(reason) = &self.reason {
            target["reason"] = serde_json::json!(reason);
        }
        if !self.selected_patch_ids.is_empty() {
            let ids: Vec<&str> = self.selected_patch_ids.iter().map(String::as_str).collect();
            target["patchIds"] = serde_json::json!(ids);
        }
        if !self.selected_change_set_ids.is_empty() {
            let ids: Vec<&str> = self
                .selected_change_set_ids
                .iter()
                .map(String::as_str)
                .collect();
            target["changeSetIds"] = serde_json::json!(ids);
        }
        if !self.additional_excised_patch_ids.is_empty() {
            let ids: Vec<&str> = self
                .additional_excised_patch_ids
                .iter()
                .map(String::as_str)
                .collect();
            target["additionalPatchIds"] = serde_json::json!(ids);
        }
        if !self.excised_patch_digests.is_empty() {
            target["excisedPatchDigests"] = serde_json::json!(self.excised_patch_digests);
        }
        if let Some(policy) = &self.unsafe_dependent_policy {
            target["unsafeDependentPolicy"] = serde_json::json!(policy);
        }
        if !self.quarantined_dependent_ids.is_empty() {
            let ids: Vec<&str> = self
                .quarantined_dependent_ids
                .iter()
                .map(String::as_str)
                .collect();
            target["quarantinedDependentIds"] = serde_json::json!(ids);
        }
        if let Some(plan_id) = &self.plan_id {
            target["planId"] = serde_json::json!(plan_id);
        }
        if self.has_extended_binding() {
            target["auditTipHash"] = serde_json::json!(self.audit_tip_hash);
        }
        target
    }
}

/// Signed remote head pointing to a content-addressed [`SyncInventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHead {
    pub manifest: String,
    pub signer: String,
    pub signature: String,
}

/// Content-addressed inventory of genesis checkpoint, latest checkpoint, audit chain,
/// Frontier tip map, public keys, optional CA-chained short-lived certificates, and
/// signed post-excision sync records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncInventory {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub goals: crate::workspace::GoalRegistry,
    pub version: u32,
    pub genesis: String,
    pub latest: String,
    pub audit: Vec<String>,
    pub frontier_tips: BTreeMap<String, Vec<String>>,
    pub public_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub excision_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excision_records: Vec<ExcisionSyncRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracks: Option<TracksConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub track_heads: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_plugins: BTreeMap<String, String>,
    /// Suppress range hunks for explicitly opaque paths without publishing path names.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub opaque_path_hashes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub releases: crate::releases::Releases,
    /// Optional signed format-activation milestone for `ket-change-set-v1` (protocol v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<FormatActivationRecord>,
}

/// Response returned by `GET /v1/repos/{org}/{repo}/sync/refs` and `POST /v1/repos/{org}/{repo}/sync/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRefsResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<SyncHead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<SyncInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<SignedCrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtered_nodes: Option<Vec<ket_core::SemanticNode>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_stubs: Option<Vec<ket_core::ProjectedModule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_seq: Option<u64>,
}

/// Request payload for `POST /v1/repos/{org}/{repo}/sync/push`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPushRequest {
    pub head: SyncHead,
    pub inventory: SyncInventory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cert: Option<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_cert_chain: Vec<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actor_certs: Vec<ShortLivedCert>,
}

/// Response payload returned by `POST /v1/repos/{org}/{repo}/sync/push`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPushResponse {
    pub ok: bool,
    pub frontier: String,
    pub new_entries: usize,
    pub unchanged: bool,
}

/// Request payload for `POST /v1/repos/{org}/{repo}/sync/chunks/missing`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingChunksRequest {
    #[serde(default)]
    pub chunks: Vec<String>,
    #[serde(default)]
    pub manifests: Vec<String>,
}

/// Response payload for `POST /v1/repos/{org}/{repo}/sync/chunks/missing`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingChunksResponse {
    #[serde(default)]
    pub missing_chunks: Vec<String>,
    #[serde(default)]
    pub missing_manifests: Vec<String>,
}

/// Signed remote head, its content-addressed inventory, and optional CRL observed on a remote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedRemoteSnapshot {
    pub head: SyncHead,
    pub inventory: SyncInventory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<SignedCrl>,
}

/// Request context passed to client-side `SyncHead` signing so the client can validate
/// the manifest and inventory against trusted local workspace state before signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncHeadSignContext {
    pub manifest: String,
    pub inventory: Box<SyncInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_remote: Option<Box<VerifiedRemoteSnapshot>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconciled_entries: Vec<LogEntry>,
    /// Canonical JSON objects for preserved mixed v1/v2 audit entries re-chained onto
    /// `previous_remote` during explicit mixed-history reconciliation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconciled_mixed_entries: Vec<String>,
    /// Canonical JSON object for the authenticated prior remote audit tip entry
    /// (`previous_remote.inventory.audit.last()`) so the client callback binds the first
    /// reconciled mixed entry's `prev_hash` to the verified remote tip's `entry_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_remote_tip_entry: Option<String>,
}

/// Request context passed to client-side reconciled patch signing so the client can bind
/// every proposed change to an authentic local diverged patch and verified remote history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciledPatchSignContext {
    pub patch: Box<CausalPatch>,
    pub source_patch_id: String,
    pub remote: Box<VerifiedRemoteSnapshot>,
}

/// Compute the domain-separated `SyncHead` signing payload for protocol v1 (`ket-sync-v1:`)
/// or protocol v2 (`ket-sync-v2:`), failing closed on any unsupported protocol version.
pub fn sync_head_signing_payload(version: u32, manifest: &str) -> Result<Vec<u8>> {
    match version {
        1 => Ok(format!("ket-sync-v1:{manifest}").into_bytes()),
        2 => {
            let mut payload = Vec::with_capacity(DOMAIN_SYNC_V2.len() + manifest.len());
            payload.extend_from_slice(DOMAIN_SYNC_V2);
            payload.extend_from_slice(manifest.as_bytes());
            Ok(payload)
        }
        other => Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported Ket object protocol version {other}"
        )),
    }
}

/// Enforce monotonic protocol-version and `FormatActivationRecord` downgrade protection
/// (`spec-v1.md` §10.2).
pub fn verify_format_activation_ratchet(
    prev_version: Option<u32>,
    prev_activation: Option<&FormatActivationRecord>,
    new_version: u32,
    new_activation: Option<&FormatActivationRecord>,
) -> Result<()> {
    if !matches!(new_version, 1 | 2) {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported Ket object protocol version {new_version}"
        ));
    }
    if new_version == 1 && new_activation.is_some() {
        return Err(
            "PROTOCOL_DOWNGRADE_FORBIDDEN: v1 sync inventory cannot carry FormatActivationRecord"
                .into(),
        );
    }
    if let Some(prev_v) = prev_version {
        if new_version < prev_v {
            return Err(format!(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: sync protocol downgraded from v{prev_v} to v{new_version}"
            ));
        }
    }
    if let Some(prev_act) = prev_activation {
        let Some(new_act) = new_activation else {
            return Err(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: sync update omitted active FormatActivationRecord"
                    .into(),
            );
        };
        if new_act.payload.min_write_protocol_version
            < prev_act.payload.min_write_protocol_version
            || new_act.payload.activation_log_index > prev_act.payload.activation_log_index
        {
            return Err(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: sync update weakened active FormatActivationRecord"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Compute the canonical `SHA-384` manifest digest for a [`SyncInventory`].
pub fn inventory_manifest_digest(inventory: &SyncInventory) -> Result<String> {
    Ok(digest(&encode(inventory)?))
}

/// Compute the canonical `SHA-384` object address for a [`LogEntry`].
pub fn log_entry_digest(entry: &LogEntry) -> Result<String> {
    Ok(digest(&encode(entry)?))
}

/// Compute the canonical `SHA-384` object address for a mixed v1/v2 [`AuditLogEntry`].
pub fn audit_entry_digest(entry: &AuditLogEntry) -> Result<String> {
    Ok(digest(&encode_audit_log_object(entry)?))
}

/// Compute the canonical `SHA-384` object address for a normalized [`FrontierCheckpoint`].
pub fn checkpoint_digest(checkpoint: &FrontierCheckpoint) -> Result<String> {
    let mut normalized = checkpoint.clone();
    normalized.base_checkpoint = None;
    normalized.delta_packs.clear();
    normalized.removed_node_ids.clear();
    Ok(digest(&encode(&normalized)?))
}

/// Compute the canonical `SHA-384` HTTP body digest for a [`SyncPushRequest`].
pub fn sync_push_request_digest(request: &SyncPushRequest) -> Result<String> {
    Ok(digest(&encode(request)?))
}

/// Strictly read-only, pre-sync client trust context loaded directly from `.ket/` on disk
/// without opening a duplicate [`KetWorkspaceServer`], acquiring `.ket/lock`, or hydrating
/// semantic node bodies.
#[derive(Debug, Clone)]
pub struct RemoteSyncTrustContext {
    pub store_root: PathBuf,
    pub workspace_id: String,
    pub key_id: Option<String>,
    pub genesis_digest: String,
    pub genesis_checkpoint: FrontierCheckpoint,
    pub latest_checkpoint: Option<FrontierCheckpoint>,
    pub latest_checkpoint_digest: Option<String>,
    pub remotes: BTreeMap<String, String>,
    pub local_public_keys: BTreeMap<String, String>,
    pub trusted_keys: BTreeMap<String, String>,
    pub trusted_cas: BTreeMap<String, ActorKeyPair>,
    pub enrolled_actors: BTreeSet<String>,
    pub revoked_actors: BTreeSet<String>,
    pub revoked_cert_ids: Vec<String>,
    pub signed_crls: Vec<SignedCrl>,
    pub default_landing_track: String,
    pub local_audit_entries: Vec<LogEntry>,
    pub local_mixed_audit_entries: Vec<AuditLogEntry>,
    pub local_audit_hashes: Vec<String>,
    pub local_format_activation: Option<FormatActivationRecord>,
    pub local_frontier_tips: BTreeMap<String, Vec<String>>,
    pub local_track_heads: BTreeMap<String, Vec<String>>,
    pub local_excised_patch_ids: BTreeSet<String>,
    pub local_excision_records: Vec<ExcisionSyncRecord>,
    pub local_goals: crate::workspace::GoalRegistry,
    pub local_releases: crate::releases::Releases,
    pub local_opaque_path_hashes: BTreeSet<String>,
    pub local_external_plugins: BTreeMap<String, String>,
    pub remote_sync_anchors: BTreeMap<String, crate::workspace::RemoteSyncAnchor>,
}

impl RemoteSyncTrustContext {
    /// Load trusted local workspace metadata, authenticated trust anchors, checkpoints,
    /// and audit entries strictly read-only from `store_root/.ket/` without opening a
    /// [`KetWorkspaceServer`].
    pub fn load_readonly(
        store_root: &Path,
        extra_trusted_keys: &[ActorKeyPair],
        extra_trusted_cas: &[ActorKeyPair],
    ) -> Result<Self> {
        Self::load_readonly_with_key_home(store_root, None, extra_trusted_keys, extra_trusted_cas)
    }

    pub(crate) fn load_readonly_with_key_home(
        store_root: &Path,
        key_home: Option<&Path>,
        extra_trusted_keys: &[ActorKeyPair],
        extra_trusted_cas: &[ActorKeyPair],
    ) -> Result<Self> {
        const MAX_ATTEMPTS: usize = 3;
        const RETRY_DELAY: Duration = Duration::from_millis(15);
        let mut last_err = None;
        for attempt in 0..MAX_ATTEMPTS {
            let before = crate::workspace::WorkspaceDirFingerprint::capture(store_root);
            match Self::load_once(store_root, key_home, extra_trusted_keys, extra_trusted_cas) {
                Ok(ctx) => {
                    let after = crate::workspace::WorkspaceDirFingerprint::capture(store_root);
                    if before == after || attempt + 1 == MAX_ATTEMPTS {
                        return Ok(ctx);
                    }
                    std::thread::sleep(RETRY_DELAY);
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 == MAX_ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(RETRY_DELAY);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "Failed to load trusted local remote sync context".into()))
    }

    fn load_once(
        store_root: &Path,
        key_home: Option<&Path>,
        extra_trusted_keys: &[ActorKeyPair],
        extra_trusted_cas: &[ActorKeyPair],
    ) -> Result<Self> {
        let ket_dir = store_root.join(".ket");
        let config_path = ket_dir.join("config.json");
        let parsed_config = if let Some(raw) = crate::workspace::read_optional_bytes(&config_path)?
        {
            let cfg: crate::workspace::PersistedKetConfig = ket_crypto::schema::decode(&raw)
                .map_err(|e| format!("{}: {e}", config_path.display()))?;
            cfg.validate_version()?;
            if let Some(ref id) = cfg.key_id {
                if !crate::workspace::identity::is_valid_key_id(id) {
                    return Err("Invalid keyId in .ket/config.json".into());
                }
            }
            Some(cfg)
        } else {
            None
        };

        let state_path = ket_dir.join("state.json");
        let parsed_state = if let Some(raw) = crate::workspace::read_optional_bytes(&state_path)? {
            let st: crate::workspace::WorkspaceState = serde_json::from_slice(&raw)
                .map_err(|e| format!("{}: {e}", state_path.display()))?;
            Some(st)
        } else {
            None
        };

        if let Some(ref cfg) = parsed_config {
            crate::workspace::identity::verify_trust_anchors(
                store_root,
                key_home,
                cfg,
                parsed_state.as_ref(),
            )?;
        }

        let local_format_activation = match (
            parsed_config.as_ref().and_then(|c| c.format_activation.as_ref()),
            parsed_state.as_ref().and_then(|s| s.format_activation.as_ref()),
        ) {
            (Some(cfg_act), Some(st_act)) => {
                if cfg_act != st_act {
                    return Err(
                        "Corrupt local workspace: config.json and state.json disagree on FormatActivationRecord"
                            .into(),
                    );
                }
                Some(cfg_act.clone())
            }
            (Some(act), None) | (None, Some(act)) => Some(act.clone()),
            (None, None) => None,
        };

        let local_mixed_audit_entries =
            crate::log_pack::read_combined_audit_log_entries_readonly(&ket_dir)?;
        let mut expected_prev = PatchLogStore::genesis_hash();
        let mut local_audit_hashes = Vec::with_capacity(local_mixed_audit_entries.len());
        let mut all_v1 = local_format_activation.is_none();
        for (idx, entry) in local_mixed_audit_entries.iter().enumerate() {
            if entry.index() != idx {
                return Err(format!(
                    "Corrupt local audit log: expected index {idx}, got {}",
                    entry.index()
                ));
            }
            if entry.prev_hash() != expected_prev {
                return Err(format!(
                    "Corrupt local audit log: prev_hash mismatch at index {idx}"
                ));
            }
            if let Some(ref act) = local_format_activation {
                verify_downgrade_guard(
                    act.payload.activation_log_index,
                    act.payload.min_write_protocol_version,
                    idx as u64,
                    entry.protocol_version(),
                )
                .map_err(|e| format!("Corrupt local audit log: {e}"))?;
            }
            match entry {
                AuditLogEntry::V1(v1) => {
                    let computed = PatchLogStore::compute_entry_hash(&v1.prev_hash, &v1.patch)?;
                    if v1.entry_hash != computed {
                        return Err(format!(
                            "Corrupt local audit log: entry_hash mismatch at index {idx}"
                        ));
                    }
                }
                AuditLogEntry::V2(v2) => {
                    all_v1 = false;
                    let body = LogEntryV2Body {
                        envelope: v2.envelope.clone(),
                        index: v2.index,
                        members: v2.members.clone(),
                    };
                    let computed = log_entry_v2_hash(&v2.prev_hash, &body).map_err(err)?;
                    if v2.entry_hash != computed {
                        return Err(format!(
                            "Corrupt local audit log: v2 entry_hash mismatch at index {idx}"
                        ));
                    }
                }
                AuditLogEntry::V2Shredded(s) => {
                    all_v1 = false;
                    if s.entry_hash.len() != 128
                        || !s
                            .entry_hash
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(format!(
                            "Corrupt local audit log: shredded entry_hash invalid at index {idx}"
                        ));
                    }
                }
            }
            expected_prev = entry.entry_hash().to_string();
            local_audit_hashes.push(audit_entry_digest(entry)?);
        }
        if let Some(ref act) = local_format_activation {
            let act_idx = act.payload.activation_log_index as usize;
            if act_idx > local_mixed_audit_entries.len() {
                return Err(format!(
                    "Corrupt local workspace: FormatActivationRecord activationLogIndex {act_idx} exceeds audit log length {}",
                    local_mixed_audit_entries.len()
                ));
            }
            let expected_act_prev = if act_idx == 0 {
                PatchLogStore::genesis_hash()
            } else {
                local_mixed_audit_entries[act_idx - 1]
                    .entry_hash()
                    .to_string()
            };
            if act.payload.prev_tip_hash_sha512 != expected_act_prev {
                return Err(
                    "Corrupt local workspace: FormatActivationRecord prevTipHashSha512 disagrees with audit log"
                        .into(),
                );
            }
        }
        let local_audit_entries: Vec<LogEntry> = if all_v1 {
            local_mixed_audit_entries
                .iter()
                .filter_map(|e| match e {
                    AuditLogEntry::V1(v1) => Some(v1.clone()),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        };

        if let Some(ref st) = parsed_state {
            if (st.log_entry_count > 0 || !local_mixed_audit_entries.is_empty())
                && local_mixed_audit_entries.len() != st.log_entry_count
            {
                return Err(format!(
                    "Local audit log length ({}) disagrees with state.json ({})",
                    local_mixed_audit_entries.len(),
                    st.log_entry_count
                ));
            }
            if let Some(ref expected_tip) = st.log_tip {
                if &expected_prev != expected_tip {
                    return Err(
                        "Local audit log tip hash disagrees with authenticated state.json".into(),
                    );
                }
            }
        }

        let object_store = ContentObjectStore::open_readonly(store_root)?;
        let mut genesis_checkpoint = object_store
            .load_named_checkpoint("genesis")?
            .ok_or_else(|| "Missing genesis checkpoint in local workspace".to_string())?;
        genesis_checkpoint.base_checkpoint = None;
        genesis_checkpoint.delta_packs.clear();
        genesis_checkpoint.removed_node_ids.clear();
        let workspace_id = format!("ket-ws-v1:{}", genesis_checkpoint.merkle_root_hex);
        let genesis_digest = digest(&encode(&genesis_checkpoint)?);

        let latest_checkpoint = object_store.load_latest_checkpoint()?.map(|mut cp| {
            cp.base_checkpoint = None;
            cp.delta_packs.clear();
            cp.removed_node_ids.clear();
            cp
        });
        let latest_checkpoint_digest = latest_checkpoint
            .as_ref()
            .map(|cp| encode(cp).map(|raw| digest(&raw)))
            .transpose()?;

        let mut remotes = BTreeMap::new();
        let mut local_public_keys = BTreeMap::new();
        let mut trusted_cas = BTreeMap::new();
        let mut enrolled_actors = BTreeSet::new();
        let mut revoked_actors = BTreeSet::new();
        let mut revoked_cert_ids = Vec::new();
        let mut signed_crls = Vec::new();
        let mut local_opaque_path_hashes = BTreeSet::new();
        let mut local_external_plugins = BTreeMap::new();
        let mut key_id = None;
        let tracks_cfg = if let Some(cfg) = parsed_config {
            key_id = cfg.key_id;
            remotes = cfg
                .remotes
                .into_iter()
                .map(|(name, remote)| (name, remote.url))
                .collect();
            local_public_keys = cfg.public_keys;
            for (id, pk) in cfg.trusted_ca_keys {
                let kp = ActorKeyPair {
                    actor_id: id.clone(),
                    algorithm: "ML-DSA-87".to_string(),
                    public_key_b64: pk,
                    private_key_b64: None,
                };
                kp.validate_public()?;
                trusted_cas.insert(id, kp);
            }
            enrolled_actors = cfg.policies.keys().cloned().collect();
            revoked_actors = cfg.access.revoked_actors.keys().cloned().collect();
            revoked_cert_ids = cfg.revoked_cert_ids;
            signed_crls = cfg.signed_crls;
            local_opaque_path_hashes = cfg
                .superposition
                .opaque_paths
                .iter()
                .map(|p| ket_lang::sha512_hex(p.as_bytes()))
                .collect();
            local_external_plugins = cfg
                .external_plugins
                .into_iter()
                .map(|pin| (pin.id, pin.expected_sha512))
                .collect();
            cfg.tracks
        } else {
            None
        };

        let mut trusted_keys = local_public_keys.clone();
        for kp in extra_trusted_keys {
            if kp.private_key_b64.is_some() {
                return Err("Trusted key input must not contain private key material".into());
            }
            kp.validate_public()?;
            if let Some(existing) = trusted_keys.get(&kp.actor_id) {
                if existing != &kp.public_key_b64 {
                    return Err(format!("Trusted key mismatch for actor '{}'", kp.actor_id));
                }
            } else {
                trusted_keys.insert(kp.actor_id.clone(), kp.public_key_b64.clone());
            }
        }
        for ca in extra_trusted_cas {
            if ca.private_key_b64.is_some() {
                return Err("Trusted CA input must not contain private key material".into());
            }
            ca.validate_public()?;
            if let Some(existing) = trusted_cas.get(&ca.actor_id) {
                if existing.public_key_b64 != ca.public_key_b64 {
                    return Err(format!("Trusted CA mismatch for '{}'", ca.actor_id));
                }
            } else {
                trusted_cas.insert(ca.actor_id.clone(), ca.public_only());
            }
        }

        let mut tracks = TrackManager::new(SemanticGraph::new(Vec::new()));
        let (
            local_frontier_tips,
            local_excised_patch_ids,
            local_excision_records,
            local_goals,
            local_releases,
            remote_sync_anchors,
        ) = if let Some(st) = parsed_state {
            let excised = st.track.excised_patch_ids.clone();
            tracks.restore_persisted_state(st.track);
            (
                st.frontier_tips,
                excised,
                st.excision_records,
                st.goals,
                st.releases,
                st.remote_sync_anchors,
            )
        } else {
            (
                BTreeMap::new(),
                BTreeSet::new(),
                Vec::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            )
        };
        if let Some(ref tc) = tracks_cfg {
            tracks.apply_config(tc)?;
        }
        let default_landing_track = tracks.default_landing(
            tracks_cfg
                .as_ref()
                .and_then(|cfg| cfg.default_landing.as_deref()),
        );
        let local_track_heads = tracks
            .tracks
            .iter()
            .map(|(name, state)| (name.clone(), state.patch_ids.clone()))
            .collect();

        Ok(Self {
            store_root: store_root.to_path_buf(),
            workspace_id,
            key_id,
            genesis_digest,
            genesis_checkpoint,
            latest_checkpoint,
            latest_checkpoint_digest,
            remotes,
            local_public_keys,
            trusted_keys,
            trusted_cas,
            enrolled_actors,
            revoked_actors,
            revoked_cert_ids,
            signed_crls,
            default_landing_track,
            local_audit_entries,
            local_mixed_audit_entries,
            local_audit_hashes,
            local_format_activation,
            local_frontier_tips,
            local_track_heads,
            local_excised_patch_ids,
            local_excision_records,
            local_goals,
            local_releases,
            local_opaque_path_hashes,
            local_external_plugins,
            remote_sync_anchors,
        })
    }

    /// Resolve a configured remote name using the authenticated local `.ket/config.json`.
    pub fn resolve_remote(&self, target: &str) -> String {
        if is_http_remote(target) {
            target.to_owned()
        } else {
            self.remotes
                .get(target)
                .cloned()
                .unwrap_or_else(|| target.to_owned())
        }
    }

    /// Resolve the default local ML-DSA-87 signing key using authenticated local workspace config.
    pub fn local_signer(&self) -> Result<ActorKeyPair> {
        crate::workspace::resolve_local_signer(
            &self.store_root,
            self.key_id.as_deref(),
            None,
            &self.revoked_actors,
            &self.enrolled_actors,
            &self.local_public_keys,
        )
    }

    /// Return `true` when the local workspace uses mixed v1/v2 (`ket-change-set-v1`) history
    /// or has an active [`FormatActivationRecord`].
    pub fn is_mixed_v2(&self) -> bool {
        self.local_format_activation.is_some()
            || self
                .local_mixed_audit_entries
                .iter()
                .any(AuditLogEntry::is_v2)
    }

    /// Return `Some(2)` when the local workspace is on mixed v1/v2 protocol v2, else `None`.
    pub fn local_protocol_version_opt(&self) -> Option<u32> {
        self.is_mixed_v2().then_some(2)
    }

    /// Return the local workspace's last recorded excision epoch.
    pub fn local_excision_epoch(&self) -> u64 {
        self.local_excision_records.last().map_or(0, |r| r.epoch)
    }

    /// Look up the last verified remote sync anchor for `remote_target`, if any.
    pub fn remote_sync_anchor(
        &self,
        remote_target: &str,
    ) -> Option<&crate::workspace::RemoteSyncAnchor> {
        let key = remote_anchor_key(remote_target);
        self.remote_sync_anchors.get(&key)
    }

    /// Verify a remote [`VerifiedRemoteSnapshot`] against this client's trusted keys, CAs,
    /// CRLs, genesis workspace identity, local excision history, and remote sync anchor.
    pub fn verify_remote_snapshot(
        &self,
        remote_target: &str,
        snapshot: &VerifiedRemoteSnapshot,
    ) -> Result<(KeyRegistry, BTreeMap<String, ShortLivedCert>)> {
        let (registry, verified_certs) = verify_head_and_inventory_with_trust(
            &self.trusted_keys,
            &self.trusted_cas,
            &self.revoked_actors,
            &self.revoked_cert_ids,
            &self.signed_crls,
            &snapshot.head,
            &snapshot.inventory,
            snapshot.crl.as_ref(),
        )?;
        if snapshot.inventory.genesis != self.genesis_digest {
            return Err(
                "Remote inventory genesis does not match this local workspace".into(),
            );
        }
        verify_format_activation_ratchet(
            None,
            None,
            snapshot.inventory.version,
            snapshot.inventory.format_activation.as_ref(),
        )?;
        if let (Some(local_act), Some(remote_act)) = (
            self.local_format_activation.as_ref(),
            snapshot.inventory.format_activation.as_ref(),
        ) {
            if local_act != remote_act {
                return Err(
                    "CONFLICTING_FORMAT_ACTIVATION: local and remote have conflicting FormatActivationRecords"
                        .into(),
                );
            }
        }
        if snapshot.inventory.excision_epoch < self.local_excision_epoch()
            || !snapshot
                .inventory
                .excision_records
                .starts_with(&self.local_excision_records)
        {
            return Err("Remote inventory would roll back local signed excision history".into());
        }
        if let Some(anchor) = self.remote_sync_anchor(remote_target) {
            verify_format_activation_ratchet(
                anchor.protocol_version,
                anchor.format_activation.as_ref(),
                snapshot.inventory.version,
                snapshot.inventory.format_activation.as_ref(),
            )?;
            let authorized_excision = snapshot.inventory.excision_epoch > anchor.excision_epoch
                && snapshot
                    .inventory
                    .excision_records
                    .starts_with(&self.local_excision_records);
            if snapshot.inventory.excision_epoch < anchor.excision_epoch {
                return Err("Remote inventory would roll back anchored excision epoch".into());
            }
            if !snapshot.inventory.audit.starts_with(&anchor.audit) {
                return Err(
                    "Remote inventory rewrote anchored sync history without authorized excision"
                        .into(),
                );
            }
            if snapshot.inventory.audit == anchor.audit
                && snapshot.inventory.latest != anchor.latest
                && !authorized_excision
            {
                return Err(
                    "Remote inventory rewrote anchored Frontier checkpoint without authorized excision"
                        .into(),
                );
            }
        }
        Ok((registry, verified_certs))
    }

    /// Validate that every public key and certificate listed in an outgoing [`SyncInventory`]
    /// is trusted by this client (enrolled locally, supplied via `--trusted-key`, is the active
    /// signer, or chains cleanly to a trusted CA without revocation or key mismatch).
    pub fn verify_outgoing_inventory_keys(
        &self,
        inventory: &SyncInventory,
        signer_key: &ActorKeyPair,
        signer_cert: Option<&ShortLivedCert>,
        extra_certs: &[ShortLivedCert],
        extra_crl: Option<&SignedCrl>,
    ) -> Result<()> {
        let mut combined_crls = self.signed_crls.clone();
        if let Some(c) = extra_crl {
            if self.trusted_cas.contains_key(&c.issuer_id) {
                verify_crl_offline(&self.trusted_cas, c)?;
            }
            combined_crls.push(c.clone());
        }

        let mut all_certs = inventory.certs.clone();
        for c in extra_certs {
            if !all_certs.iter().any(|existing| existing.cert_id == c.cert_id) {
                all_certs.push(c.clone());
            }
        }

        if let Some(cert) = signer_cert {
            if !inventory.certs.iter().any(|c| c.cert_id == cert.cert_id) {
                return Err("SyncInventory is missing the client-configured signer certificate".into());
            }
        }

        let now = unix_now();
        let mut trusted = self.trusted_keys.clone();
        if let Some(existing) = trusted.get(&signer_key.actor_id) {
            if existing != &signer_key.public_key_b64 {
                return Err(format!(
                    "Signer public key mismatch for actor '{}'",
                    signer_key.actor_id
                ));
            }
        } else {
            trusted.insert(
                signer_key.actor_id.clone(),
                signer_key.public_key_b64.clone(),
            );
        }

        for cert in &all_certs {
            let subject_check = ActorKeyPair {
                actor_id: cert.actor_id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            };
            if subject_check.validate_public().is_err() {
                return Err(format!(
                    "Invalid certificate subject public key for '{}'",
                    cert.actor_id
                ));
            }
            if let Some(existing) = trusted.get(&cert.actor_id) {
                if existing != &cert.subject_public_key_b64 {
                    return Err(format!(
                        "Certificate public key mismatch for actor '{}'",
                        cert.actor_id
                    ));
                }
            } else if !self.trusted_cas.is_empty()
                && !cert_chain_has_revoked_actor(&self.revoked_actors, cert, &all_certs)
                && verify_cert_chain_with_crl(
                    &self.trusted_cas,
                    &self.revoked_cert_ids,
                    &combined_crls,
                    now,
                    cert,
                    &all_certs,
                )
                .is_ok()
            {
                trusted.insert(cert.actor_id.clone(), cert.subject_public_key_b64.clone());
            }
        }

        if inventory.public_keys.get(&signer_key.actor_id) != Some(&signer_key.public_key_b64) {
            return Err("SyncInventory public_keys does not match client signing key".into());
        }
        for (id, pk) in &inventory.public_keys {
            let check = ActorKeyPair {
                actor_id: id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: pk.clone(),
                private_key_b64: None,
            };
            check
                .validate_public()
                .map_err(|e| format!("Invalid public key for '{id}' in SyncInventory: {e}"))?;
            let Some(expected_pk) = trusted.get(id) else {
                return Err(format!(
                    "Untrusted actor '{id}' in SyncInventory public_keys"
                ));
            };
            if expected_pk != pk {
                return Err(format!("Public key mismatch for '{id}' in SyncInventory"));
            }
        }
        Ok(())
    }

    /// Verify that a pure-push `SyncInventory::latest` checkpoint digest matches the
    /// pre-sync trusted workspace checkpoint without trusting arbitrary daemon rewrites.
    pub fn verify_latest_checkpoint_digest(&self, actual_digest: &str) -> Result<()> {
        validate(actual_digest)?;
        if self.latest_checkpoint_digest.as_deref() == Some(actual_digest) {
            return Ok(());
        }
        if self.latest_checkpoint.is_none()
            && self.local_audit_hashes.is_empty()
            && actual_digest == self.genesis_digest
        {
            return Ok(());
        }
        if let Ok(store) = ContentObjectStore::open_readonly(&self.store_root) {
            if let Ok(Some(mut disk_latest)) = store.load_latest_checkpoint() {
                disk_latest.base_checkpoint = None;
                disk_latest.delta_packs.clear();
                disk_latest.removed_node_ids.clear();
                if digest(&encode(&disk_latest)?) == actual_digest {
                    let semantic_match = if let Some(ref expected) = self.latest_checkpoint {
                        disk_latest.frontier_id == expected.frontier_id
                            && disk_latest.frontier_index == expected.frontier_index
                            && disk_latest.merkle_root_hex == expected.merkle_root_hex
                            && disk_latest.log_entry_count == expected.log_entry_count
                            && disk_latest.history_hash == expected.history_hash
                            && disk_latest.node_headers == expected.node_headers
                    } else {
                        self.local_audit_hashes.is_empty()
                            && disk_latest.frontier_id == "F0"
                            && disk_latest.frontier_index == 0
                            && disk_latest.merkle_root_hex
                                == self.genesis_checkpoint.merkle_root_hex
                            && disk_latest.log_entry_count == 0
                            && disk_latest.node_headers == self.genesis_checkpoint.node_headers
                    };
                    if semantic_match {
                        return Ok(());
                    }
                }
            }
        }
        Err("SyncHead latest checkpoint digest does not match trusted local workspace state".into())
    }
}

/// Client-side signing callback for remote sync operations so private keys
/// never cross daemon IPC boundaries.
pub trait RemoteSyncSigner: Send + Sync {
    /// Public-only actor keypair corresponding to the client-held private key.
    fn public_key(&self) -> &ActorKeyPair;

    /// Sign an `X-Ket-Cert` HTTP proof-of-possession challenge client-side.
    fn sign_http_pop(
        &self,
        cert: &ShortLivedCert,
        method: &str,
        path_and_query: &str,
        body_sha384: &str,
        timestamp: u64,
        nonce: &str,
    ) -> Result<String>;

    /// Sign a `ket-sync-v1:<manifest>` `SyncHead` digest client-side after verifying
    /// the accompanying inventory and sync provenance context.
    fn sign_sync_head(&self, ctx: &SyncHeadSignContext) -> Result<String>;

    /// Sign an algebraically reconciled [`CausalPatch`] client-side during diverged pull
    /// after verifying its source local patch and verified remote snapshot.
    fn sign_reconciled_patch(&self, ctx: &ReconciledPatchSignContext) -> Result<String>;
}

/// Controls whether remote sync uses local workspace private keys (standalone mode)
/// or strictly delegates every signature to an external client-side callback (daemon mode).
#[derive(Clone, Default)]
pub enum SyncSigningMode {
    /// Standalone execution: may read local signing keys and `RemoteAuth::cert_key`.
    #[default]
    Local,
    /// Service execution: never reads private keys from disk or `RemoteAuth::cert_key`.
    ExternalOnly(Option<Arc<dyn RemoteSyncSigner>>),
}

impl std::fmt::Debug for SyncSigningMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local => f.write_str("SyncSigningMode::Local"),
            Self::ExternalOnly(Some(signer)) => f
                .debug_tuple("SyncSigningMode::ExternalOnly")
                .field(&signer.public_key().actor_id)
                .finish(),
            Self::ExternalOnly(None) => f.write_str("SyncSigningMode::ExternalOnly(None)"),
        }
    }
}

impl SyncSigningMode {
    fn external_signer(&self) -> Option<Arc<dyn RemoteSyncSigner>> {
        match self {
            Self::Local => None,
            Self::ExternalOnly(signer) => signer.clone(),
        }
    }

    const fn is_external_only(&self) -> bool {
        matches!(self, Self::ExternalOnly(_))
    }
}

enum ActiveRemoteSigner {
    Local(ActorKeyPair),
    External(Arc<dyn RemoteSyncSigner>),
}

impl ActiveRemoteSigner {
    fn actor_id(&self) -> &str {
        match self {
            Self::Local(kp) => &kp.actor_id,
            Self::External(s) => &s.public_key().actor_id,
        }
    }

    fn public_key_b64(&self) -> &str {
        match self {
            Self::Local(kp) => &kp.public_key_b64,
            Self::External(s) => &s.public_key().public_key_b64,
        }
    }

    fn public_key(&self) -> &ActorKeyPair {
        match self {
            Self::Local(kp) => kp,
            Self::External(s) => s.public_key(),
        }
    }

    fn sign_sync_head(
        &self,
        manifest: &str,
        inventory: &SyncInventory,
        previous_remote: Option<&VerifiedRemoteSnapshot>,
        reconciled_entries: &[LogEntry],
        reconciled_mixed_entries: &[String],
        previous_remote_tip_entry: Option<&str>,
    ) -> Result<String> {
        let payload = sync_head_signing_payload(inventory.version, manifest)?;
        let signature = match self {
            Self::Local(kp) => kp.sign_bytes(&payload)?,
            Self::External(s) => s.sign_sync_head(&SyncHeadSignContext {
                manifest: manifest.to_owned(),
                inventory: Box::new(inventory.clone()),
                previous_remote: previous_remote.cloned().map(Box::new),
                reconciled_entries: reconciled_entries.to_vec(),
                reconciled_mixed_entries: reconciled_mixed_entries.to_vec(),
                previous_remote_tip_entry: previous_remote_tip_entry.map(str::to_owned),
            })?,
        };
        if !self.public_key().verify_bytes(&payload, &signature) {
            return Err("invalid local signing key".into());
        }
        Ok(signature)
    }

    fn sign_reconciled_patch(
        &self,
        patch: &mut CausalPatch,
        source_patch_id: &str,
        remote: &VerifiedRemoteSnapshot,
    ) -> Result<()> {
        match self {
            Self::Local(kp) => {
                sign_patch(patch, kp)?;
            }
            Self::External(s) => {
                let sig = s.sign_reconciled_patch(&ReconciledPatchSignContext {
                    patch: Box::new(patch.clone()),
                    source_patch_id: source_patch_id.to_owned(),
                    remote: Box::new(remote.clone()),
                })?;
                patch.signature = Some(sig);
                if !verify_patch_signature(patch, s.public_key()) {
                    return Err("Invalid client-side signature on reconciled patch".into());
                }
            }
        }
        Ok(())
    }
}

/// Optional authentication credentials presented to a hosted `ket-server` remote.
#[derive(Debug, Clone, Default)]
pub struct RemoteAuth {
    pub bearer_token: Option<String>,
    pub cert: Option<ShortLivedCert>,
    pub cert_key: Option<ActorKeyPair>,
    pub cert_chain: Vec<ShortLivedCert>,
}

impl RemoteAuth {
    /// Construct credentials carrying only a bearer token.
    pub fn bearer(token: impl Into<String>) -> Self {
        Self {
            bearer_token: Some(token.into()),
            cert: None,
            cert_key: None,
            cert_chain: Vec::new(),
        }
    }

    /// Construct credentials carrying a short-lived ML-DSA-87 certificate and its subject signing key
    /// for per-request proof-of-possession signatures.
    pub const fn with_cert(cert: ShortLivedCert, cert_key: ActorKeyPair) -> Self {
        Self {
            bearer_token: None,
            cert: Some(cert),
            cert_key: Some(cert_key),
            cert_chain: Vec::new(),
        }
    }

    /// Attach an ancestor delegation chain (`X-Ket-Cert-Chain`) for a sub-delegated certificate.
    #[must_use]
    pub fn with_cert_chain(mut self, cert_chain: Vec<ShortLivedCert>) -> Self {
        self.cert_chain = cert_chain;
        self
    }

    pub fn apply_headers<B>(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        mut req: ureq::RequestBuilder<B>,
    ) -> Result<ureq::RequestBuilder<B>> {
        if let Some(ref token) = self.bearer_token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        if let Some(ref cert) = self.cert {
            let key = self.cert_key.as_ref().ok_or_else(|| {
                "X-Ket-Cert authentication requires the subject's ML-DSA-87 private key for proof-of-possession"
                    .to_string()
            })?;
            let encoded = B64.encode(serde_json::to_vec(cert).map_err(err)?);
            req = req.header("X-Ket-Cert", &encoded);
            if !self.cert_chain.is_empty() {
                let encoded_chain = B64.encode(serde_json::to_vec(&self.cert_chain).map_err(err)?);
                req = req.header("X-Ket-Cert-Chain", &encoded_chain);
            }
            let path_and_query = extract_path_and_query(url)?;
            let timestamp = unix_now();
            let mut nonce_bytes = [0u8; 16];
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut nonce_bytes)
                .map_err(err)?;
            let nonce = hex::encode(nonce_bytes);
            let signature =
                sign_cert_pop_request(key, cert, method, &path_and_query, body, timestamp, &nonce)?;
            req = req
                .header("X-Ket-Cert-Timestamp", &timestamp.to_string())
                .header("X-Ket-Cert-Nonce", &nonce)
                .header("X-Ket-Cert-Signature", &signature);
        }
        Ok(req)
    }
}

fn extract_path_and_query(url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("Invalid HTTP(S) URL '{url}'"))?;
    match rest.find('/') {
        Some(idx) => Ok(rest[idx..].to_string()),
        None => Ok("/".to_string()),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Policy controlling whether diverged mixed v1/v2 histories are reconciled explicitly
/// or rejected fail-closed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MixedReconcileMode {
    /// Default fail-closed behavior: fast-forward and ancestor sync proceed normally,
    /// while diverged mixed v1/v2 histories stop safely without mutating local state.
    #[default]
    FailClosed,
    /// Explicitly reconcile diverged mixed v1/v2 histories while preserving original v1/v2
    /// signatures, causal dependencies, live authorization checks, and atomic groups.
    Explicit,
}

/// Summary statistics returned by `push`, `pull`, and `sync`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub frontier: String,
    pub new_objects: usize,
    pub new_entries: usize,
    #[serde(default)]
    pub rebased_patches: usize,
    #[serde(default)]
    pub reconciled_entries: usize,
    #[serde(default)]
    pub superpositions: usize,
    #[serde(default)]
    pub conflicts: usize,
    #[serde(default)]
    pub pushed_entries: usize,
    #[serde(default)]
    pub uploaded_chunks: usize,
    #[serde(default)]
    pub downloaded_chunks: usize,
    #[serde(default)]
    pub transferred_chunk_bytes: u64,
}

/// Default maximum CAS retry attempts for [`sync`] / [`sync_url`] / [`sync_target`].
pub const DEFAULT_SYNC_MAX_RETRIES: usize = 8;

fn remote_anchor_key_path(remote: &Path) -> String {
    let normalized = fs::canonicalize(remote).unwrap_or_else(|_| remote.to_path_buf());
    format!("fs:{}", normalized.display())
}

fn remote_anchor_key_url(remote_url: &str) -> String {
    format!("http:{}", remote_url.trim().trim_end_matches('/'))
}

pub(crate) fn remote_anchor_key(target: &str) -> String {
    if is_http_remote(target) {
        remote_anchor_key_url(target)
    } else {
        remote_anchor_key_path(Path::new(target))
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(err)
}

fn digest(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

fn validate(hash: &str) -> Result<()> {
    if hash.len() != 96 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid SHA-384 address".into());
    }
    Ok(())
}

/// Returns `true` when `KET_ALLOW_INSECURE_HTTP` is explicitly set to a truthy value (`1`, `true`, `yes`).
pub fn allow_insecure_http_from_env() -> bool {
    std::env::var(KET_ALLOW_INSECURE_HTTP_ENV)
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Returns `true` when `authority` refers strictly to a loopback host (`localhost`, `127.0.0.1`, or `[::1]`)
/// with an optional valid numeric port.
pub fn is_loopback_authority(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
    }
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

fn validate_authority_syntax(authority: &str, raw_url: &str) -> Result<()> {
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("Invalid authority in remote URL '{raw_url}'"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!("Invalid IPv6 authority in remote URL '{raw_url}'"));
        };
        if host.is_empty() {
            return Err(format!("Empty IPv6 host in remote URL '{raw_url}'"));
        }
        if !after.is_empty() {
            let port_ok = after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
            if !port_ok {
                return Err(format!("Invalid port in remote URL '{raw_url}'"));
            }
        }
        return Ok(());
    }
    if let Some((host, port)) = authority.split_once(':') {
        if host.is_empty() || port.is_empty() || port.parse::<u16>().is_err() {
            return Err(format!("Invalid host or port in remote URL '{raw_url}'"));
        }
    }
    Ok(())
}

/// Validate that a remote or CRL HTTP(S) URL uses `https://` for non-loopback hosts.
///
/// Loopback `http://` (`localhost`, `127.0.0.1`, `[::1]`) is permitted for local daemons and tests.
/// Plaintext `http://` to non-loopback hosts is rejected unless `allow_insecure_http` is `true`.
pub fn validate_remote_http_url(url: &str, allow_insecure_http: bool) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("Invalid remote HTTP(S) URL '{url}'"));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "Expected http:// or https:// remote URL, got '{url}'"
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    validate_authority_syntax(authority, trimmed)?;
    if is_https || is_loopback_authority(authority) || allow_insecure_http {
        return Ok(());
    }
    Err(format!(
        "Refusing plaintext http:// transport to non-loopback host in '{trimmed}'; use https:// or set {KET_ALLOW_INSECURE_HTTP_ENV}=1 for local dev/test"
    ))
}

/// Build a hardened `ureq::Agent` with explicit connect/read/global timeouts and redirects disabled.
pub fn build_remote_http_agent(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_idle_connections(0)
        .timeout_connect(Some(connect_timeout))
        .timeout_recv_response(Some(request_timeout))
        .timeout_recv_body(Some(request_timeout))
        .timeout_global(Some(request_timeout))
        .build()
        .into()
}

pub fn valid_remote_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Normalize a credential-free repository target before persisting it in workspace config.
pub fn remote_config(url: String) -> Result<RemoteConfig> {
    let invalid =
        "Expected a credential-free HTTPS repository URL, loopback HTTP URL or filesystem path";
    if url.trim().is_empty() || url.contains(['?', '#', '@']) || url.chars().any(char::is_control) {
        return Err(invalid.into());
    }
    let url = if is_http_remote(&url) {
        let url = url.trim_end_matches('/');
        validate_remote_http_url(url, false).map_err(|_| invalid)?;
        let uri = url.parse::<ureq::http::Uri>().map_err(|_| invalid)?;
        let parts: Vec<_> = uri.path().split('/').collect();
        if !matches!(parts.as_slice(), ["", "v1", "repos", org, repo] if valid_remote_name(org) && valid_remote_name(repo))
        {
            return Err(invalid.into());
        }
        url.to_owned()
    } else {
        if url.contains("://") || url.starts_with("http:") || url.starts_with("https:") {
            return Err(invalid.into());
        }
        std::path::absolute(url)
            .map_err(|e| e.to_string())?
            .to_str()
            .ok_or(invalid)?
            .to_owned()
    };
    Ok(RemoteConfig { url })
}

/// Returns `true` when `target` refers to an HTTP(S) hosted `ket-server` repository URL.
pub fn is_http_remote(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

trait RemoteStore {
    fn get_bytes(&self, hash: &str, ext: &str) -> Result<Vec<u8>>;
    fn put_bytes(&self, hash: &str, ext: &str, data: &[u8], stats: &mut Transfer) -> Result<()>;

    fn has_chunk(&self, sha512: &str) -> Result<bool>;
    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>>;
    fn put_chunk(&self, sha512: &str, data: &[u8], stats: &mut Transfer) -> Result<bool>;
    fn has_manifest(&self, manifest_sha512: &str) -> Result<bool>;
    fn get_manifest_raw(&self, manifest_sha512: &str) -> Result<Vec<u8>>;
    fn put_manifest_raw(
        &self,
        manifest_sha512: &str,
        raw: &[u8],
        stats: &mut Transfer,
    ) -> Result<bool>;

    fn find_missing_chunks_and_manifests(
        &self,
        chunks: &[String],
        manifests: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        let mut missing_chunks = Vec::new();
        for ch in chunks {
            if !self.has_chunk(ch)? {
                missing_chunks.push(ch.clone());
            }
        }
        let mut missing_manifests = Vec::new();
        for mf in manifests {
            if !self.has_manifest(mf)? {
                missing_manifests.push(mf.clone());
            }
        }
        Ok((missing_chunks, missing_manifests))
    }

    fn accepts_packs(&self) -> bool {
        false
    }
    fn upload_pack(&self, _chunks: &[(String, Vec<u8>)], _stats: &mut Transfer) -> Result<()> {
        Err("remote does not accept chunk packs".into())
    }

    fn upload_blob_refs(
        &self,
        ws: &KetWorkspaceServer,
        blob_refs: &[BlobRef],
        stats: &mut Transfer,
    ) -> Result<()> {
        if blob_refs.is_empty() {
            return Ok(());
        }
        let chunk_store = ws.object_store.chunk_store();
        let mut manifest_order = Vec::new();
        let mut manifest_seen = BTreeSet::new();
        let mut chunk_order = Vec::new();
        let mut chunk_seen = BTreeSet::new();
        for br in blob_refs {
            let (mfs, chs) = chunk_store.collect_closure_for_blob_ref(br)?;
            for mf in mfs {
                if manifest_seen.insert(mf.clone()) {
                    manifest_order.push(mf);
                }
            }
            for ch in chs {
                if chunk_seen.insert(ch.clone()) {
                    chunk_order.push(ch);
                }
            }
        }
        let (missing_chunks, missing_manifests) =
            self.find_missing_chunks_and_manifests(&chunk_order, &manifest_order)?;
        let mut batch = Vec::new();
        let mut size = pack::HEADER;
        for ch in &missing_chunks {
            if !chunk_seen.contains(ch) {
                return Err("unrequested missing chunk".into());
            }
            let bytes = chunk_store.get_chunk_verified(ch)?;
            if self.accepts_packs() && bytes.len() < pack::SMALL {
                if size + bytes.len() + pack::ENTRY > pack::MAX_PACK
                    || batch.len() == pack::MAX_COUNT
                {
                    self.upload_pack(&batch, stats)?;
                    batch.clear();
                    size = pack::HEADER;
                }
                size += bytes.len() + pack::ENTRY;
                batch.push((ch.clone(), bytes));
            } else {
                self.put_chunk(ch, &bytes, stats)?;
            }
        }
        if !batch.is_empty() {
            self.upload_pack(&batch, stats)?;
        }
        for mf in &missing_manifests {
            let raw = chunk_store.get_manifest_raw(mf)?;
            self.put_manifest_raw(mf, &raw, stats)?;
        }
        Ok(())
    }

    fn download_blob_refs(
        &self,
        ws: &KetWorkspaceServer,
        blob_refs: &[BlobRef],
        stats: &mut Transfer,
    ) -> Result<()> {
        if blob_refs.is_empty() {
            return Ok(());
        }
        let chunk_store = ws.object_store.chunk_store();
        let mut staged_manifests: Vec<(String, Vec<u8>)> = Vec::new();
        let mut visited_manifests = BTreeSet::new();
        let mut needed_chunks: Vec<String> = Vec::new();
        let mut seen_chunks = BTreeSet::new();

        for br in blob_refs {
            br.validate()?;
            let manifest_hash = br
                .chunk_manifest
                .as_deref()
                .ok_or_else(|| format!("Remote BlobRef {} missing chunk_manifest", br.sha512))?;
            let mut stack = vec![(manifest_hash.to_string(), Some(br))];
            let mut chain_order: Vec<(String, Vec<u8>)> = Vec::new();
            let mut chain_visited = BTreeSet::new();
            while let Some((cur_hash, expected_br)) = stack.pop() {
                if !chain_visited.insert(cur_hash.clone()) {
                    return Err(format!(
                        "Cycle in remote chunk manifest delta chain at {cur_hash}"
                    ));
                }
                let (raw, manifest) = if chunk_store.has_manifest_file(&cur_hash) {
                    let mf = chunk_store.get_manifest_verified(&cur_hash)?;
                    (None, mf)
                } else {
                    let raw = self.get_manifest_raw(&cur_hash)?;
                    if ket_lang::sha512_hex(&raw) != cur_hash {
                        return Err(format!("Corrupt remote chunk manifest {cur_hash}"));
                    }
                    let mf: ket_lang::ChunkManifest = serde_json::from_slice(&raw)
                        .map_err(|e| format!("Invalid remote chunk manifest {cur_hash}: {e}"))?;
                    mf.validate_structure()?;
                    (Some(raw), mf)
                };
                if let Some(expected) = expected_br {
                    manifest.verify_matches_blob_ref(&cur_hash, expected)?;
                }
                for ch in manifest.referenced_chunks() {
                    if !chunk_store.has_chunk_file(&ch) && seen_chunks.insert(ch.clone()) {
                        needed_chunks.push(ch);
                    }
                }
                if let Some(parent_mf) = manifest.recipe.parent_manifest() {
                    stack.push((parent_mf.to_string(), None));
                }
                if let Some(raw_bytes) = raw {
                    if visited_manifests.insert(cur_hash.clone()) {
                        chain_order.push((cur_hash, raw_bytes));
                    }
                }
            }
            chain_order.reverse();
            staged_manifests.extend(chain_order);
        }

        for ch in &needed_chunks {
            let bytes = self.get_chunk(ch)?;
            let len = bytes.len() as u64;
            if chunk_store.put_chunk(ch, &bytes)? {
                stats.new_objects += 1;
                stats.downloaded_chunks += 1;
                stats.transferred_chunk_bytes = stats.transferred_chunk_bytes.saturating_add(len);
            }
        }
        for (mf_hash, raw) in staged_manifests {
            if chunk_store.put_manifest_raw(&mf_hash, &raw)? {
                stats.new_objects += 1;
            }
        }
        Ok(())
    }

    fn get_json<T: DeserializeOwned>(&self, hash: &str) -> Result<T> {
        let bytes = self.get_bytes(hash, "json")?;
        if digest(&bytes) != hash {
            return Err(format!("corrupt remote object {hash}"));
        }
        serde_json::from_slice(&bytes).map_err(err)
    }

    fn put_json(&self, value: &impl Serialize, stats: &mut Transfer) -> Result<String> {
        let data = encode(value)?;
        let hash = digest(&data);
        self.put_bytes(&hash, "json", &data, stats)?;
        Ok(hash)
    }

    fn upload_checkpoint(
        &self,
        ws: &KetWorkspaceServer,
        cp: &FrontierCheckpoint,
        stats: &mut Transfer,
    ) -> Result<()> {
        let mut blob_refs = Vec::new();
        for header in cp.node_headers.values() {
            validate(&header.blob_hash)?;
            let node = ws.object_store.get_node_blob(&header.blob_hash)?;
            if let Some(ref blob_ref) = node.blob_ref {
                blob_refs.push((**blob_ref).clone());
            } else if let Some(hash) = ket_lang::legacy_binary_asset_digest(&node) {
                let bytes = ket_lang::asset_bytes(&node)?;
                self.put_bytes(hash, "bin", &bytes, stats)?;
            }
            if self.put_json(&ContentObjectStore::stored_node(&node), stats)? != header.blob_hash {
                return Err("invalid local blob".into());
            }
        }
        self.upload_blob_refs(ws, &blob_refs, stats)?;
        self.put_json(cp, stats)?;
        Ok(())
    }

    fn download_checkpoint(
        &self,
        ws: &KetWorkspaceServer,
        cp: &FrontierCheckpoint,
        stats: &mut Transfer,
    ) -> Result<SemanticGraph> {
        let mut nodes = Vec::new();
        let mut blob_refs = Vec::new();
        for (id, header) in &cp.node_headers {
            let hash = &header.blob_hash;
            validate(hash)?;
            let node: SemanticNode = if let Ok(n) = ws.object_store.get_node_blob(hash) {
                if digest(&encode(&ContentObjectStore::stored_node(&n))?) != *hash {
                    return Err(format!("corrupt local blob {hash}"));
                }
                n
            } else {
                let mut n: SemanticNode = self.get_json(hash)?;
                if digest(&encode(&n)?) != *hash {
                    return Err("noncanonical remote blob".into());
                }
                if let Some(ref blob_ref) = n.blob_ref {
                    blob_ref.validate()?;
                } else if let Some(address) = ket_lang::legacy_binary_asset_digest(&n) {
                    let bytes = self.get_bytes(address, "bin")?;
                    if digest(&bytes) != address {
                        return Err(format!("corrupt remote asset {address}"));
                    }
                    n.body = ket_lang::encode_legacy_binary_asset_body(&bytes);
                }
                if ws.object_store.put_node_blob_locked(&n)?.1 {
                    stats.new_objects += 1;
                }
                n
            };
            if node.id != *id || node.id != header.id {
                return Err("inconsistent checkpoint node ID".into());
            }
            ket_core::validate_node_paths(&node)?;
            if let Some(ref br) = node.blob_ref {
                blob_refs.push((**br).clone());
            }
            nodes.push(node);
        }
        self.download_blob_refs(ws, &blob_refs, stats)?;
        let graph = SemanticGraph::new(nodes).with_store_root(&ws.store_root);
        if graph.merkle_root_hex() != cp.merkle_root_hex {
            return Err("remote checkpoint root mismatch".into());
        }
        Ok(graph)
    }
}

struct FsStore<'a>(&'a Path);

/// Untrusted candidate keys for matching against independently held local identities.
pub fn filesystem_public_keys(remote: &Path) -> Result<BTreeMap<String, String>> {
    let head: SyncHead =
        serde_json::from_slice(&fs::read(remote.join("HEAD")).map_err(err)?).map_err(err)?;
    let inventory: SyncInventory = FsStore(remote).get_json(&head.manifest)?;
    Ok(inventory.public_keys)
}

impl FsStore<'_> {
    fn chunk_store(&self) -> ket_lang::ChunkStore {
        ket_lang::ChunkStore::from_chunks_dir(self.0.join("objects").join("chunks"))
    }

    fn path(&self, hash: &str, ext: &str) -> Result<PathBuf> {
        validate(hash)?;
        Ok(self
            .0
            .join("objects")
            .join(&hash[..2])
            .join(format!("{hash}.{ext}")))
    }

    fn read_head(
        &self,
        ws: &KetWorkspaceServer,
    ) -> Result<(SyncInventory, KeyRegistry, BTreeMap<String, ShortLivedCert>)> {
        let (_, inventory, keys, certs) = self.read_head_with_raw(ws)?;
        Ok((inventory, keys, certs))
    }

    fn read_head_with_raw(
        &self,
        ws: &KetWorkspaceServer,
    ) -> Result<(
        SyncHead,
        SyncInventory,
        KeyRegistry,
        BTreeMap<String, ShortLivedCert>,
    )> {
        let head: SyncHead =
            serde_json::from_slice(&fs::read(self.0.join("HEAD")).map_err(err)?).map_err(err)?;
        let inventory: SyncInventory = self.get_json(&head.manifest)?;
        let (verified, keys, certs) = verify_head_and_inventory(ws, &head, &inventory, None)?;
        Ok((head, verified, keys, certs))
    }
}

impl RemoteStore for FsStore<'_> {
    fn get_bytes(&self, hash: &str, ext: &str) -> Result<Vec<u8>> {
        let bytes =
            fs::read(self.path(hash, ext)?).map_err(|e| format!("remote object {hash}: {e}"))?;
        if digest(&bytes) != hash {
            return Err(format!("corrupt remote object {hash}"));
        }
        Ok(bytes)
    }

    fn put_bytes(&self, hash: &str, ext: &str, data: &[u8], stats: &mut Transfer) -> Result<()> {
        let path = self.path(hash, ext)?;
        if path.try_exists().map_err(err)? {
            if digest(&fs::read(path).map_err(err)?) != hash {
                return Err(format!("corrupt remote object {hash}"));
            }
        } else {
            fs::create_dir_all(path.parent().unwrap()).map_err(err)?;
            write_atomic(&path, data)?;
            stats.new_objects += 1;
        }
        Ok(())
    }

    fn has_chunk(&self, sha512: &str) -> Result<bool> {
        ket_lang::validate_sha512_hex(sha512)?;
        Ok(self.chunk_store().has_chunk_file(sha512))
    }

    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>> {
        self.chunk_store().get_chunk_verified(sha512)
    }

    fn put_chunk(&self, sha512: &str, data: &[u8], stats: &mut Transfer) -> Result<bool> {
        let created = self.chunk_store().put_chunk(sha512, data)?;
        if created {
            stats.new_objects += 1;
            stats.uploaded_chunks += 1;
            stats.transferred_chunk_bytes = stats
                .transferred_chunk_bytes
                .saturating_add(data.len() as u64);
        }
        Ok(created)
    }

    fn has_manifest(&self, manifest_sha512: &str) -> Result<bool> {
        ket_lang::validate_sha512_hex(manifest_sha512)?;
        Ok(self.chunk_store().has_manifest_file(manifest_sha512))
    }

    fn get_manifest_raw(&self, manifest_sha512: &str) -> Result<Vec<u8>> {
        self.chunk_store().get_manifest_raw(manifest_sha512)
    }

    fn put_manifest_raw(
        &self,
        manifest_sha512: &str,
        raw: &[u8],
        stats: &mut Transfer,
    ) -> Result<bool> {
        let created = self.chunk_store().put_manifest_raw(manifest_sha512, raw)?;
        if created {
            stats.new_objects += 1;
        }
        Ok(created)
    }
}

#[path = "remote/advisory.rs"]
mod advisory;
pub use advisory::refresh_leases;

struct HttpStore {
    packs: std::sync::atomic::AtomicBool,
    base_url: String,
    auth: RemoteAuth,
    pop_signer: Option<Arc<dyn RemoteSyncSigner>>,
    external_only: bool,
    agent: ureq::Agent,
}

impl HttpStore {
    fn apply_auth<B>(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        mut req: ureq::RequestBuilder<B>,
    ) -> Result<ureq::RequestBuilder<B>> {
        if !self.external_only {
            return self.auth.apply_headers(method, url, body, req);
        }
        if let Some(ref token) = self.auth.bearer_token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        if let Some(ref cert) = self.auth.cert {
            let signer = self.pop_signer.as_ref().ok_or_else(|| {
                "X-Ket-Cert authentication requires the subject's ML-DSA-87 private key for proof-of-possession"
                    .to_string()
            })?;
            if signer.public_key().public_key_b64 != cert.subject_public_key_b64 {
                return Err(
                    "Signing key public key does not match X-Ket-Cert subjectPublicKeyB64".into(),
                );
            }
            let encoded = B64.encode(serde_json::to_vec(cert).map_err(err)?);
            req = req.header("X-Ket-Cert", &encoded);
            if !self.auth.cert_chain.is_empty() {
                let encoded_chain =
                    B64.encode(serde_json::to_vec(&self.auth.cert_chain).map_err(err)?);
                req = req.header("X-Ket-Cert-Chain", &encoded_chain);
            }
            let path_and_query = extract_path_and_query(url)?;
            let timestamp = unix_now();
            let mut nonce_bytes = [0u8; 16];
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut nonce_bytes)
                .map_err(err)?;
            let nonce = hex::encode(nonce_bytes);
            let body_sha384 = digest(body);
            let signature = signer.sign_http_pop(
                cert,
                method,
                &path_and_query,
                &body_sha384,
                timestamp,
                &nonce,
            )?;
            let expected_payload = canonical_cert_pop_payload(
                method,
                &path_and_query,
                &body_sha384,
                &cert.cert_id,
                timestamp,
                &nonce,
            )?;
            if !signer
                .public_key()
                .verify_bytes(&expected_payload, &signature)
            {
                return Err("Client-side X-Ket-Cert proof-of-possession signature failed verification".into());
            }
            req = req
                .header("X-Ket-Cert-Timestamp", &timestamp.to_string())
                .header("X-Ket-Cert-Nonce", &nonce)
                .header("X-Ket-Cert-Signature", &signature);
        }
        Ok(req)
    }

    fn direct_request(&self, hash: &str, request: &serde_json::Value) -> Result<serde_json::Value> {
        let url = format!("{}/sync/chunks/{hash}/direct", self.base_url);
        let payload = encode(request)?;
        let mut resp = self
            .apply_auth("POST", &url, &payload, self.agent.post(&url))?
            .send(&payload[..])
            .map_err(|_| "direct negotiation failed")?;
        Self::check_status(&mut resp, "direct chunk negotiation")?;
        resp.body_mut()
            .read_json()
            .map_err(|_| "invalid direct chunk response".into())
    }

    fn approved_url<'a>(response: &'a serde_json::Value, origin: &str) -> Result<&'a str> {
        let url = response["url"].as_str().ok_or("missing signed URL")?;
        validate_remote_http_url(url, false).map_err(|_| "unsafe signed URL")?;
        let uri = url
            .parse::<ureq::http::Uri>()
            .map_err(|_| "invalid signed URL")?;
        let actual = format!(
            "{}://{}",
            uri.scheme_str().unwrap_or_default(),
            uri.authority().ok_or("missing signed URL authority")?
        );
        if origin.trim_end_matches('/') != actual || uri.query().is_none() {
            return Err("unapproved signed URL origin".into());
        }
        Ok(url)
    }

    fn new_with_timeouts_and_signer(
        remote_url: &str,
        auth: Option<&RemoteAuth>,
        signing_mode: &SyncSigningMode,
        allow_insecure_http: bool,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self> {
        validate_remote_http_url(remote_url, allow_insecure_http)?;
        let trimmed = remote_url.trim().trim_end_matches('/');
        let base_url = trimmed.strip_suffix("/sync").unwrap_or(trimmed).to_string();
        let mut effective_auth = auth.cloned().unwrap_or_default();
        if signing_mode.is_external_only() {
            effective_auth.cert_key = None;
        }
        Ok(Self {
            base_url,
            packs: std::sync::atomic::AtomicBool::new(false),
            auth: effective_auth,
            pop_signer: signing_mode.external_signer(),
            external_only: signing_mode.is_external_only(),
            agent: build_remote_http_agent(connect_timeout, request_timeout),
        })
    }

    fn new_with_timeouts(
        remote_url: &str,
        auth: Option<&RemoteAuth>,
        allow_insecure_http: bool,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self> {
        Self::new_with_timeouts_and_signer(
            remote_url,
            auth,
            &SyncSigningMode::Local,
            allow_insecure_http,
            connect_timeout,
            request_timeout,
        )
    }

    fn check_status(resp: &mut ureq::http::Response<ureq::Body>, ctx: &str) -> Result<()> {
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let body = resp
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        Err(format!("{ctx} failed with HTTP {status}: {body}"))
    }

    fn fetch_refs(&self) -> Result<SyncRefsResponse> {
        let url = format!("{}/sync/refs", self.base_url);
        let req = self.apply_auth("GET", &url, &[], self.agent.get(&url))?;
        let mut resp = req.call().map_err(|e| format!("GET {url}: {e}"))?;
        Self::check_status(&mut resp, "GET sync/refs")?;
        resp.body_mut()
            .read_json()
            .map_err(|e| format!("Invalid sync/refs JSON: {e}"))
    }

    fn pull_refs(&self) -> Result<SyncRefsResponse> {
        let url = format!("{}/sync/pull", self.base_url);
        let body = b"{}".to_vec();
        let req = self
            .apply_auth("POST", &url, &body, self.agent.post(&url))?
            .header("Content-Type", "application/json");
        let mut resp = req
            .send(&body[..])
            .map_err(|e| format!("POST {url}: {e}"))?;
        Self::check_status(&mut resp, "POST sync/pull")?;
        resp.body_mut()
            .read_json()
            .map_err(|e| format!("Invalid sync/pull JSON: {e}"))
    }

    fn commit_push(&self, payload: &SyncPushRequest) -> Result<SyncPushResponse> {
        let url = format!("{}/sync/push", self.base_url);
        let body = encode(payload)?;
        let req = self
            .apply_auth("POST", &url, &body, self.agent.post(&url))?
            .header("Content-Type", "application/json");
        let mut resp = req
            .send(&body[..])
            .map_err(|e| format!("POST {url}: {e}"))?;
        Self::check_status(&mut resp, "POST sync/push")?;
        resp.body_mut()
            .read_json()
            .map_err(|e| format!("Invalid sync/push JSON: {e}"))
    }
}

impl RemoteStore for HttpStore {
    fn accepts_packs(&self) -> bool {
        self.packs.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn upload_pack(&self, chunks: &[(String, Vec<u8>)], stats: &mut Transfer) -> Result<()> {
        let bytes = pack::encode(chunks)?;
        let url = format!("{}/sync/packs", self.base_url);
        let req = self.apply_auth("POST", &url, &bytes, self.agent.post(&url))?;
        let mut resp = req.send(&bytes[..]).map_err(|e| e.to_string())?;
        Self::check_status(&mut resp, "POST chunk pack")?;
        stats.uploaded_chunks += chunks.len();
        stats.new_objects += chunks.len();
        stats.transferred_chunk_bytes += chunks
            .iter()
            .map(|(_, data)| data.len() as u64)
            .sum::<u64>();
        Ok(())
    }

    fn get_bytes(&self, hash: &str, ext: &str) -> Result<Vec<u8>> {
        validate(hash)?;
        let url = format!("{}/sync/objects/{hash}?ext={ext}", self.base_url);
        let req = self.apply_auth("GET", &url, &[], self.agent.get(&url))?;
        let mut resp = req.call().map_err(|e| format!("GET {url}: {e}"))?;
        Self::check_status(&mut resp, &format!("GET object {hash}"))?;
        let bytes = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| format!("Read object {hash}: {e}"))?;
        if digest(&bytes) != hash {
            return Err(format!("corrupt remote object {hash}"));
        }
        Ok(bytes)
    }

    fn put_bytes(&self, hash: &str, ext: &str, data: &[u8], stats: &mut Transfer) -> Result<()> {
        validate(hash)?;
        let url = format!("{}/sync/objects/{hash}?ext={ext}", self.base_url);
        let req = self
            .apply_auth("POST", &url, data, self.agent.post(&url))?
            .header("Content-Type", "application/octet-stream");
        let mut resp = req.send(data).map_err(|e| format!("POST {url}: {e}"))?;
        Self::check_status(&mut resp, &format!("POST object {hash}"))?;
        let body: serde_json::Value = resp
            .body_mut()
            .read_json()
            .unwrap_or_else(|_| serde_json::json!({"created": true}));
        if body["created"].as_bool().unwrap_or(false) {
            stats.new_objects += 1;
        }
        Ok(())
    }

    fn find_missing_chunks_and_manifests(
        &self,
        chunks: &[String],
        manifests: &[String],
    ) -> Result<(Vec<String>, Vec<String>)> {
        const BATCH: usize = 2048;
        let mut missing_chunks = Vec::new();
        let mut missing_manifests = Vec::new();
        let url = format!("{}/sync/chunks/missing", self.base_url);
        let max_len = chunks.len().max(manifests.len());
        let mut offset = 0usize;
        while offset < max_len || (max_len == 0 && offset == 0) {
            let chunk_slice = if offset < chunks.len() {
                chunks[offset..(offset + BATCH).min(chunks.len())].to_vec()
            } else {
                Vec::new()
            };
            let manifest_slice = if offset < manifests.len() {
                manifests[offset..(offset + BATCH).min(manifests.len())].to_vec()
            } else {
                Vec::new()
            };
            if chunk_slice.is_empty() && manifest_slice.is_empty() {
                break;
            }
            let payload = encode(&MissingChunksRequest {
                chunks: chunk_slice,
                manifests: manifest_slice,
            })?;
            let req = self
                .apply_auth("POST", &url, &payload, self.agent.post(&url))?
                .header("Content-Type", "application/json");
            let mut resp = req
                .send(&payload[..])
                .map_err(|e| format!("POST {url}: {e}"))?;
            Self::check_status(&mut resp, "POST sync/chunks/missing")?;
            self.packs.store(
                resp.headers()
                    .get("x-ket-chunk-pack")
                    .is_some_and(|v| v == "1"),
                std::sync::atomic::Ordering::Relaxed,
            );
            let parsed: MissingChunksResponse = resp
                .body_mut()
                .read_json()
                .map_err(|e| format!("Invalid sync/chunks/missing JSON: {e}"))?;
            missing_chunks.extend(parsed.missing_chunks);
            missing_manifests.extend(parsed.missing_manifests);
            offset += BATCH;
        }
        Ok((missing_chunks, missing_manifests))
    }

    fn has_chunk(&self, sha512: &str) -> Result<bool> {
        ket_lang::validate_sha512_hex(sha512)?;
        let url = format!("{}/sync/chunks/{sha512}", self.base_url);
        let req = self.apply_auth("HEAD", &url, &[], self.agent.head(&url))?;
        let resp = req.call().map_err(|e| format!("HEAD {url}: {e}"))?;
        let status = resp.status().as_u16();
        if status == 200 {
            Ok(true)
        } else if status == 404 {
            Ok(false)
        } else {
            Err(format!(
                "HEAD sync/chunks/{sha512} failed with HTTP {status}"
            ))
        }
    }

    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>> {
        ket_lang::validate_sha512_hex(sha512)?;
        let direct = std::env::var("KET_S3_ORIGIN")
            .ok()
            .map(|origin| {
                let response = self.direct_request(sha512, &serde_json::json!({"action":"get"}))?;
                if response.get("url").is_some_and(serde_json::Value::is_null) {
                    return Ok(None);
                }
                let url = Self::approved_url(&response, &origin)?;
                let resp = self
                    .agent
                    .get(url)
                    .call()
                    .map_err(|_| "direct chunk GET failed")?;
                if resp.status().as_u16() != 200 {
                    return Err("direct chunk GET rejected".to_string());
                }
                Ok(Some(resp))
            })
            .transpose()?
            .flatten();
        let mut resp = if let Some(response) = direct {
            response
        } else {
            let url = format!("{}/sync/chunks/{sha512}", self.base_url);
            let req = self.apply_auth("GET", &url, &[], self.agent.get(&url))?;
            let mut response = req.call().map_err(|e| format!("GET {url}: {e}"))?;
            Self::check_status(&mut response, &format!("GET chunk {sha512}"))?;
            response
        };
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(32 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| "chunk download failed")?;
        if let Some(checksum) = resp.headers().get("x-amz-checksum-sha256") {
            if checksum.as_bytes() != B64.encode(sha2::Sha256::digest(&bytes)).as_bytes() {
                return Err("chunk SHA-256 mismatch".into());
            }
        }
        if ket_lang::sha512_hex(&bytes) != sha512 {
            return Err(format!("corrupt remote chunk {sha512}"));
        }
        Ok(bytes)
    }

    fn put_chunk(&self, sha512: &str, data: &[u8], stats: &mut Transfer) -> Result<bool> {
        ket_lang::validate_sha512_hex(sha512)?;
        let body = if let Some(origin) = std::env::var("KET_S3_ORIGIN")
            .ok()
            .filter(|_| data.len() >= pack::SMALL)
        {
            let checksum = B64.encode(sha2::Sha256::digest(data));
            let mut payload =
                serde_json::json!({"action":"put","len":data.len(),"checksum":checksum});
            let ticket = self.direct_request(sha512, &payload)?;
            let url = Self::approved_url(&ticket, &origin)?;
            let response = self
                .agent
                .put(url)
                .header("x-amz-checksum-sha256", &checksum)
                .send(data)
                .map_err(|_| "direct chunk PUT failed")?;
            if !response.status().is_success() {
                return Err("direct chunk PUT rejected".into());
            }
            payload["action"] = serde_json::json!("finish");
            let result = self.direct_request(sha512, &payload)?;
            if !result["created"].is_boolean() {
                return Err("missing verified upload receipt".into());
            }
            result
        } else {
            let url = format!("{}/sync/chunks/{sha512}", self.base_url);
            let req = self
                .apply_auth("PUT", &url, data, self.agent.put(&url))?
                .header("Content-Type", "application/octet-stream");
            let mut resp = req.send(data).map_err(|e| format!("PUT {url}: {e}"))?;
            Self::check_status(&mut resp, &format!("PUT chunk {sha512}"))?;
            let body: serde_json::Value = resp
                .body_mut()
                .read_json()
                .unwrap_or_else(|_| serde_json::json!({"created": true}));
            body
        };
        let created = body["created"].as_bool().unwrap_or(false);
        if created {
            stats.new_objects += 1;
            stats.uploaded_chunks += 1;
            stats.transferred_chunk_bytes = stats
                .transferred_chunk_bytes
                .saturating_add(data.len() as u64);
        }
        Ok(created)
    }

    fn has_manifest(&self, manifest_sha512: &str) -> Result<bool> {
        ket_lang::validate_sha512_hex(manifest_sha512)?;
        let (_, missing) =
            self.find_missing_chunks_and_manifests(&[], &[manifest_sha512.to_string()])?;
        Ok(missing.is_empty())
    }

    fn get_manifest_raw(&self, manifest_sha512: &str) -> Result<Vec<u8>> {
        ket_lang::validate_sha512_hex(manifest_sha512)?;
        let url = format!("{}/sync/manifests/{manifest_sha512}", self.base_url);
        let req = self.apply_auth("GET", &url, &[], self.agent.get(&url))?;
        let mut resp = req.call().map_err(|e| format!("GET {url}: {e}"))?;
        Self::check_status(&mut resp, &format!("GET manifest {manifest_sha512}"))?;
        let bytes = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| format!("Read manifest {manifest_sha512}: {e}"))?;
        if ket_lang::sha512_hex(&bytes) != manifest_sha512 {
            return Err(format!("corrupt remote chunk manifest {manifest_sha512}"));
        }
        Ok(bytes)
    }

    fn put_manifest_raw(
        &self,
        manifest_sha512: &str,
        raw: &[u8],
        stats: &mut Transfer,
    ) -> Result<bool> {
        ket_lang::validate_sha512_hex(manifest_sha512)?;
        let url = format!("{}/sync/manifests/{manifest_sha512}", self.base_url);
        let req = self
            .apply_auth("PUT", &url, raw, self.agent.put(&url))?
            .header("Content-Type", "application/json");
        let mut resp = req.send(raw).map_err(|e| format!("PUT {url}: {e}"))?;
        Self::check_status(&mut resp, &format!("PUT manifest {manifest_sha512}"))?;
        let body: serde_json::Value = resp
            .body_mut()
            .read_json()
            .unwrap_or_else(|_| serde_json::json!({"created": true}));
        let created = body["created"].as_bool().unwrap_or(false);
        if created {
            stats.new_objects += 1;
        }
        Ok(created)
    }
}

fn intersect_capability_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    ket_crypto::intersect_capability_policies(a, b)
}

fn policy_from_sync_cert(
    cert: &ShortLivedCert,
    local_enrolled: Option<&CapabilityPolicy>,
) -> CapabilityPolicy {
    let mut pol = if let Some(ref scope) = cert.scope {
        CapabilityPolicy {
            allowed_nodes: if cert.allowed_nodes.is_empty() {
                vec!["*".to_string()]
            } else {
                cert.allowed_nodes.clone()
            },
            allowed_read_modules: scope.allowed_read_modules.clone(),
            allowed_secret_scopes: scope.allowed_secret_scopes.clone(),
            allow_new_network_effect: scope.allow_network_effects,
            allow_new_db_effect: scope.allow_db_effects,
            protected_witnesses: vec![],
            allow_protected_witness_edits: scope.allow_protected_witness_edits,
            can_approve_effects: scope.can_approve_effects,
            can_approve_protected_witnesses: scope.can_approve_protected_witnesses,
            can_approve_proposals: scope.can_approve_proposals,
            can_approve_tracks: scope.can_approve_tracks.clone(),
            can_issue_certs: scope.can_issue_certs,
            can_land_lens: scope.can_land_lens,
            can_sync_remote: scope.can_sync_remote,
            can_excise_actors: scope.can_excise_actors,
            can_manage_policy: false,
            can_attest_verification: false,
            can_manage_scopes: scope.can_manage_scopes,
            can_declassify: false,
            can_rotate_deks: scope.can_rotate_deks,
        }
    } else {
        CapabilityPolicy {
            allowed_nodes: if cert.allowed_nodes.is_empty() {
                vec!["*".to_string()]
            } else {
                cert.allowed_nodes.clone()
            },
            ..CapabilityPolicy::default()
        }
    };
    if let Some(local) = local_enrolled {
        pol = intersect_capability_policies(&pol, local);
    }
    pol
}

fn is_actor_revoked_with_sets(
    revoked_actors: &BTreeSet<String>,
    combined_crls: &[SignedCrl],
    actor: &str,
) -> bool {
    revoked_actors.contains(actor)
        || combined_crls.iter().any(|c| {
            c.entries
                .iter()
                .any(|e| e.excise_history && e.actor_id.as_deref() == Some(actor))
        })
}

fn is_actor_revoked_for_pull(
    ws: &KetWorkspaceServer,
    combined_crls: &[SignedCrl],
    actor: &str,
) -> bool {
    ws.access.revoked_actors.contains_key(actor)
        || combined_crls.iter().any(|c| {
            c.entries
                .iter()
                .any(|e| e.excise_history && e.actor_id.as_deref() == Some(actor))
        })
}

fn cert_chain_has_revoked_actor(
    revoked_actors: &BTreeSet<String>,
    cert: &ShortLivedCert,
    all_certs: &[ShortLivedCert],
) -> bool {
    let mut visited = BTreeSet::new();
    let mut current = Some(cert);
    while let Some(c) = current {
        if !visited.insert(c.cert_id.as_str()) {
            return true;
        }
        if revoked_actors.contains(&c.actor_id) || revoked_actors.contains(&c.issuer_id) {
            return true;
        }
        current = c
            .issuer_cert_id
            .as_deref()
            .and_then(|pid| all_certs.iter().find(|cand| cand.cert_id == pid));
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn verify_head_and_inventory_with_trust(
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    head: &SyncHead,
    inventory: &SyncInventory,
    crl: Option<&SignedCrl>,
) -> Result<(KeyRegistry, BTreeMap<String, ShortLivedCert>)> {
    if !matches!(inventory.version, 1 | 2) {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported Ket object protocol version {}",
            inventory.version
        ));
    }
    if inventory.version == 1 && inventory.format_activation.is_some() {
        return Err(
            "PROTOCOL_DOWNGRADE_FORBIDDEN: v1 sync inventory cannot carry FormatActivationRecord"
                .into(),
        );
    }
    let expected_manifest = digest(&encode(inventory)?);
    if expected_manifest != head.manifest {
        return Err("remote inventory digest mismatch".into());
    }
    if trusted_keys.is_empty() && trusted_cas.is_empty() {
        return Err(
            "Refusing untrusted remote sync: no trusted public keys or CAs enrolled locally".into(),
        );
    }

    let mut combined_crls = local_crls.to_vec();
    if let Some(c) = crl {
        if trusted_cas.contains_key(&c.issuer_id) {
            verify_crl_offline(trusted_cas, c)?;
        }
        combined_crls.push(c.clone());
    }

    let now = unix_now();
    let mut verified_certs: BTreeMap<String, ShortLivedCert> = BTreeMap::new();
    if !trusted_cas.is_empty() && !inventory.certs.is_empty() {
        for cert in &inventory.certs {
            let subject_check = ActorKeyPair {
                actor_id: cert.actor_id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            };
            if subject_check.validate_public().is_err() {
                continue;
            }
            if cert_chain_has_revoked_actor(revoked_actors, cert, &inventory.certs) {
                continue;
            }
            if trusted_keys
                .get(&cert.actor_id)
                .is_some_and(|old| old != &cert.subject_public_key_b64)
            {
                return Err(format!("key mismatch for {}", cert.actor_id));
            }
            if verify_cert_chain_with_crl(
                trusted_cas,
                revoked_cert_ids,
                &combined_crls,
                now,
                cert,
                &inventory.certs,
            )
            .is_ok()
            {
                verified_certs.insert(cert.actor_id.clone(), cert.clone());
            }
        }
    }

    let mut registry = KeyRegistry::default();
    for (id, pk) in trusted_keys {
        registry.register_public_key(id, pk);
    }
    for (id, cert) in &verified_certs {
        registry.register_public_key(id, &cert.subject_public_key_b64);
    }

    for (id, pk) in &inventory.public_keys {
        let check = ActorKeyPair {
            actor_id: id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: pk.clone(),
            private_key_b64: None,
        };
        check
            .validate_public()
            .map_err(|e| format!("invalid public key for {id}: {e}"))?;
        if let Some(trusted) = registry.get(id) {
            if trusted.public_key_b64 != *pk {
                return Err(format!("key mismatch for {id}"));
            }
        } else {
            return Err(format!(
                "Untrusted actor '{id}' in remote inventory: not locally enrolled or backed by a trusted CA certificate"
            ));
        }
    }

    let signer = registry
        .get(&head.signer)
        .ok_or("untrusted Ket remote signature: missing manifest signer")?;
    if is_actor_revoked_with_sets(revoked_actors, &combined_crls, &head.signer) {
        return Err("untrusted Ket remote signature: signer is revoked".into());
    }
    if !trusted_keys.contains_key(&head.signer) {
        let Some(cert) = verified_certs.get(&head.signer) else {
            return Err("untrusted Ket remote signature".into());
        };
        if !cert.scope.as_ref().is_some_and(|s| s.can_sync_remote) {
            return Err(format!(
                "Remote HEAD signer '{}' certificate lacks canSyncRemote capability",
                head.signer
            ));
        }
    }
    let head_payload = sync_head_signing_payload(inventory.version, &head.manifest)?;
    if !signer.verify_bytes(&head_payload, &head.signature) {
        return Err("untrusted Ket remote signature".into());
    }
    Ok((registry, verified_certs))
}

fn verify_head_and_inventory(
    ws: &KetWorkspaceServer,
    head: &SyncHead,
    inventory: &SyncInventory,
    crl: Option<&SignedCrl>,
) -> Result<(SyncInventory, KeyRegistry, BTreeMap<String, ShortLivedCert>)> {
    let trusted_keys: BTreeMap<String, String> = ws
        .keys
        .keys
        .iter()
        .map(|(id, kp)| (id.clone(), kp.public_key_b64.clone()))
        .collect();
    let revoked_actors: BTreeSet<String> = ws.access.revoked_actors.keys().cloned().collect();
    let (registry, verified_certs) = verify_head_and_inventory_with_trust(
        &trusted_keys,
        &ws.trusted_cas,
        &revoked_actors,
        &ws.revoked_cert_ids,
        &ws.signed_crls,
        head,
        inventory,
        crl,
    )?;
    Ok((inventory.clone(), registry, verified_certs))
}

fn current_hostname() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        if let Ok(h) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Ok(out) = Command::new("hostname").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        "localhost".to_string()
    })
}

pub(crate) fn is_local_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc").is_dir() {
            return Path::new(&format!("/proc/{pid}")).exists();
        }
    }
    #[cfg(unix)]
    {
        match Command::new("kill").args(["-0", &pid.to_string()]).output() {
            Ok(out) => {
                if out.status.success() {
                    return true;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                stderr.contains("Operation not permitted")
                    || stderr.contains("Not owner")
                    || stderr.contains("EPERM")
            }
            Err(_) => true,
        }
    }
    #[cfg(windows)]
    {
        match Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                stdout.contains(&format!(",\"{pid}\","))
            }
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

fn random_lock_owner_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| format!("Failed to generate remote lock owner ID: {e}"))?;
    Ok(hex::encode(bytes))
}

fn is_remote_lock_stale(lock_path: &Path, default_ttl_secs: u64, now: u64) -> Result<bool> {
    let bytes = match fs::read(lock_path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(format!("Read {}: {e}", lock_path.display())),
    };
    if let Ok(info) = serde_json::from_slice::<RemoteLockInfo>(&bytes) {
        if info.host == current_hostname() && !is_local_pid_alive(info.pid) {
            return Ok(true);
        }
        let ttl = info.lease_ttl_secs.max(1);
        let last_seen = info.heartbeat_at_unix.max(info.acquired_at_unix);
        return Ok(now.saturating_sub(last_seen) >= ttl);
    }
    let mtime_secs = fs::metadata(lock_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let grace = default_ttl_secs.min(5);
    Ok(now.saturating_sub(mtime_secs) >= grace)
}

struct FsRemoteLock {
    path: PathBuf,
    owner_id: String,
}

impl FsRemoteLock {
    fn acquire(remote: &Path, lease_ttl_secs: u64) -> Result<Self> {
        fs::create_dir_all(remote).map_err(err)?;
        let lock_path = remote.join("LOCK");
        let owner_id = random_lock_owner_id()?;
        let now = unix_now();
        let info = RemoteLockInfo {
            pid: std::process::id(),
            host: current_hostname().to_string(),
            owner_id: owner_id.clone(),
            acquired_at_unix: now,
            heartbeat_at_unix: now,
            lease_ttl_secs: lease_ttl_secs.max(1),
        };
        let encoded = encode(&info)?;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                if let Err(write_err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&lock_path);
                    return Err(format!("cannot write Ket remote LOCK: {write_err}"));
                }
                let _ = sync_directory(remote);
                return Ok(Self {
                    path: lock_path,
                    owner_id,
                });
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot acquire Ket remote LOCK: {e}")),
        }

        if !is_remote_lock_stale(&lock_path, lease_ttl_secs, now)? {
            return Err(format!(
                "cannot acquire Ket remote LOCK: active lock held at {}",
                lock_path.display()
            ));
        }

        let reclaim_path = remote.join("LOCK.reclaim");
        if reclaim_path.exists() {
            let reclaim_age = fs::metadata(&reclaim_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| now.saturating_sub(d.as_secs()));
            if reclaim_age >= 30 {
                let _ = fs::remove_file(&reclaim_path);
            }
        }
        let reclaim_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&reclaim_path)
            .map_err(|e| format!("cannot acquire Ket remote LOCK (reclaim contention): {e}"))?;
        drop(reclaim_file);

        let reclaim_result = (|| -> Result<()> {
            if !is_remote_lock_stale(&lock_path, lease_ttl_secs, unix_now())? {
                return Err(format!(
                    "cannot acquire Ket remote LOCK: lock refreshed concurrently at {}",
                    lock_path.display()
                ));
            }
            write_atomic(&lock_path, &encoded)
        })();
        let _ = fs::remove_file(&reclaim_path);
        reclaim_result?;

        Ok(Self {
            path: lock_path,
            owner_id,
        })
    }
}

impl Drop for FsRemoteLock {
    fn drop(&mut self) {
        if let Ok(bytes) = fs::read(&self.path) {
            if let Ok(info) = serde_json::from_slice::<RemoteLockInfo>(&bytes) {
                if info.owner_id == self.owner_id {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

fn verify_excision_separation_for_seeds(
    epoch: u64,
    signer_id: &str,
    signer_kp: &ActorKeyPair,
    patches: &[&CausalPatch],
    seed_ids: &BTreeSet<String>,
    keys: &KeyRegistry,
) -> Result<()> {
    let mut seed_authors = BTreeSet::new();
    for patch in patches {
        if seed_ids.contains(&patch.id) {
            seed_authors.insert(patch.author.as_str());
            if let Some(ref principal) = patch.principal {
                seed_authors.insert(principal.actor_id.as_str());
            }
        }
    }
    for author in seed_authors {
        if signer_id == author {
            return Err(format!(
                "ExcisionSyncRecord epoch {epoch} violates separation of duties (signer == selected patch author '{author}')"
            ));
        }
        if let Some(author_kp) = keys.get(author) {
            if author_kp.public_key_b64 == signer_kp.public_key_b64 {
                return Err(format!(
                    "ExcisionSyncRecord epoch {epoch} violates separation of duties (key alias with selected patch author '{author}')"
                ));
            }
        }
    }
    Ok(())
}

fn verify_excision_digests_and_quarantine(
    rec: &ExcisionSyncRecord,
    genesis_graph: &SemanticGraph,
    patches: &[&CausalPatch],
    expected_excised: &BTreeSet<String>,
    deterministic_quarantine_eligible: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    if rec.excised_patch_ids != *expected_excised {
        return Err(format!(
            "ExcisionSyncRecord epoch {} excised_patch_ids does not match deterministic causal taint partition",
            rec.epoch
        ));
    }
    let patch_map: BTreeMap<&str, &CausalPatch> =
        patches.iter().map(|p| (p.id.as_str(), *p)).collect();
    if !rec.quarantined_dependent_ids.is_empty() {
        if rec.unsafe_dependent_policy.as_deref() != Some("quarantine") {
            return Err(format!(
                "ExcisionSyncRecord epoch {} carries quarantined_dependent_ids without unsafeDependentPolicy='quarantine'",
                rec.epoch
            ));
        }
        for qid in &rec.quarantined_dependent_ids {
            if !patch_map.contains_key(qid.as_str()) {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} references unknown quarantined patch '{qid}'",
                    rec.epoch
                ));
            }
            if expected_excised.contains(qid) {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} lists already-excised patch '{qid}' as quarantined",
                    rec.epoch
                ));
            }
            if !deterministic_quarantine_eligible.contains(qid) {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} quarantines ineligible patch '{qid}': not supported by deterministic conflict or persistent-invariant evidence; explicitly authorize additionalPatchIds instead",
                    rec.epoch
                ));
            }
        }
        let surviving_refs: Vec<&CausalPatch> = patches
            .iter()
            .copied()
            .filter(|p| !expected_excised.contains(&p.id))
            .collect();
        let q_part = ket_crypto::partition_selected(
            genesis_graph,
            &surviving_refs,
            &rec.quarantined_dependent_ids,
        );
        if !q_part.tainted.is_empty() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} quarantined_dependent_ids is not causally closed",
                rec.epoch
            ));
        }
    }
    let removed = rec.all_removed_patch_ids();
    let requires_complete_digests = rec.is_selected_scope()
        || !rec.additional_excised_patch_ids.is_empty()
        || !rec.quarantined_dependent_ids.is_empty()
        || rec.has_extended_binding();
    if requires_complete_digests && !removed.is_empty() && rec.excised_patch_digests.is_empty() {
        return Err(format!(
            "ExcisionSyncRecord epoch {} is missing required excised_patch_digests for removed patch IDs",
            rec.epoch
        ));
    }
    if requires_complete_digests || !rec.excised_patch_digests.is_empty() {
        let digest_keys: BTreeSet<String> = rec.excised_patch_digests.keys().cloned().collect();
        if digest_keys != removed {
            return Err(format!(
                "ExcisionSyncRecord epoch {} excised_patch_digests keys do not match removed patch IDs",
                rec.epoch
            ));
        }
        for (pid, expected_digest) in &rec.excised_patch_digests {
            let patch = patch_map.get(pid.as_str()).ok_or_else(|| {
                format!(
                    "ExcisionSyncRecord epoch {} excised_patch_digests references unknown patch '{pid}'",
                    rec.epoch
                )
            })?;
            let actual = ket_crypto::patch_digest_sha512(patch)?;
            if actual != *expected_digest {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} patch digest mismatch for '{pid}'",
                    rec.epoch
                ));
            }
        }
    }
    Ok(removed)
}

/// Verify a sequence of signed [`ExcisionSyncRecord`]s against `genesis_graph` and `audit_entries`.
///
/// Checks monotonic epochs, separation of duties, caller-verified `can_excise_actors` authority,
/// ML-DSA-87 signatures, audit tip hashes, and deterministic causal taint partitions, returning
/// the cumulative set of validly excised/quarantined patch IDs or failing closed on any mismatch.
pub fn verify_excision_sync_records<F>(
    genesis_graph: &SemanticGraph,
    audit_entries: &[LogEntry],
    expected_epoch: u64,
    records: &[ExcisionSyncRecord],
    keys: &KeyRegistry,
    is_authorized_exciser: F,
) -> Result<BTreeSet<String>>
where
    F: Fn(&str) -> bool,
{
    if records.is_empty() {
        if expected_epoch != 0 {
            return Err(
                "Invalid excision_epoch: non-zero epoch without signed excision records".into(),
            );
        }
        return Ok(BTreeSet::new());
    }
    if expected_epoch != records.len() as u64 {
        return Err(format!(
            "Invalid excision_epoch {expected_epoch}: expected {} matching signed excision record(s)",
            records.len()
        ));
    }
    let expected_ws_id = format!("ket-ws-v1:{}", genesis_graph.merkle_root_hex());
    let mut all_excised = BTreeSet::new();
    for (idx, rec) in records.iter().enumerate() {
        let expected_rec_epoch = (idx + 1) as u64;
        if rec.epoch != expected_rec_epoch {
            return Err(format!(
                "Non-monotonic ExcisionSyncRecord epoch {} at index {idx} (expected {expected_rec_epoch})",
                rec.epoch
            ));
        }
        if rec.workspace_id != expected_ws_id {
            return Err(format!(
                "ExcisionSyncRecord epoch {} workspaceId mismatch",
                rec.epoch
            ));
        }
        if rec.excised_actor.trim().is_empty() || rec.signer_id.trim().is_empty() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} missing signer_id or excised_actor",
                rec.epoch
            ));
        }
        if rec.signer_id == rec.excised_actor {
            return Err(format!(
                "ExcisionSyncRecord epoch {} violates separation of duties (signer == excised_actor)",
                rec.epoch
            ));
        }
        if !is_authorized_exciser(&rec.signer_id) {
            return Err(format!(
                "ExcisionSyncRecord epoch {} signer '{}' is not authorized to excise actors",
                rec.epoch, rec.signer_id
            ));
        }
        let signer_kp = keys.get(&rec.signer_id).ok_or_else(|| {
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' is not in trusted key registry",
                rec.epoch, rec.signer_id
            )
        })?;
        if let Some(excised_kp) = keys.get(&rec.excised_actor) {
            if excised_kp.public_key_b64 == signer_kp.public_key_b64 {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} violates separation of duties (key alias)",
                    rec.epoch
                ));
            }
        }
        if rec.audit_entry_count > audit_entries.len() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} audit_entry_count {} exceeds audit length {}",
                rec.epoch,
                rec.audit_entry_count,
                audit_entries.len()
            ));
        }
        let expected_tip = if rec.audit_entry_count == 0 {
            PatchLogStore::genesis_hash()
        } else {
            audit_entries[rec.audit_entry_count - 1].entry_hash.clone()
        };
        if rec.audit_tip_hash != expected_tip {
            return Err(format!(
                "ExcisionSyncRecord epoch {} audit_tip_hash does not match audit chain",
                rec.epoch
            ));
        }
        if !rec.selected_change_set_ids.is_empty() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} selects change-set IDs in a v1-only audit log",
                rec.epoch
            ));
        }
        let target = rec.canonical_rpc_target();
        let payload = canonical_rpc_action_payload(
            "ket_excise_actor",
            &rec.workspace_id,
            &rec.pre_excision_frontier,
            &rec.signer_id,
            &target,
            &rec.nonce,
            rec.timestamp,
        )?;
        if !signer_kp.verify_bytes(&payload, &rec.signature) {
            return Err(format!(
                "Invalid ML-DSA-87 signature on ExcisionSyncRecord epoch {} by '{}'",
                rec.epoch, rec.signer_id
            ));
        }
        let prefix_entries = &audit_entries[..rec.audit_entry_count];
        let patch_refs: Vec<&CausalPatch> = prefix_entries.iter().map(|e| &e.patch).collect();
        let expected_excised: BTreeSet<String> = if rec.is_selected_scope() {
            if rec.reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} selected excision requires a non-empty reason",
                    rec.epoch
                ));
            }
            let known_ids: BTreeSet<&str> = patch_refs.iter().map(|p| p.id.as_str()).collect();
            let mut seeds = rec.selected_patch_ids.clone();
            seeds.extend(rec.additional_excised_patch_ids.iter().cloned());
            if seeds.is_empty() {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} selected excision has empty seed set",
                    rec.epoch
                ));
            }
            for sid in &seeds {
                if !known_ids.contains(sid.as_str()) {
                    return Err(format!(
                        "ExcisionSyncRecord epoch {} references unknown selected patch '{sid}'",
                        rec.epoch
                    ));
                }
            }
            verify_excision_separation_for_seeds(
                rec.epoch,
                &rec.signer_id,
                signer_kp,
                &patch_refs,
                &seeds,
                keys,
            )?;
            let part = ket_crypto::partition_selected(genesis_graph, &patch_refs, &seeds);
            part.malicious.into_iter().chain(part.tainted).collect()
        } else {
            let mut part = ket_crypto::partition_goal_entries(
                genesis_graph,
                prefix_entries,
                &rec.excised_actor,
                rec.goal_id.as_deref(),
                rec.whole_goals,
            );
            if !rec.additional_excised_patch_ids.is_empty() {
                let mut seeds: BTreeSet<String> = part.malicious.into_iter().collect();
                seeds.extend(rec.additional_excised_patch_ids.iter().cloned());
                verify_excision_separation_for_seeds(
                    rec.epoch,
                    &rec.signer_id,
                    signer_kp,
                    &patch_refs,
                    &rec.additional_excised_patch_ids,
                    keys,
                )?;
                part = ket_crypto::partition_selected(genesis_graph, &patch_refs, &seeds);
            }
            part.malicious.into_iter().chain(part.tainted).collect()
        };
        let det_eligible = if rec.quarantined_dependent_ids.is_empty() {
            BTreeSet::new()
        } else {
            crate::workspace::excision::compute_deterministic_quarantine_eligible_v1(
                genesis_graph,
                &patch_refs,
                &all_excised,
                &expected_excised,
            )
        };
        let removed = verify_excision_digests_and_quarantine(
            rec,
            genesis_graph,
            &patch_refs,
            &expected_excised,
            &det_eligible,
        )?;
        all_excised.extend(removed);
    }
    Ok(all_excised)
}

/// Verify signed [`ExcisionSyncRecord`]s over a mixed v1/v2 [`AuditLogEntry`] sequence.
///
/// Propagates taint strictly along per-patch causal `Depends` edges (never through shared
/// `changeSetId` or member slot index order) and enforces separation of duties by both actor ID
/// and ML-DSA-87 public key.
pub fn verify_excision_sync_records_mixed<F>(
    genesis_graph: &SemanticGraph,
    audit_entries: &[AuditLogEntry],
    expected_epoch: u64,
    records: &[ExcisionSyncRecord],
    keys: &KeyRegistry,
    is_authorized_exciser: F,
) -> Result<BTreeSet<String>>
where
    F: Fn(&str) -> bool,
{
    if records.is_empty() {
        if expected_epoch != 0 {
            return Err(
                "Invalid excision_epoch: non-zero epoch without signed excision records".into(),
            );
        }
        return Ok(BTreeSet::new());
    }
    if expected_epoch != records.len() as u64 {
        return Err(format!(
            "Invalid excision_epoch {expected_epoch}: expected {} matching signed excision record(s)",
            records.len()
        ));
    }
    let expected_ws_id = format!("ket-ws-v1:{}", genesis_graph.merkle_root_hex());
    let mut all_excised = BTreeSet::new();
    for (idx, rec) in records.iter().enumerate() {
        let expected_rec_epoch = (idx + 1) as u64;
        if rec.epoch != expected_rec_epoch {
            return Err(format!(
                "Non-monotonic ExcisionSyncRecord epoch {} at index {idx} (expected {expected_rec_epoch})",
                rec.epoch
            ));
        }
        if rec.workspace_id != expected_ws_id {
            return Err(format!(
                "ExcisionSyncRecord epoch {} workspaceId mismatch",
                rec.epoch
            ));
        }
        if rec.excised_actor.trim().is_empty() || rec.signer_id.trim().is_empty() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} missing signer_id or excised_actor",
                rec.epoch
            ));
        }
        if rec.signer_id == rec.excised_actor {
            return Err(format!(
                "ExcisionSyncRecord epoch {} violates separation of duties (signer == excised_actor)",
                rec.epoch
            ));
        }
        if !is_authorized_exciser(&rec.signer_id) {
            return Err(format!(
                "ExcisionSyncRecord epoch {} signer '{}' is not authorized to excise actors",
                rec.epoch, rec.signer_id
            ));
        }
        let signer_kp = keys.get(&rec.signer_id).ok_or_else(|| {
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' is not in trusted key registry",
                rec.epoch, rec.signer_id
            )
        })?;
        if let Some(excised_kp) = keys.get(&rec.excised_actor) {
            if excised_kp.public_key_b64 == signer_kp.public_key_b64 {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} violates separation of duties (key alias)",
                    rec.epoch
                ));
            }
        }
        if rec.audit_entry_count > audit_entries.len() {
            return Err(format!(
                "ExcisionSyncRecord epoch {} audit_entry_count {} exceeds audit length {}",
                rec.epoch,
                rec.audit_entry_count,
                audit_entries.len()
            ));
        }
        let expected_tip = if rec.audit_entry_count == 0 {
            PatchLogStore::genesis_hash()
        } else {
            audit_entries[rec.audit_entry_count - 1]
                .entry_hash()
                .to_string()
        };
        if rec.audit_tip_hash != expected_tip {
            return Err(format!(
                "ExcisionSyncRecord epoch {} audit_tip_hash does not match audit chain",
                rec.epoch
            ));
        }
        let target = rec.canonical_rpc_target();
        let payload = canonical_rpc_action_payload(
            "ket_excise_actor",
            &rec.workspace_id,
            &rec.pre_excision_frontier,
            &rec.signer_id,
            &target,
            &rec.nonce,
            rec.timestamp,
        )?;
        if !signer_kp.verify_bytes(&payload, &rec.signature) {
            return Err(format!(
                "Invalid ML-DSA-87 signature on ExcisionSyncRecord epoch {} by '{}'",
                rec.epoch, rec.signer_id
            ));
        }
        let prefix = &audit_entries[..rec.audit_entry_count];
        let patches: Vec<CausalPatch> = prefix.iter().flat_map(AuditLogEntry::causal_patches).collect();
        let patch_refs: Vec<&CausalPatch> = patches.iter().collect();
        let expected_excised: BTreeSet<String> = if rec.is_selected_scope() {
            if rec.reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} selected excision requires a non-empty reason",
                    rec.epoch
                ));
            }
            let known_ids: BTreeSet<&str> = patch_refs.iter().map(|p| p.id.as_str()).collect();
            let mut cs_members: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            for entry in prefix {
                if let Some(cs_id) = entry.change_set_id() {
                    cs_members.insert(cs_id, entry.patch_ids());
                }
            }
            let mut seeds = rec.selected_patch_ids.clone();
            for cs_id in &rec.selected_change_set_ids {
                let members = cs_members.get(cs_id.as_str()).ok_or_else(|| {
                    format!(
                        "ExcisionSyncRecord epoch {} references unknown changeSetId '{cs_id}'",
                        rec.epoch
                    )
                })?;
                seeds.extend(members.iter().cloned());
            }
            seeds.extend(rec.additional_excised_patch_ids.iter().cloned());
            if seeds.is_empty() {
                return Err(format!(
                    "ExcisionSyncRecord epoch {} selected excision has empty seed set",
                    rec.epoch
                ));
            }
            for sid in &seeds {
                if !known_ids.contains(sid.as_str()) {
                    return Err(format!(
                        "ExcisionSyncRecord epoch {} references unknown selected patch '{sid}'",
                        rec.epoch
                    ));
                }
            }
            verify_excision_separation_for_seeds(
                rec.epoch,
                &rec.signer_id,
                signer_kp,
                &patch_refs,
                &seeds,
                keys,
            )?;
            let part = ket_crypto::partition_selected(genesis_graph, &patch_refs, &seeds);
            part.malicious.into_iter().chain(part.tainted).collect()
        } else {
            let mut part = ket_crypto::partition_goal_patches(
                genesis_graph,
                &patches,
                &rec.excised_actor,
                rec.goal_id.as_deref(),
                rec.whole_goals,
            );
            if !rec.additional_excised_patch_ids.is_empty() {
                let mut seeds: BTreeSet<String> = part.malicious.into_iter().collect();
                seeds.extend(rec.additional_excised_patch_ids.iter().cloned());
                verify_excision_separation_for_seeds(
                    rec.epoch,
                    &rec.signer_id,
                    signer_kp,
                    &patch_refs,
                    &rec.additional_excised_patch_ids,
                    keys,
                )?;
                part = ket_crypto::partition_selected(genesis_graph, &patch_refs, &seeds);
            }
            part.malicious.into_iter().chain(part.tainted).collect()
        };
        let det_eligible = if rec.quarantined_dependent_ids.is_empty() {
            BTreeSet::new()
        } else {
            crate::workspace::excision::compute_deterministic_quarantine_eligible_mixed(
                genesis_graph,
                prefix,
                &all_excised,
                &expected_excised,
            )
        };
        let removed = verify_excision_digests_and_quarantine(
            rec,
            genesis_graph,
            &patch_refs,
            &expected_excised,
            &det_eligible,
        )?;
        all_excised.extend(removed);
    }
    Ok(all_excised)
}

fn ensure_settled_for_sync(ws: &KetWorkspaceServer) -> Result<()> {
    if !ws.repo.pending_patches.is_empty() {
        return Err("native sync requires a settled history with no pending patches".into());
    }
    if !ws.excised_patch_ids.is_empty() {
        let covered: BTreeSet<String> = ws
            .excision_records
            .iter()
            .flat_map(ExcisionSyncRecord::all_removed_patch_ids)
            .collect();
        let uncovered: Vec<&str> = ws
            .excised_patch_ids
            .iter()
            .map(String::as_str)
            .filter(|pid| !covered.contains(*pid))
            .collect();
        if !uncovered.is_empty() {
            return Err(format!(
                "native sync requires signed excision records for all excised patches (uncovered: {})",
                uncovered.join(", ")
            ));
        }
    }
    let tentative: Vec<&str> = ws
        .finality
        .records
        .iter()
        .filter(|(_, record)| record.state == FinalityState::Tentative)
        .map(|(id, _)| id.as_str())
        .collect();
    if !tentative.is_empty() {
        return Err(format!(
            "native sync requires a settled history: unsettled tentative patch(es) awaiting Loop-2 probes: {}",
            tentative.join(", ")
        ));
    }
    Ok(())
}

fn ready(ws: &KetWorkspaceServer) -> Result<()> {
    ensure_settled_for_sync(ws)?;
    if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
        let entries = ws.audit_entries()?;
        let expected_repo = ws.repository_binding().map_err(err)?;
        let report = verify_mixed_audit_log_integrity(
            &entries,
            Some(&expected_repo),
            Some(&ws.keys),
            Some(&ws.access.issued_certs),
            ws.format_activation.as_ref(),
        );
        if !report.ok {
            return Err(report.errors.join("\n"));
        }
    } else {
        let report = ws.log.verify_integrity(Some(&ws.keys));
        if !report.ok {
            return Err(report.errors.join("\n"));
        }
    }
    Ok(())
}

/// Validate the push identity before contacting a remote for its existing history.
fn authorized_push_signer(
    ws: &KetWorkspaceServer,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
) -> Result<ActiveRemoteSigner> {
    ensure_settled_for_sync(ws)?;
    let (signer, cert_val) = match signing_mode {
        SyncSigningMode::Local => {
            if let Some(cert) = auth.and_then(|a| a.cert.as_ref()) {
                let key = if let Some(cert_key) = auth.and_then(|a| a.cert_key.as_ref()) {
                    cert_key.clone()
                } else {
                    ws.local_signer()?
                };
                (
                    ActiveRemoteSigner::Local(key),
                    serde_json::to_value(cert).map_err(err)?,
                )
            } else {
                (
                    ActiveRemoteSigner::Local(ws.local_signer()?),
                    serde_json::Value::Null,
                )
            }
        }
        SyncSigningMode::ExternalOnly(ext) => {
            let ext_signer = ext.as_ref().ok_or_else(|| {
                "Client-side signing key is required for remote sync push".to_string()
            })?;
            let cert_val = if let Some(cert) = auth.and_then(|a| a.cert.as_ref()) {
                if ext_signer.public_key().public_key_b64 != cert.subject_public_key_b64 {
                    return Err(
                        "Signing key public key does not match X-Ket-Cert subjectPublicKeyB64"
                            .into(),
                    );
                }
                serde_json::to_value(cert).map_err(err)?
            } else {
                serde_json::Value::Null
            };
            (ActiveRemoteSigner::External(Arc::clone(ext_signer)), cert_val)
        }
    };
    let (kp, eff) = ws
        .resolve_actor_authority(signer.actor_id(), &cert_val)
        .map_err(|(reason, _)| {
            format!(
                "Actor '{}' is not authorized for remote sync ({reason})",
                signer.actor_id()
            )
        })?;
    if kp.public_key_b64 != signer.public_key_b64() {
        return Err(format!(
            "Signing key mismatch for remote sync actor '{}'",
            signer.actor_id()
        ));
    }
    if !eff.policy.can_sync_remote {
        return Err(format!(
            "Actor '{}' lacks remote sync capability (canSyncRemote)",
            signer.actor_id()
        ));
    }
    Ok(signer)
}

fn build_push_bundle_unsigned(
    ws: &KetWorkspaceServer,
    auth: Option<&RemoteAuth>,
    signer: &ActiveRemoteSigner,
    previous_certs: &[ShortLivedCert],
) -> Result<(
    FrontierCheckpoint,
    FrontierCheckpoint,
    SyncInventory,
    String,
)> {
    ws.publish_locked()?;
    let initial = ws
        .object_store
        .load_named_checkpoint("genesis")?
        .ok_or("missing genesis")?;
    let mut checkpoint = ws
        .object_store
        .load_latest_checkpoint()?
        .ok_or("missing checkpoint")?;
    checkpoint.base_checkpoint = None;
    checkpoint.delta_packs.clear();
    checkpoint.removed_node_ids.clear();
    let is_v2 = ws.has_v2_audit_entries() || ws.format_activation.is_some();
    let mixed_entries = if is_v2 {
        Some(ws.audit_entries()?)
    } else {
        None
    };
    let audit: Vec<String> = if let Some(ref entries) = mixed_entries {
        entries
            .iter()
            .map(audit_entry_digest)
            .collect::<Result<_>>()?
    } else {
        ws.log
            .entries
            .iter()
            .map(|entry| encode(entry).map(|data| digest(&data)))
            .collect::<Result<_>>()?
    };
    let mut certs_by_id: BTreeMap<String, ShortLivedCert> = previous_certs
        .iter()
        .filter(|cert| {
            cert.actor_id != signer.actor_id()
                && ws
                    .keys
                    .get(&cert.actor_id)
                    .is_some_and(|key| key.public_key_b64 == cert.subject_public_key_b64)
        })
        .map(|cert| (cert.cert_id.clone(), cert.clone()))
        .collect();
    if let Some(a) = auth {
        if let Some(ref c) = a.cert {
            certs_by_id.insert(c.cert_id.clone(), c.clone());
        }
        for c in &a.cert_chain {
            certs_by_id.insert(c.cert_id.clone(), c.clone());
        }
    }
    let mut log_actors: BTreeSet<&str> = BTreeSet::new();
    if let Some(ref entries) = mixed_entries {
        for entry in entries {
            match entry {
                AuditLogEntry::V1(e) => {
                    log_actors.insert(e.patch.author.as_str());
                    if let Some(cid) = e
                        .patch
                        .authorization
                        .as_ref()
                        .and_then(|a| a.cosigner_id.as_deref())
                    {
                        log_actors.insert(cid);
                    }
                }
                AuditLogEntry::V2(e) => {
                    log_actors.insert(e.envelope.header.author.as_str());
                    for cosig in &e.envelope.cosignatures {
                        log_actors.insert(cosig.payload.cosigner_id.as_str());
                    }
                }
                AuditLogEntry::V2Shredded(e) => {
                    log_actors.insert(e.envelope.header.author.as_str());
                    for cosig in &e.envelope.cosignatures {
                        log_actors.insert(cosig.payload.cosigner_id.as_str());
                    }
                }
            }
        }
    } else {
        for entry in &ws.log.entries {
            log_actors.insert(entry.patch.author.as_str());
            if let Some(cid) = entry
                .patch
                .authorization
                .as_ref()
                .and_then(|a| a.cosigner_id.as_deref())
            {
                log_actors.insert(cid);
            }
        }
    }
    if let Some(ref act) = ws.format_activation {
        log_actors.insert(act.payload.authorized_by.as_str());
    }
    for rec in &ws.excision_records {
        log_actors.insert(rec.signer_id.as_str());
    }
    log_actors.extend(
        ws.goals
            .values()
            .filter_map(crate::workspace::GoalRecord::completion_actor),
    );
    let mut cited_cert_ids: BTreeSet<&str> = BTreeSet::new();
    if let Some(ref entries) = mixed_entries {
        for entry in entries {
            if let Some(env) = entry.envelope() {
                if let Some(cid) = env.header.authorization_context.cert_id.as_deref() {
                    cited_cert_ids.insert(cid);
                }
                for cosig in &env.cosignatures {
                    if let Some(cid) = cosig.payload.cosigner_cert_id.as_deref() {
                        cited_cert_ids.insert(cid);
                    }
                }
            }
        }
    }
    for actor in log_actors {
        if let Some(cert_id) = ws.access.active_certs.get(actor) {
            cited_cert_ids.insert(cert_id.as_str());
        }
    }
    for cert_id in cited_cert_ids {
        let mut cursor = Some(cert_id);
        while let Some(cid) = cursor {
            if certs_by_id.contains_key(cid) {
                break;
            }
            if let Some(cert) = ws.access.issued_certs.get(cid) {
                let parent = cert.issuer_cert_id.as_deref();
                certs_by_id.insert(cert.cert_id.clone(), cert.clone());
                cursor = parent;
            } else {
                break;
            }
        }
    }
    let excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
    let track_heads: BTreeMap<String, Vec<String>> = ws
        .tracks
        .tracks
        .iter()
        .map(|(name, state)| (name.clone(), state.patch_ids.clone()))
        .collect();
    let contract = crate::plugins::Contract::read(&ws.repo.graph)?;
    let mut public_keys: BTreeMap<String, String> = ws
        .keys
        .keys
        .iter()
        .map(|(id, k)| (id.clone(), k.public_key_b64.clone()))
        .collect();
    public_keys
        .entry(signer.actor_id().to_owned())
        .or_insert_with(|| signer.public_key_b64().to_owned());
    let inventory = SyncInventory {
        goals: ws.goals.clone(),
        releases: ws.releases.clone(),
        version: if is_v2 { 2 } else { 1 },
        genesis: digest(&encode(&initial)?),
        latest: digest(&encode(&checkpoint)?),
        audit,
        frontier_tips: ws.repo.frontier_tips.clone(),
        public_keys,
        certs: certs_by_id.into_values().collect(),
        excision_epoch,
        excision_records: ws.excision_records.clone(),
        tracks: Some(ws.effective_tracks_config()),
        track_heads,
        opaque_path_hashes: ws
            .superposition_policy
            .opaque_paths
            .iter()
            .chain(contract.iter().flat_map(|c| &c.opaque))
            .map(|path| ket_lang::sha512_hex(path.as_bytes()))
            .collect(),
        required_plugins: ws
            .external_plugins
            .iter()
            .filter(|_| contract.is_none())
            .map(|pin| (pin.id.clone(), pin.expected_sha512.clone()))
            .collect(),
        format_activation: ws.format_activation.clone(),
    };
    let manifest = digest(&encode(&inventory)?);
    Ok((initial, checkpoint, inventory, manifest))
}

fn upload_audit_entries(
    store: &impl RemoteStore,
    entries: &[AuditLogEntry],
    refs: &mut Vec<BlobRef>,
    stats: &mut Transfer,
) -> Result<()> {
    for entry in entries {
        for patch in entry.causal_patches() {
            refs.extend(patch.mutates.iter().filter_map(|op| op.blob_ref().cloned()));
        }
        let raw = encode_audit_log_object(entry)?;
        store.put_bytes(&digest(&raw), "json", &raw, stats)?;
    }
    Ok(())
}

fn encode_mixed_entry_for_callback(entry: &AuditLogEntry) -> Result<String> {
    let raw = encode_audit_log_object(entry)?;
    String::from_utf8(raw).map_err(err)
}

fn encode_mixed_entries_for_callback(entries: &[AuditLogEntry]) -> Result<Vec<String>> {
    entries.iter().map(encode_mixed_entry_for_callback).collect()
}

fn sign_push_head(
    signer: &ActiveRemoteSigner,
    manifest: String,
    inventory: &SyncInventory,
    previous_remote: Option<&VerifiedRemoteSnapshot>,
    reconciled_entries: &[LogEntry],
    reconciled_mixed_entries: &[String],
    previous_remote_tip_entry: Option<&str>,
) -> Result<SyncHead> {
    let signature = signer.sign_sync_head(
        &manifest,
        inventory,
        previous_remote,
        reconciled_entries,
        reconciled_mixed_entries,
        previous_remote_tip_entry,
    )?;
    Ok(SyncHead {
        manifest,
        signer: signer.actor_id().to_owned(),
        signature,
    })
}

/// Publish missing blobs and audit segments to a local filesystem Ket remote,
/// then atomically replace the signed head.
pub fn push(ws: &KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    push_with_lock_ttl(ws, remote, DEFAULT_REMOTE_LOCK_LEASE_TTL_SECS)
}

/// Variant of [`push`] with an explicit filesystem remote `LOCK` lease TTL (in seconds).
pub fn push_with_lock_ttl(
    ws: &KetWorkspaceServer,
    remote: &Path,
    lock_lease_ttl_secs: u64,
) -> Result<Transfer> {
    push_with_lock_ttl_and_signing_mode(
        ws,
        remote,
        lock_lease_ttl_secs,
        &SyncSigningMode::Local,
        false,
    )
}

fn push_with_lock_ttl_and_signing_mode(
    ws: &KetWorkspaceServer,
    remote: &Path,
    lock_lease_ttl_secs: u64,
    signing_mode: &SyncSigningMode,
    reconciled_in_sync: bool,
) -> Result<Transfer> {
    let (signer, initial, checkpoint, inventory, manifest, entries, frontier) = {
        let _lock = ws.lock_snapshot()?;
        ready(ws)?;
        let signer = authorized_push_signer(ws, None, signing_mode)?;
        let excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
        if !ws.excision_records.is_empty() || excision_epoch > 0 {
            let verified_excised = if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
                let entries = ws.audit_entries()?;
                verify_excision_sync_records_mixed(
                    &ws.genesis_graph,
                    &entries,
                    excision_epoch,
                    &ws.excision_records,
                    &ws.keys,
                    |signer_id| {
                        !ws.access.revoked_actors.contains_key(signer_id)
                            && ws
                                .policies
                                .get(signer_id)
                                .is_some_and(|p| p.can_excise_actors)
                    },
                )?
            } else {
                let entries = ws.log.entries.try_as_slice()?;
                verify_excision_sync_records(
                    &ws.genesis_graph,
                    entries,
                    excision_epoch,
                    &ws.excision_records,
                    &ws.keys,
                    |signer_id| {
                        !ws.access.revoked_actors.contains_key(signer_id)
                            && ws
                                .policies
                                .get(signer_id)
                                .is_some_and(|p| p.can_excise_actors)
                    },
                )?
            };
            if verified_excised != ws.excised_patch_ids {
                return Err("Signed excision records do not match workspace excised patch set".into());
            }
        }
        let (initial, checkpoint, inventory, manifest) =
            build_push_bundle_unsigned(ws, None, &signer, &[])?;
        let entries = ws.audit_entries()?;
        let frontier = ws.repo.frontier_id();
        (signer, initial, checkpoint, inventory, manifest, entries, frontier)
    };
    let _writer = FsRemoteLock::acquire(remote, lock_lease_ttl_secs)?;
    let store = FsStore(remote);
    let path = remote.join("HEAD");
    let previous_remote = if path.try_exists().map_err(err)? {
        let (prev_head, prev_inv, _, _) = store.read_head_with_raw(ws)?;
        Some(VerifiedRemoteSnapshot {
            head: prev_head,
            inventory: prev_inv,
            crl: None,
        })
    } else {
        None
    };
    let (reconciled_entries, reconciled_mixed_entries, previous_remote_tip_entry) =
        if reconciled_in_sync {
            if let Some(prev) = previous_remote
                .as_ref()
                .filter(|prev| inventory.audit.starts_with(&prev.inventory.audit))
            {
                if inventory.version == 2 {
                    let prev_len = prev.inventory.audit.len();
                    let mixed = encode_mixed_entries_for_callback(&entries[prev_len..])?;
                    let prior_tip = if !mixed.is_empty() && prev_len > 0 {
                        Some(encode_mixed_entry_for_callback(&entries[prev_len - 1])?)
                    } else {
                        None
                    };
                    (Vec::new(), mixed, prior_tip)
                } else {
                    let v1: Vec<LogEntry> = entries
                        .iter()
                        .skip(prev.inventory.audit.len())
                        .filter_map(|entry| match entry {
                            AuditLogEntry::V1(e) => Some(e.clone()),
                            _ => None,
                        })
                        .collect();
                    (v1, Vec::new(), None)
                }
            } else {
                (Vec::new(), Vec::new(), None)
            }
        } else {
            (Vec::new(), Vec::new(), None)
        };
    let head = sign_push_head(
        &signer,
        manifest,
        &inventory,
        previous_remote.as_ref(),
        &reconciled_entries,
        &reconciled_mixed_entries,
        previous_remote_tip_entry.as_deref(),
    )?;
    let mut stats = Transfer {
        frontier,
        ..Transfer::default()
    };
    let unchanged = if let Some(prev) = previous_remote.map(|r| r.inventory) {
        verify_format_activation_ratchet(
            Some(prev.version),
            prev.format_activation.as_ref(),
            inventory.version,
            inventory.format_activation.as_ref(),
        )?;
        crate::releases::ensure_extension(&prev.releases, &inventory.releases)?;
        let authorized_excision_advance = inventory.excision_epoch > prev.excision_epoch
            && inventory
                .excision_records
                .starts_with(&prev.excision_records);
        if prev
            .goals
            .iter()
            .any(|(id, g)| inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)))
            || prev.genesis != inventory.genesis
            || !inventory.audit.starts_with(&prev.audit)
            || inventory.excision_epoch < prev.excision_epoch
            || !inventory
                .excision_records
                .starts_with(&prev.excision_records)
            || (inventory.audit == prev.audit
                && prev.latest != inventory.latest
                && !authorized_excision_advance)
        {
            return Err("native push would rewrite remote history".into());
        }
        stats.new_entries = inventory.audit.len() - prev.audit.len();
        prev == inventory
    } else {
        stats.new_entries = inventory.audit.len();
        false
    };
    store.upload_checkpoint(ws, &initial, &mut stats)?;
    store.upload_checkpoint(ws, &checkpoint, &mut stats)?;
    let mut entry_blob_refs = Vec::new();
    upload_audit_entries(&store, &entries, &mut entry_blob_refs, &mut stats)?;
    store.upload_blob_refs(ws, &entry_blob_refs, &mut stats)?;
    store.put_json(&inventory, &mut stats)?;
    if unchanged {
        return Ok(stats);
    }
    write_atomic(&path, &encode(&head)?)?;
    Ok(stats)
}

fn resolve_auth_with_workspace(
    ws: &KetWorkspaceServer,
    auth: Option<&RemoteAuth>,
) -> Option<RemoteAuth> {
    let mut resolved = auth?.clone();
    if let Some(ref cert) = resolved.cert {
        if resolved.cert_key.is_none() {
            if let Ok(local) = ws.local_signer() {
                if local.public_key_b64 == cert.subject_public_key_b64 {
                    resolved.cert_key = Some(local);
                }
            }
        }
    }
    Some(resolved)
}

/// Publish missing blobs and audit segments to a hosted HTTP(S) `ket-server` repository.
pub fn push_url(
    ws: &KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
) -> Result<Transfer> {
    push_url_with_timeouts(
        ws,
        remote_url,
        auth,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )
}

/// Publish missing blobs and audit segments to a hosted HTTP(S) `ket-server` repository
/// using explicit connect and request timeouts.
pub fn push_url_with_timeouts(
    ws: &KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Transfer> {
    push_url_with_timeouts_and_signing_mode(
        ws,
        remote_url,
        auth,
        &SyncSigningMode::Local,
        false,
        connect_timeout,
        request_timeout,
    )
}

fn push_url_with_timeouts_and_signing_mode(
    ws: &KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
    reconciled_in_sync: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Transfer> {
    if !is_http_remote(remote_url) {
        return Err(format!(
            "Expected http:// or https:// remote URL, got '{remote_url}'"
        ));
    }
    let allow_insecure_http = allow_insecure_http_from_env();
    validate_remote_http_url(remote_url, allow_insecure_http)?;
    let resolved_auth = {
        let _lock = ws.lock_snapshot()?;
        ready(ws)?;
        let auth = if signing_mode.is_external_only() {
            auth.cloned()
        } else {
            resolve_auth_with_workspace(ws, auth)
        };
        authorized_push_signer(ws, auth.as_ref(), signing_mode)?;
        auth
    };
    let store = HttpStore::new_with_timeouts_and_signer(
        remote_url,
        resolved_auth.as_ref(),
        signing_mode,
        allow_insecure_http,
        connect_timeout,
        request_timeout,
    )?;
    let refs = store.fetch_refs()?;
    let (
        signer,
        previous_remote,
        initial,
        checkpoint,
        inventory,
        manifest,
        reconciled_entries,
        reconciled_mixed_entries,
        previous_remote_tip_entry,
        entries_to_upload,
        mut stats,
        unchanged,
    ) = {
        let _lock = ws.lock_snapshot()?;
        ready(ws)?;
        let signer = authorized_push_signer(ws, resolved_auth.as_ref(), signing_mode)?;
        let previous_remote = refs
            .head
            .zip(refs.inventory)
            .map(|(head, inventory)| {
                verify_head_and_inventory(ws, &head, &inventory, refs.crl.as_ref()).map(
                    |(verified, _, _)| VerifiedRemoteSnapshot {
                        head,
                        inventory: verified,
                        crl: refs.crl.clone(),
                    },
                )
            })
            .transpose()?;
        let previous_certs = previous_remote
            .as_ref()
            .map_or(&[][..], |r| r.inventory.certs.as_slice());
        let (initial, checkpoint, inventory, manifest) =
            build_push_bundle_unsigned(ws, resolved_auth.as_ref(), &signer, previous_certs)?;
        let mut stats = Transfer {
            frontier: ws.repo.frontier_id(),
            ..Transfer::default()
        };
        let (existing_audit_len, unchanged) = if let Some(ref prev_snap) = previous_remote {
            let prev = &prev_snap.inventory;
            verify_format_activation_ratchet(
                Some(prev.version),
                prev.format_activation.as_ref(),
                inventory.version,
                inventory.format_activation.as_ref(),
            )?;
            crate::releases::ensure_extension(&prev.releases, &inventory.releases)?;
            let authorized_excision_advance = inventory.excision_epoch > prev.excision_epoch
                && inventory
                    .excision_records
                    .starts_with(&prev.excision_records);
            if prev
                .goals
                .iter()
                .any(|(id, g)| inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)))
                || prev.genesis != inventory.genesis
                || !inventory.audit.starts_with(&prev.audit)
                || inventory.excision_epoch < prev.excision_epoch
                || !inventory
                    .excision_records
                    .starts_with(&prev.excision_records)
                || (inventory.audit == prev.audit
                    && prev.latest != inventory.latest
                    && !authorized_excision_advance)
            {
                return Err("native push would rewrite remote history".into());
            }
            stats.new_entries = inventory.audit.len() - prev.audit.len();
            if *prev == inventory {
                (prev.audit.len(), true)
            } else {
                (prev.audit.len(), false)
            }
        } else {
            stats.new_entries = inventory.audit.len();
            (0, false)
        };
        let (reconciled_entries, reconciled_mixed_entries, previous_remote_tip_entry) =
            if reconciled_in_sync {
                if let Some(prev) = previous_remote
                    .as_ref()
                    .filter(|prev| inventory.audit.starts_with(&prev.inventory.audit))
                {
                    if inventory.version == 2 {
                        let all_mixed = ws.audit_entries()?;
                        let prev_len = prev.inventory.audit.len();
                        let mixed = encode_mixed_entries_for_callback(&all_mixed[prev_len..])?;
                        let prior_tip = if !mixed.is_empty() && prev_len > 0 {
                            Some(encode_mixed_entry_for_callback(&all_mixed[prev_len - 1])?)
                        } else {
                            None
                        };
                        (Vec::new(), mixed, prior_tip)
                    } else {
                        let v1: Vec<LogEntry> = ws
                            .log
                            .entries
                            .iter()
                            .skip(prev.inventory.audit.len())
                            .cloned()
                            .collect();
                        (v1, Vec::new(), None)
                    }
                } else {
                    (Vec::new(), Vec::new(), None)
                }
            } else {
                (Vec::new(), Vec::new(), None)
            };
        let entries_to_upload = if unchanged {
            Vec::new()
        } else if inventory.version == 2 {
            ws.audit_entries()?.into_iter().skip(existing_audit_len).collect()
        } else {
            ws.log.entries.iter().skip(existing_audit_len).cloned().map(AuditLogEntry::V1).collect()
        };
        (
            signer,
            previous_remote,
            initial,
            checkpoint,
            inventory,
            manifest,
            reconciled_entries,
            reconciled_mixed_entries,
            previous_remote_tip_entry,
            entries_to_upload,
            stats,
            unchanged,
        )
    };
    if unchanged {
        return Ok(stats);
    }
    let head = sign_push_head(
        &signer,
        manifest,
        &inventory,
        previous_remote.as_ref(),
        &reconciled_entries,
        &reconciled_mixed_entries,
        previous_remote_tip_entry.as_deref(),
    )?;

    store.upload_checkpoint(ws, &initial, &mut stats)?;
    store.upload_checkpoint(ws, &checkpoint, &mut stats)?;
    let mut entry_blob_refs = Vec::new();
    upload_audit_entries(&store, &entries_to_upload, &mut entry_blob_refs, &mut stats)?;
    store.upload_blob_refs(ws, &entry_blob_refs, &mut stats)?;
    store.put_json(&inventory, &mut stats)?;
    let actor_certs = inventory.certs.clone();
    let push_resp = store.commit_push(&SyncPushRequest {
        head,
        inventory,
        signer_cert: resolved_auth.as_ref().and_then(|a| a.cert.clone()),
        signer_cert_chain: resolved_auth
            .as_ref()
            .map_or_else(Vec::new, |a| a.cert_chain.clone()),
        actor_certs,
    })?;
    if !push_resp.ok {
        return Err("remote server rejected push".into());
    }
    Ok(stats)
}

/// Push to either a local filesystem Ket remote or an HTTP(S) `ket-server` URL.
pub fn push_target(
    ws: &KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
) -> Result<Transfer> {
    if is_http_remote(remote) {
        push_url(ws, remote, auth)
    } else {
        push(ws, Path::new(remote))
    }
}

/// Pull verified updates from a local filesystem remote.
///
/// Bootstraps an empty store, fast-forwards a verified prefix, or algebraically reconciles
/// diverged legacy v1 local patches. Diverged mixed v1/v2 histories stop safely unless
/// [`pull_with_reconcile`] is called with [`MixedReconcileMode::Explicit`].
/// No private keys, policies, webhooks, track configuration, or working files are accepted.
pub fn pull(ws: &mut KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    pull_with_reconcile(ws, remote, MixedReconcileMode::FailClosed)
}

/// Pull verified updates from a local filesystem remote with an explicit
/// [`MixedReconcileMode`] policy for diverged mixed v1/v2 histories.
pub fn pull_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote: &Path,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    pull_with_signing_mode(ws, remote, &SyncSigningMode::Local, reconcile)
}

/// Stage pull inputs in a private temporary store. The locked phase only has access to
/// this local store, so a cache miss cannot initiate network I/O under the workspace lock.
fn stage_pull(
    ws: &KetWorkspaceServer,
    source: &impl RemoteStore,
    inventory: &SyncInventory,
    common_prefix_len: usize,
) -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir_in(ws.store_root.join(".ket")).map_err(err)?;
    let staged = FsStore(dir.path());
    let fetch = |hash: &str, ext: &str| -> Result<Vec<u8>> {
        validate(hash)?;
        let bytes = source.get_bytes(hash, ext)?;
        if digest(&bytes) != hash {
            return Err(format!("corrupt remote object {hash}"));
        }
        staged.put_bytes(hash, ext, &bytes, &mut Transfer::default())?;
        Ok(bytes)
    };
    let mut refs = Vec::new();
    for hash in [&inventory.genesis, &inventory.latest] {
        let cp: FrontierCheckpoint = serde_json::from_slice(&fetch(hash, "json")?).map_err(err)?;
        for header in cp.node_headers.values() {
            let node_hash = &header.blob_hash;
            let node = if let Ok(local) = ws.object_store.get_node_blob(node_hash) {
                local
            } else {
                let node: SemanticNode =
                    serde_json::from_slice(&fetch(node_hash, "json")?).map_err(err)?;
                if let Some(address) = ket_lang::legacy_binary_asset_digest(&node) {
                    fetch(address, "bin")?;
                }
                node
            };
            if let Some(br) = node.blob_ref {
                refs.push((*br).clone());
            }
        }
    }
    for hash in inventory.audit.iter().skip(common_prefix_len) {
        let entry = parse_audit_log_object(&fetch(hash, "json")?)?;
        for patch in entry.causal_patches() {
            refs.extend(patch.mutates.iter().filter_map(|op| op.blob_ref().cloned()));
        }
    }
    let local = ws.object_store.chunk_store();
    let mut seen = BTreeSet::new();
    let mut stats = Transfer::default();
    for br in refs {
        br.validate()?;
        let mut next = br.chunk_manifest;
        while let Some(hash) = next {
            if !seen.insert(hash.clone()) {
                break;
            }
            let manifest = if local.has_manifest_file(&hash) {
                local.get_manifest_verified(&hash)?
            } else {
                let raw = source.get_manifest_raw(&hash)?;
                staged.put_manifest_raw(&hash, &raw, &mut stats)?;
                staged.chunk_store().get_manifest_verified(&hash)?
            };
            for ch in manifest.referenced_chunks() {
                if !local.has_chunk_file(&ch) && !staged.has_chunk(&ch)? {
                    staged.put_chunk(&ch, &source.get_chunk(&ch)?, &mut stats)?;
                }
            }
            next = manifest.recipe.parent_manifest().map(str::to_owned);
        }
    }
    Ok(dir)
}

fn pull_with_signing_mode(
    ws: &mut KetWorkspaceServer,
    remote: &Path,
    signing_mode: &SyncSigningMode,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    let remote_key = remote_anchor_key_path(remote);
    let policy = ws.commit_retry_policy();
    let max_attempts = policy.max_attempts();

    for attempt in 0..max_attempts {
        let (base_snapshot, local_audit) = {
            let _lock = ws.lock_current()?;
            ready(ws)?;
            (ws.snapshot_token(), local_audit_hashes(ws)?)
        };

        let store = FsStore(remote);
        let (head, inventory, _, _) = store.read_head_with_raw(ws)?;
        let common_prefix_len = local_audit
            .iter()
            .zip(inventory.audit.iter())
            .take_while(|(local, remote_hash)| local == remote_hash)
            .count();
        let staging = stage_pull(ws, &store, &inventory, common_prefix_len)?;
        let prefetched = FsStore(staging.path());

        let lock = ws.lock_current()?;
        if let Some(ref token) = base_snapshot {
            if !ws.matches_snapshot_token(token) {
                drop(lock);
                if attempt + 1 < max_attempts {
                    policy.sleep_backoff(attempt);
                    continue;
                }
                return Err(
                    "stale workspace: local workspace advanced during remote pull; retry ket sync"
                        .into(),
                );
            }
        }
        let (transfer, job) = ws.commit_with_decisions_locked(&lock, true, |ws| {
            ready(ws)?;
            let (verified_inv, keys, verified_certs) =
                verify_head_and_inventory(ws, &head, &inventory, None)?;
            let remote_snapshot = VerifiedRemoteSnapshot {
                head,
                inventory: verified_inv,
                crl: None,
            };
            pull_from_store_locked(
                ws,
                &prefetched,
                &remote_key,
                &remote_snapshot,
                &keys,
                &verified_certs,
                signing_mode,
                reconcile_mode,
            )
        })?;
        drop(lock);
        ws.run_decisions(job)?;
        return Ok(transfer);
    }

    Err("stale workspace: local workspace advanced during remote pull; retry ket sync".into())
}

/// Bootstrap an empty store, fast-forward a verified prefix, or algebraically reconcile
/// diverged legacy v1 local patches against a hosted HTTP(S) `ket-server`.
///
/// Diverged mixed v1/v2 histories stop safely unless [`pull_url_with_reconcile`] is called
/// with [`MixedReconcileMode::Explicit`].
pub fn pull_url(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
) -> Result<Transfer> {
    pull_url_with_reconcile(ws, remote_url, auth, MixedReconcileMode::FailClosed)
}

/// Pull from a hosted HTTP(S) `ket-server` with an explicit [`MixedReconcileMode`] policy
/// for diverged mixed v1/v2 histories.
pub fn pull_url_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    pull_url_with_timeouts_and_reconcile(
        ws,
        remote_url,
        auth,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
        reconcile,
    )
}

/// Bootstrap an empty store, fast-forward a verified prefix, or algebraically reconcile
/// diverged legacy v1 local patches against a hosted HTTP(S) `ket-server` using explicit timeouts.
pub fn pull_url_with_timeouts(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Transfer> {
    pull_url_with_timeouts_and_reconcile(
        ws,
        remote_url,
        auth,
        connect_timeout,
        request_timeout,
        MixedReconcileMode::FailClosed,
    )
}

/// Pull from a hosted HTTP(S) `ket-server` with explicit timeouts and [`MixedReconcileMode`].
pub fn pull_url_with_timeouts_and_reconcile(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    pull_url_with_timeouts_and_signing_mode(
        ws,
        remote_url,
        auth,
        &SyncSigningMode::Local,
        connect_timeout,
        request_timeout,
        reconcile,
    )
}

fn pull_url_with_timeouts_and_signing_mode(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
    connect_timeout: Duration,
    request_timeout: Duration,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    if !is_http_remote(remote_url) {
        return Err(format!(
            "Expected http:// or https:// remote URL, got '{remote_url}'"
        ));
    }
    validate_remote_http_url(remote_url, allow_insecure_http_from_env())?;
    let remote_key = remote_anchor_key_url(remote_url);
    let policy = ws.commit_retry_policy();
    let max_attempts = policy.max_attempts();

    for attempt in 0..max_attempts {
        let (base_snapshot, local_audit, resolved_auth) = {
            let _lock = ws.lock_current()?;
            ready(ws)?;
            let resolved_auth = if signing_mode.is_external_only() {
                auth.cloned()
            } else {
                resolve_auth_with_workspace(ws, auth)
            };
            (ws.snapshot_token(), local_audit_hashes(ws)?, resolved_auth)
        };

        let store = HttpStore::new_with_timeouts_and_signer(
            remote_url,
            resolved_auth.as_ref(),
            signing_mode,
            allow_insecure_http_from_env(),
            connect_timeout,
            request_timeout,
        )?;
        let refs = store.pull_refs()?;
        let head = refs
            .head
            .ok_or("remote repository has no published Frontier head")?;
        let inventory = refs
            .inventory
            .ok_or("remote repository missing inventory")?;
        verify_head_and_inventory(ws, &head, &inventory, refs.crl.as_ref())?;
        let common_prefix_len = local_audit
            .iter()
            .zip(inventory.audit.iter())
            .take_while(|(local, remote_hash)| local == remote_hash)
            .count();
        let staging = stage_pull(ws, &store, &inventory, common_prefix_len)?;
        let prefetched = FsStore(staging.path());

        let lock = ws.lock_current()?;
        if let Some(ref token) = base_snapshot {
            if !ws.matches_snapshot_token(token) {
                drop(lock);
                if attempt + 1 < max_attempts {
                    policy.sleep_backoff(attempt);
                    continue;
                }
                return Err(
                    "stale workspace: local workspace advanced during remote pull; retry ket sync"
                        .into(),
                );
            }
        }
        let (transfer, job) = ws.commit_with_decisions_locked(&lock, true, |ws| {
            ready(ws)?;
            if let Some(ref crl) = refs.crl {
                if ws.trusted_cas.contains_key(&crl.issuer_id) {
                    ws.import_signed_crl_locked(crl)?;
                }
            }
            let (verified_inv, keys, verified_certs) =
                verify_head_and_inventory(ws, &head, &inventory, refs.crl.as_ref())?;
            let remote_snapshot = VerifiedRemoteSnapshot {
                head,
                inventory: verified_inv,
                crl: refs.crl,
            };
            pull_from_store_locked(
                ws,
                &prefetched,
                &remote_key,
                &remote_snapshot,
                &keys,
                &verified_certs,
                signing_mode,
                reconcile_mode,
            )
        })?;
        drop(lock);
        ws.run_decisions(job)?;
        return Ok(transfer);
    }

    Err("stale workspace: local workspace advanced during remote pull; retry ket sync".into())
}

/// Outcome of one non-destructive, fast-forward-only background sync pass against `KetKeep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundPullOutcome {
    /// Remote repository has no published Frontier head yet.
    EmptyRemote {
        event_seq: Option<u64>,
        crl_imported: bool,
        local_ahead_entries: usize,
    },
    /// Local and remote audit logs match (verified up-to-date at the time of the check).
    UpToDate {
        frontier: FrontierId,
        event_seq: Option<u64>,
        crl_imported: bool,
    },
    /// Local repository has unpushed commits ahead of the remote tip; preserved untouched.
    LocalAhead {
        local_frontier: FrontierId,
        remote_frontier: FrontierId,
        local_ahead_entries: usize,
        event_seq: Option<u64>,
        crl_imported: bool,
    },
    /// Remote advanced cleanly ahead of local history and was fast-forward pulled into `.ket`
    /// without modifying working files.
    FastForwarded {
        transfer: Transfer,
        event_seq: Option<u64>,
        crl_imported: bool,
    },
    /// Both local and remote have diverged commits; local edits and history were preserved untouched.
    Diverged {
        local_frontier: FrontierId,
        remote_frontier: FrontierId,
        local_ahead_entries: usize,
        remote_ahead_entries: usize,
        event_seq: Option<u64>,
        crl_imported: bool,
    },
}

/// Typed classification of errors from a remote `KetKeep` probe, pull, or intake submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundRemoteError {
    /// HTTP 401 Unauthorized (credential expired, invalid, or revoked).
    Unauthorized { message: String, revoked: bool },
    /// HTTP 403 Forbidden (access revoked or denied).
    Forbidden { message: String },
    /// HTTP 404 Not Found or 410 Gone (repository unavailable).
    NotFound { message: String },
    /// HTTP 3xx redirect rejected by hardened transport policy.
    RedirectBlocked { status: u16, message: String },
    /// Retryable HTTP status (429 / 5xx) or transient network/timeout failure.
    Retryable {
        status: Option<u16>,
        message: String,
    },
    /// Cryptographic, verification, or policy integrity failure (non-retryable).
    Integrity { message: String },
}

impl BackgroundRemoteError {
    /// Return a human-readable diagnostic message.
    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized { message, .. }
            | Self::Forbidden { message }
            | Self::NotFound { message }
            | Self::RedirectBlocked { message, .. }
            | Self::Retryable { message, .. }
            | Self::Integrity { message } => message,
        }
    }

    /// Return a stable machine-readable error kind identifier.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Unauthorized { revoked: true, .. } | Self::Forbidden { .. } => "revoked",
            Self::Unauthorized { revoked: false, .. } => "credential_expired",
            Self::NotFound { .. } => "remote_not_found",
            Self::RedirectBlocked { .. } => "redirect_blocked",
            Self::Retryable { .. } => "transient_connectivity",
            Self::Integrity { .. } => "integrity_error",
        }
    }
}

fn classify_remote_http_status(
    status: u16,
    ctx: &str,
    body: &str,
) -> std::result::Result<(), BackgroundRemoteError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let message = format!("{ctx} failed with HTTP {status}: {body}");
    let lower = body.to_ascii_lowercase();
    match status {
        401 => Err(BackgroundRemoteError::Unauthorized {
            revoked: lower.contains("revok"),
            message,
        }),
        403 => Err(BackgroundRemoteError::Forbidden { message }),
        404 | 410 => Err(BackgroundRemoteError::NotFound { message }),
        300..=399 => Err(BackgroundRemoteError::RedirectBlocked { status, message }),
        429 | 500..=599 => Err(BackgroundRemoteError::Retryable {
            status: Some(status),
            message,
        }),
        _ => Err(BackgroundRemoteError::Integrity { message }),
    }
}

fn remote_frontier_from_inventory(inventory: &SyncInventory) -> FrontierId {
    inventory
        .frontier_tips
        .keys()
        .filter_map(|k| k.strip_prefix('F').and_then(|n| n.parse::<usize>().ok()))
        .max()
        .map_or_else(|| "F0".to_owned(), |n| format!("F{n}"))
}

/// Fetch `GET {remote_url}/sync/refs` with classified HTTP/transport error reporting.
///
/// Runs without holding workspace locks.
pub fn fetch_sync_refs_classified(
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    allow_insecure_http: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> std::result::Result<SyncRefsResponse, BackgroundRemoteError> {
    if !is_http_remote(remote_url) {
        return Err(BackgroundRemoteError::Integrity {
            message: format!("Expected http:// or https:// remote URL, got '{remote_url}'"),
        });
    }
    let effective_insecure = allow_insecure_http || allow_insecure_http_from_env();
    validate_remote_http_url(remote_url, effective_insecure)
        .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    let trimmed = remote_url.trim().trim_end_matches('/');
    let base_url = trimmed.strip_suffix("/sync").unwrap_or(trimmed);
    let url = format!("{base_url}/sync/refs");
    let agent = build_remote_http_agent(connect_timeout, request_timeout);
    let mut req = agent.get(&url);
    if let Some(auth) = auth {
        req = auth
            .apply_headers("GET", &url, &[], req)
            .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    }
    let mut resp = req.call().map_err(|e| BackgroundRemoteError::Retryable {
        status: None,
        message: format!("GET {url}: {e}"),
    })?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let body = resp
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        classify_remote_http_status(status, "GET sync/refs", &body)?;
    }
    let header_seq = resp
        .headers()
        .get("x-ket-event-seq")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let mut refs: SyncRefsResponse = resp
        .body_mut()
        .read_json()
        .map_err(|e| BackgroundRemoteError::Integrity {
            message: format!("Invalid sync/refs JSON: {e}"),
        })?;
    if refs.event_seq.is_none() {
        refs.event_seq = header_seq;
    }
    Ok(refs)
}

/// Apply an already-fetched [`SyncRefsResponse`] to `ws` using strict fast-forward-only rules:
///
/// - Imports verified signed CRLs from trusted CAs even when local history is ahead or diverged.
/// - Never rewrites, rebases, or drops diverged local commits or edits.
/// - Never modifies working-tree files.
/// - Never activates v2 change-set writes unless the verified remote inventory already activated v2.
pub fn apply_background_refs_fast_forward(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    refs: SyncRefsResponse,
    allow_insecure_http: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> std::result::Result<BackgroundPullOutcome, BackgroundRemoteError> {
    enum Plan {
        UpToDate(FrontierId),
        LocalAhead {
            local_frontier: FrontierId,
            remote_frontier: FrontierId,
            local_ahead_entries: usize,
        },
        Diverged {
            local_frontier: FrontierId,
            remote_frontier: FrontierId,
            local_ahead_entries: usize,
            remote_ahead_entries: usize,
        },
        FastForward {
            inventory: Box<SyncInventory>,
            common_prefix_len: usize,
        },
    }

    if !is_http_remote(remote_url) {
        return Err(BackgroundRemoteError::Integrity {
            message: format!("Expected http:// or https:// remote URL, got '{remote_url}'"),
        });
    }
    let effective_insecure = allow_insecure_http || allow_insecure_http_from_env();
    validate_remote_http_url(remote_url, effective_insecure)
        .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    let remote_key = remote_anchor_key_url(remote_url);
    let event_seq = refs.event_seq;
    let store = HttpStore::new_with_timeouts(
        remote_url,
        auth,
        effective_insecure,
        connect_timeout,
        request_timeout,
    )
    .map_err(|message| BackgroundRemoteError::Integrity { message })?;

    let mut crl_imported = false;
    if let Some(ref crl) = refs.crl {
        let should_import = ws
            .with_snapshot(|ws| {
                let trusted = ws.trusted_cas.contains_key(&crl.issuer_id);
                let newer = ws
                    .signed_crls
                    .iter()
                    .filter(|existing| existing.issuer_id == crl.issuer_id)
                    .map(|existing| existing.sequence)
                    .max()
                    .is_none_or(|seq| crl.sequence > seq);
                Ok(trusted && newer)
            })
            .map_err(|message| BackgroundRemoteError::Integrity { message })?;
        if should_import {
            ws.mutate(true, |ws| {
                if ws.trusted_cas.contains_key(&crl.issuer_id) {
                    ws.import_signed_crl_locked(crl)?;
                    crl_imported = true;
                }
                Ok(())
            })
            .map_err(|message| BackgroundRemoteError::Integrity { message })?;
        }
    }

    let (Some(head), Some(raw_inventory)) = (refs.head, refs.inventory) else {
        let local_ahead_entries = ws
            .with_snapshot(|ws| Ok(local_audit_hashes(ws)?.len()))
            .map_err(|message| BackgroundRemoteError::Integrity { message })?;
        return Ok(BackgroundPullOutcome::EmptyRemote {
            event_seq,
            crl_imported,
            local_ahead_entries,
        });
    };

    let plan = ws
        .with_snapshot(|ws| {
            let (inventory, _, _) =
                verify_head_and_inventory(ws, &head, &raw_inventory, refs.crl.as_ref())?;
            let local_audit = local_audit_hashes(ws)?;
            let local_len = local_audit.len();
            let remote_len = inventory.audit.len();
            let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
            let common_prefix_len = local_audit
                .iter()
                .zip(inventory.audit.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let local_frontier = ws.repo.frontier_id();
            let remote_frontier = remote_frontier_from_inventory(&inventory);
            let has_new_excision = inventory.excision_epoch > local_excision_epoch;
            if inventory.excision_epoch < local_excision_epoch {
                return Ok(Plan::Diverged {
                    local_frontier,
                    remote_frontier,
                    local_ahead_entries: local_len.saturating_sub(common_prefix_len),
                    remote_ahead_entries: remote_len.saturating_sub(common_prefix_len),
                });
            }
            let merged_releases = crate::releases::merge(&ws.releases, &inventory.releases)?;
            if common_prefix_len == local_len
                && common_prefix_len == remote_len
                && !has_new_excision
                && merged_releases == ws.releases
            {
                return Ok(Plan::UpToDate(local_frontier));
            }
            if common_prefix_len == remote_len
                && local_len > remote_len
                && !has_new_excision
                && merged_releases == ws.releases
            {
                return Ok(Plan::LocalAhead {
                    local_frontier,
                    remote_frontier,
                    local_ahead_entries: local_len - remote_len,
                });
            }
            if common_prefix_len < local_len {
                return Ok(Plan::Diverged {
                    local_frontier,
                    remote_frontier,
                    local_ahead_entries: local_len - common_prefix_len,
                    remote_ahead_entries: remote_len.saturating_sub(common_prefix_len),
                });
            }
            Ok(Plan::FastForward {
                inventory: Box::new(inventory),
                common_prefix_len,
            })
        })
        .map_err(|message| BackgroundRemoteError::Integrity { message })?;

    match plan {
        Plan::UpToDate(frontier) => Ok(BackgroundPullOutcome::UpToDate {
            frontier,
            event_seq,
            crl_imported,
        }),
        Plan::LocalAhead {
            local_frontier,
            remote_frontier,
            local_ahead_entries,
        } => Ok(BackgroundPullOutcome::LocalAhead {
            local_frontier,
            remote_frontier,
            local_ahead_entries,
            event_seq,
            crl_imported,
        }),
        Plan::Diverged {
            local_frontier,
            remote_frontier,
            local_ahead_entries,
            remote_ahead_entries,
        } => Ok(BackgroundPullOutcome::Diverged {
            local_frontier,
            remote_frontier,
            local_ahead_entries,
            remote_ahead_entries,
            event_seq,
            crl_imported,
        }),
        Plan::FastForward {
            inventory: staged_inventory,
            common_prefix_len: staged_prefix_len,
        } => {
            let staging = stage_pull(ws, &store, &staged_inventory, staged_prefix_len).map_err(
                |message| {
                    let lower = message.to_ascii_lowercase();
                    if lower.contains("http 401") {
                        BackgroundRemoteError::Unauthorized {
                            revoked: lower.contains("revok"),
                            message,
                        }
                    } else if lower.contains("http 403") {
                        BackgroundRemoteError::Forbidden { message }
                    } else if lower.contains("http 429")
                        || lower.contains("http 5")
                        || lower.contains("timed out")
                        || lower.contains("connection refused")
                        || lower.contains("connection reset")
                    {
                        BackgroundRemoteError::Retryable {
                            status: None,
                            message,
                        }
                    } else {
                        BackgroundRemoteError::Integrity { message }
                    }
                },
            )?;
            let prefetched = FsStore(staging.path());
            let mut outcome: Option<BackgroundPullOutcome> = None;
            ws.mutate(true, |ws| {
                ready(ws)?;
                let (inventory, keys, verified_certs) =
                    verify_head_and_inventory(ws, &head, &raw_inventory, refs.crl.as_ref())?;
                let local_audit = local_audit_hashes(ws)?;
                let common_prefix_len = local_audit
                    .iter()
                    .zip(inventory.audit.iter())
                    .take_while(|(a, b)| a == b)
                    .count();
                if common_prefix_len < local_audit.len() {
                    outcome = Some(BackgroundPullOutcome::Diverged {
                        local_frontier: ws.repo.frontier_id(),
                        remote_frontier: remote_frontier_from_inventory(&inventory),
                        local_ahead_entries: local_audit.len() - common_prefix_len,
                        remote_ahead_entries: inventory.audit.len().saturating_sub(common_prefix_len),
                        event_seq,
                        crl_imported,
                    });
                    return Ok(());
                }
                let remote_snapshot = VerifiedRemoteSnapshot {
                    head: head.clone(),
                    inventory,
                    crl: refs.crl.clone(),
                };
                let transfer = pull_from_store_locked(
                    ws,
                    &prefetched,
                    &remote_key,
                    &remote_snapshot,
                    &keys,
                    &verified_certs,
                    &SyncSigningMode::ExternalOnly(None),
                    MixedReconcileMode::FailClosed,
                )?;
                outcome = Some(BackgroundPullOutcome::FastForwarded {
                    transfer,
                    event_seq,
                    crl_imported,
                });
                Ok(())
            })
            .map_err(|message| {
                let lower = message.to_ascii_lowercase();
                if lower.contains("http 401") {
                    BackgroundRemoteError::Unauthorized {
                        revoked: lower.contains("revok"),
                        message,
                    }
                } else if lower.contains("http 403") {
                    BackgroundRemoteError::Forbidden { message }
                } else if lower.contains("http 429")
                    || lower.contains("http 5")
                    || lower.contains("timed out")
                    || lower.contains("connection refused")
                    || lower.contains("connection reset")
                {
                    BackgroundRemoteError::Retryable {
                        status: None,
                        message,
                    }
                } else {
                    BackgroundRemoteError::Integrity { message }
                }
            })?;
            outcome.ok_or_else(|| BackgroundRemoteError::Integrity {
                message: "Background pull did not produce an outcome".to_owned(),
            })
        }
    }
}

/// Submit an already-signed proposal bundle to `KetKeep`'s hosted intake endpoint.
///
/// Uses explicit timeouts and classified error reporting so authoritative hosted integration
/// stays in `KetKeep`.
pub fn submit_proposal_classified(
    repo_url: &str,
    auth: Option<&RemoteAuth>,
    target: &str,
    bundle: &str,
    allow_insecure_http: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> std::result::Result<serde_json::Value, BackgroundRemoteError> {
    let config = remote_config(repo_url.into())
        .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    let repo_url = config.url;
    if !is_http_remote(&repo_url) {
        return Err(BackgroundRemoteError::Integrity {
            message: "Expected hosted repository URL".to_owned(),
        });
    }
    let effective_insecure = allow_insecure_http || allow_insecure_http_from_env();
    validate_remote_http_url(&repo_url, effective_insecure)
        .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    let (_, repository) =
        repo_url
            .rsplit_once("/v1/repos/")
            .ok_or_else(|| BackgroundRemoteError::Integrity {
                message: "Expected hosted repository URL".to_owned(),
            })?;
    let url = format!("{repo_url}/intake/submit");
    let body = serde_json::to_vec(&serde_json::json!({
        "repository": repository,
        "target": target,
        "bundle": bundle,
    }))
    .map_err(|e| BackgroundRemoteError::Integrity {
        message: e.to_string(),
    })?;
    let agent = build_remote_http_agent(connect_timeout, request_timeout);
    let mut req = agent.post(&url).header("Content-Type", "application/json");
    if let Some(auth) = auth {
        req = auth
            .apply_headers("POST", &url, &body, req)
            .map_err(|message| BackgroundRemoteError::Integrity { message })?;
    }
    let mut response = req.send(&body[..]).map_err(|e| BackgroundRemoteError::Retryable {
        status: None,
        message: format!("POST {url}: {e}"),
    })?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let body_text = response
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        classify_remote_http_status(status, "proposal submission", &body_text)?;
    }
    response
        .body_mut()
        .read_json()
        .map_err(|e| match e {
            ureq::Error::Io(_)
            | ureq::Error::Timeout(_)
            | ureq::Error::ConnectionFailed
            | ureq::Error::HostNotFound => BackgroundRemoteError::Retryable {
                status: Some(status),
                message: format!("Lost proposal submission response from {url}: {e}"),
            },
            ureq::Error::Json(ref json_err) if json_err.is_eof() => {
                BackgroundRemoteError::Retryable {
                    status: Some(status),
                    message: format!("Truncated proposal submission response from {url}: {json_err}"),
                }
            }
            other => BackgroundRemoteError::Integrity {
                message: format!("Invalid proposal submission JSON: {other}"),
            },
        })
}

/// Pull from either a local filesystem Ket remote or an HTTP(S) `ket-server` URL.
pub fn pull_target(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
) -> Result<Transfer> {
    pull_target_with_reconcile(ws, remote, auth, MixedReconcileMode::FailClosed)
}

/// Pull from either a local filesystem Ket remote or an HTTP(S) `ket-server` URL with an
/// explicit [`MixedReconcileMode`] policy for diverged mixed v1/v2 histories.
pub fn pull_target_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    if is_http_remote(remote) {
        pull_url_with_reconcile(ws, remote, auth, reconcile)
    } else {
        pull_with_reconcile(ws, Path::new(remote), reconcile)
    }
}

fn is_retryable_sync_push_error(err: &str) -> bool {
    if err.contains("MIXED_RECONCILIATION_")
        || err.contains("MIXED_HISTORY_DIVERGED")
        || err.contains("CONFLICTING_FORMAT_ACTIVATION")
        || err.contains("PROTOCOL_DOWNGRADE_FORBIDDEN")
        || err.contains("UNSUPPORTED_PROTOCOL_VERSION")
        || err.contains("DUPLICATE_CHANGE_SET_ID")
        || err.contains("DUPLICATE_PATCH_ID")
        || err.contains("Divergent Goal")
    {
        return false;
    }
    let lower = err.to_ascii_lowercase();
    lower.contains("http 409")
        || lower.contains("conflict")
        || lower.contains("rewrite remote history")
        || lower.contains("concurrent")
        || lower.contains("remote lock")
        || lower.contains("stale workspace")
        || lower.contains("workspace busy")
        || lower.contains("contention")
}

fn local_audit_hashes(ws: &KetWorkspaceServer) -> Result<Vec<String>> {
    if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
        let entries = ws.audit_entries()?;
        entries.iter().map(audit_entry_digest).collect()
    } else {
        let mut hashes = Vec::with_capacity(ws.log.entries.len());
        for entry in &ws.log.entries {
            hashes.push(digest(&encode(entry)?));
        }
        Ok(hashes)
    }
}

pub(crate) fn local_audit_hashes_readonly(ws: &KetWorkspaceServer) -> Result<Vec<String>> {
    local_audit_hashes(ws)
}

fn sync_backoff(attempt: usize) {
    let base_ms = 20u64
        .saturating_mul((attempt as u64).saturating_add(1))
        .min(250);
    let mut jitter_bytes = [0u8; 1];
    let jitter_ms = if OsRng.try_fill_bytes(&mut jitter_bytes).is_ok() {
        u64::from(jitter_bytes[0] % 25)
    } else {
        0
    };
    std::thread::sleep(Duration::from_millis(base_ms + jitter_ms));
}

fn record_pushed_anchor(ws: &mut KetWorkspaceServer, remote_key: &str) -> Result<()> {
    ws.mutate(false, |ws| {
        let audit = local_audit_hashes(ws)?;
        let excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
        let latest = ws
            .object_store
            .load_latest_checkpoint()?
            .map_or_else(String::new, |cp| checkpoint_digest(&cp).unwrap_or_default());
        let frontier = Some(ws.repo.frontier_id());
        let synced_at = Some(unix_now());
        let protocol_version = Some(if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
            2
        } else {
            1
        });
        let format_activation = ws.format_activation.clone();
        ws.record_remote_sync_anchor(
            remote_key,
            audit,
            excision_epoch,
            latest,
            frontier,
            synced_at,
            protocol_version,
            format_activation,
        );
        Ok(())
    })
}

/// Record the local workspace's current verified Frontier as the last synced anchor for `remote`.
pub fn record_push_anchor(ws: &mut KetWorkspaceServer, remote: &str) -> Result<()> {
    let key = remote_anchor_key(remote);
    record_pushed_anchor(ws, &key)
}

/// One-command pull -> algebraic reconcile -> verify -> push loop against a local filesystem remote
/// with bounded retry on concurrent lock/history contention.
pub fn sync(ws: &mut KetWorkspaceServer, remote: &Path) -> Result<Transfer> {
    sync_with_retries(ws, remote, DEFAULT_SYNC_MAX_RETRIES)
}

/// Variant of [`sync`] with an explicit retry budget for concurrent remote updates.
pub fn sync_with_retries(
    ws: &mut KetWorkspaceServer,
    remote: &Path,
    max_retries: usize,
) -> Result<Transfer> {
    sync_with_reconcile(ws, remote, max_retries, MixedReconcileMode::FailClosed)
}

/// Variant of [`sync_with_retries`] with an explicit [`MixedReconcileMode`] policy for
/// diverged mixed v1/v2 histories.
pub fn sync_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote: &Path,
    max_retries: usize,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    sync_with_retries_and_signing_mode(
        ws,
        remote,
        max_retries,
        &SyncSigningMode::Local,
        reconcile,
    )
}

fn sync_with_retries_and_signing_mode(
    ws: &mut KetWorkspaceServer,
    remote: &Path,
    max_retries: usize,
    signing_mode: &SyncSigningMode,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    let retries = max_retries.max(1);
    let remote_key = remote_anchor_key_path(remote);
    let mut total = Transfer::default();
    let mut reconciled_in_sync = false;

    for attempt in 0..retries {
        drop(ws.lock_current()?);
        let head_exists = remote.join("HEAD").try_exists().map_err(err)?;
        if !head_exists {
            match push_with_lock_ttl_and_signing_mode(
                ws,
                remote,
                DEFAULT_REMOTE_LOCK_LEASE_TTL_SECS,
                signing_mode,
                reconciled_in_sync,
            ) {
                Ok(pushed) => {
                    record_pushed_anchor(ws, &remote_key)?;
                    total.frontier = pushed.frontier;
                    total.new_objects += pushed.new_objects;
                    total.pushed_entries += pushed.new_entries;
                    return Ok(total);
                }
                Err(push_err)
                    if attempt + 1 < retries && is_retryable_sync_push_error(&push_err) =>
                {
                    sync_backoff(attempt);
                    continue;
                }
                Err(push_err) => return Err(push_err),
            }
        }

        let store = FsStore(remote);
        let (remote_inv, _, _) = store.read_head(ws)?;
        let local_audit = local_audit_hashes(ws)?;
        let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);

        if local_audit == remote_inv.audit
            && local_excision_epoch == remote_inv.excision_epoch
            && ws.goals == remote_inv.goals
            && ws.releases == remote_inv.releases
        {
            record_pushed_anchor(ws, &remote_key)?;
            total.frontier = ws.repo.frontier_id();
            total.superpositions = ws.repo.active_superpositions.len();
            total.conflicts = ws.repo.active_causal_conflicts.len();
            return Ok(total);
        }

        let local_ahead_only = remote_inv
            .goals
            .iter()
            .all(|(id, g)| ws.goals.get(id).is_some_and(|l| l.succeeds(g)))
            && local_audit.starts_with(&remote_inv.audit)
            && local_excision_epoch >= remote_inv.excision_epoch
            && ws
                .excision_records
                .starts_with(&remote_inv.excision_records);
        if local_ahead_only
            && crate::releases::merge(&ws.releases, &remote_inv.releases)? == ws.releases
        {
            match push_with_lock_ttl_and_signing_mode(
                ws,
                remote,
                DEFAULT_REMOTE_LOCK_LEASE_TTL_SECS,
                signing_mode,
                reconciled_in_sync,
            ) {
                Ok(pushed) => {
                    record_pushed_anchor(ws, &remote_key)?;
                    total.frontier = pushed.frontier;
                    total.new_objects += pushed.new_objects;
                    total.pushed_entries += pushed.new_entries;
                    return Ok(total);
                }
                Err(push_err)
                    if attempt + 1 < retries && is_retryable_sync_push_error(&push_err) =>
                {
                    sync_backoff(attempt);
                    continue;
                }
                Err(push_err) => return Err(push_err),
            }
        }

        let pulled = match pull_with_signing_mode(ws, remote, signing_mode, reconcile_mode) {
            Ok(pulled) => pulled,
            Err(pull_err)
                if attempt + 1 < retries && is_retryable_sync_push_error(&pull_err) =>
            {
                sync_backoff(attempt);
                continue;
            }
            Err(pull_err) => return Err(pull_err),
        };
        if pulled.rebased_patches > 0 || pulled.reconciled_entries > 0 {
            reconciled_in_sync = true;
        }
        total.new_objects += pulled.new_objects;
        total.new_entries += pulled.new_entries;
        total.rebased_patches += pulled.rebased_patches;
        total.reconciled_entries += pulled.reconciled_entries;
        total.frontier = pulled.frontier;
        total.superpositions = pulled.superpositions;
        total.conflicts = pulled.conflicts;

        if pulled.superpositions > 0 || pulled.conflicts > 0 {
            return Ok(total);
        }
        let post_pull_audit = local_audit_hashes(ws)?;
        let post_pull_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
        if post_pull_audit == remote_inv.audit
            && ws.goals == remote_inv.goals
            && post_pull_excision_epoch == remote_inv.excision_epoch
            && ws.releases == remote_inv.releases
        {
            return Ok(total);
        }
    }

    Err(format!(
        "native sync exceeded {retries} retry attempts due to concurrent remote updates"
    ))
}

/// One-command pull -> algebraic reconcile -> verify -> push loop against a hosted HTTP(S) `ket-server`
/// with atomic CAS retry on concurrent remote pushes.
pub fn sync_url(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
) -> Result<Transfer> {
    sync_url_with_options(
        ws,
        remote_url,
        auth,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
        DEFAULT_SYNC_MAX_RETRIES,
    )
}

/// Variant of [`sync_url`] with explicit timeouts and CAS retry budget.
pub fn sync_url_with_options(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_retries: usize,
) -> Result<Transfer> {
    sync_url_with_reconcile(
        ws,
        remote_url,
        auth,
        connect_timeout,
        request_timeout,
        max_retries,
        MixedReconcileMode::FailClosed,
    )
}

/// Variant of [`sync_url_with_options`] with an explicit [`MixedReconcileMode`] policy for
/// diverged mixed v1/v2 histories.
pub fn sync_url_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_retries: usize,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    sync_url_with_options_and_signing_mode(
        ws,
        remote_url,
        auth,
        &SyncSigningMode::Local,
        connect_timeout,
        request_timeout,
        max_retries,
        reconcile,
    )
}

#[allow(clippy::too_many_arguments)]
fn sync_url_with_options_and_signing_mode(
    ws: &mut KetWorkspaceServer,
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_retries: usize,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    if !is_http_remote(remote_url) {
        return Err(format!(
            "Expected http:// or https:// remote URL, got '{remote_url}'"
        ));
    }
    validate_remote_http_url(remote_url, allow_insecure_http_from_env())?;
    let retries = max_retries.max(1);
    let remote_key = remote_anchor_key_url(remote_url);
    let mut total = Transfer::default();
    let mut reconciled_in_sync = false;

    for attempt in 0..retries {
        drop(ws.lock_current()?);
        let resolved_auth = if signing_mode.is_external_only() {
            auth.cloned()
        } else {
            resolve_auth_with_workspace(ws, auth)
        };
        let store = HttpStore::new_with_timeouts_and_signer(
            remote_url,
            resolved_auth.as_ref(),
            signing_mode,
            allow_insecure_http_from_env(),
            connect_timeout,
            request_timeout,
        )?;
        let refs = store.fetch_refs()?;
        let Some((prev_head, prev_inv)) = refs.head.zip(refs.inventory) else {
            match push_url_with_timeouts_and_signing_mode(
                ws,
                remote_url,
                auth,
                signing_mode,
                reconciled_in_sync,
                connect_timeout,
                request_timeout,
            ) {
                Ok(pushed) => {
                    record_pushed_anchor(ws, &remote_key)?;
                    total.frontier = pushed.frontier;
                    total.new_objects += pushed.new_objects;
                    total.pushed_entries += pushed.new_entries;
                    return Ok(total);
                }
                Err(push_err)
                    if attempt + 1 < retries && is_retryable_sync_push_error(&push_err) =>
                {
                    sync_backoff(attempt);
                    continue;
                }
                Err(push_err) => return Err(push_err),
            }
        };

        let (remote_inv, _, _) =
            verify_head_and_inventory(ws, &prev_head, &prev_inv, refs.crl.as_ref())?;
        let local_audit = local_audit_hashes(ws)?;
        let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);

        if local_audit == remote_inv.audit
            && local_excision_epoch == remote_inv.excision_epoch
            && ws.goals == remote_inv.goals
            && ws.releases == remote_inv.releases
        {
            record_pushed_anchor(ws, &remote_key)?;
            total.frontier = ws.repo.frontier_id();
            total.superpositions = ws.repo.active_superpositions.len();
            total.conflicts = ws.repo.active_causal_conflicts.len();
            return Ok(total);
        }

        let local_ahead_only = remote_inv
            .goals
            .iter()
            .all(|(id, g)| ws.goals.get(id).is_some_and(|l| l.succeeds(g)))
            && local_audit.starts_with(&remote_inv.audit)
            && local_excision_epoch >= remote_inv.excision_epoch
            && ws
                .excision_records
                .starts_with(&remote_inv.excision_records);
        if local_ahead_only
            && crate::releases::merge(&ws.releases, &remote_inv.releases)? == ws.releases
        {
            match push_url_with_timeouts_and_signing_mode(
                ws,
                remote_url,
                auth,
                signing_mode,
                reconciled_in_sync,
                connect_timeout,
                request_timeout,
            ) {
                Ok(pushed) => {
                    record_pushed_anchor(ws, &remote_key)?;
                    total.frontier = pushed.frontier;
                    total.new_objects += pushed.new_objects;
                    total.pushed_entries += pushed.new_entries;
                    return Ok(total);
                }
                Err(push_err)
                    if attempt + 1 < retries && is_retryable_sync_push_error(&push_err) =>
                {
                    sync_backoff(attempt);
                    continue;
                }
                Err(push_err) => return Err(push_err),
            }
        }

        let pulled = match pull_url_with_timeouts_and_signing_mode(
            ws,
            remote_url,
            auth,
            signing_mode,
            connect_timeout,
            request_timeout,
            reconcile_mode,
        ) {
            Ok(pulled) => pulled,
            Err(pull_err)
                if attempt + 1 < retries && is_retryable_sync_push_error(&pull_err) =>
            {
                sync_backoff(attempt);
                continue;
            }
            Err(pull_err) => return Err(pull_err),
        };
        if pulled.rebased_patches > 0 || pulled.reconciled_entries > 0 {
            reconciled_in_sync = true;
        }
        total.new_objects += pulled.new_objects;
        total.new_entries += pulled.new_entries;
        total.rebased_patches += pulled.rebased_patches;
        total.reconciled_entries += pulled.reconciled_entries;
        total.frontier = pulled.frontier;
        total.superpositions = pulled.superpositions;
        total.conflicts = pulled.conflicts;

        if pulled.superpositions > 0 || pulled.conflicts > 0 {
            return Ok(total);
        }
        let post_pull_audit = local_audit_hashes(ws)?;
        let post_pull_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
        if post_pull_audit == remote_inv.audit
            && ws.goals == remote_inv.goals
            && post_pull_excision_epoch == remote_inv.excision_epoch
            && ws.releases == remote_inv.releases
        {
            return Ok(total);
        }
    }

    Err(format!(
        "native sync exceeded {retries} CAS retry attempts due to concurrent remote updates"
    ))
}

/// Sync (pull -> reconcile -> verify -> push) with either a local filesystem Ket remote
/// or an HTTP(S) `ket-server` URL.
pub fn sync_target(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    max_retries: usize,
) -> Result<Transfer> {
    sync_target_with_reconcile(
        ws,
        remote,
        auth,
        max_retries,
        MixedReconcileMode::FailClosed,
    )
}

/// Sync with either a local filesystem Ket remote or an HTTP(S) `ket-server` URL using an
/// explicit [`MixedReconcileMode`] policy for diverged mixed v1/v2 histories.
pub fn sync_target_with_reconcile(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    max_retries: usize,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    sync_target_with_signing_mode_and_reconcile(
        ws,
        remote,
        auth,
        &SyncSigningMode::Local,
        max_retries,
        reconcile,
    )
}

/// Sync with an explicit [`SyncSigningMode`] so daemon service requests delegate all
/// cryptographic signatures strictly to a client-side callback without touching private keys.
pub fn sync_target_with_signing_mode(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
    max_retries: usize,
) -> Result<Transfer> {
    sync_target_with_signing_mode_and_reconcile(
        ws,
        remote,
        auth,
        signing_mode,
        max_retries,
        MixedReconcileMode::FailClosed,
    )
}

/// Sync with explicit [`SyncSigningMode`] and [`MixedReconcileMode`] policies.
pub fn sync_target_with_signing_mode_and_reconcile(
    ws: &mut KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    signing_mode: &SyncSigningMode,
    max_retries: usize,
    reconcile: MixedReconcileMode,
) -> Result<Transfer> {
    if is_http_remote(remote) {
        sync_url_with_options_and_signing_mode(
            ws,
            remote,
            auth,
            signing_mode,
            DEFAULT_REMOTE_CONNECT_TIMEOUT,
            DEFAULT_REMOTE_REQUEST_TIMEOUT,
            max_retries,
            reconcile,
        )
    } else {
        sync_with_retries_and_signing_mode(
            ws,
            Path::new(remote),
            max_retries,
            signing_mode,
            reconcile,
        )
    }
}

/// Fetch a SLSA v1.0 / audit provenance bundle from a hosted `ket-server` repository URL.
pub fn fetch_provenance_url(
    remote_url: &str,
    auth: Option<&RemoteAuth>,
) -> Result<SlsaProvenanceBundle> {
    fetch_provenance_url_with_timeouts(
        remote_url,
        auth,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )
}

/// Fetch a SLSA v1.0 / audit provenance bundle from a hosted `ket-server` repository URL
/// using explicit connect and request timeouts.
pub fn fetch_provenance_url_with_timeouts(
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<SlsaProvenanceBundle> {
    validate_remote_http_url(remote_url, allow_insecure_http_from_env())?;
    let trimmed = remote_url.trim().trim_end_matches('/');
    let url = if trimmed.ends_with("/provenance") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/provenance")
    };
    let auth = auth.cloned().unwrap_or_default();
    let agent = build_remote_http_agent(connect_timeout, request_timeout);
    let req = auth.apply_headers("GET", &url, &[], agent.get(&url))?;
    let mut resp = req.call().map_err(|e| format!("GET {url}: {e}"))?;
    HttpStore::check_status(&mut resp, "GET provenance")?;
    resp.body_mut()
        .read_json()
        .map_err(|e| format!("Invalid provenance JSON: {e}"))
}

fn touched_targets_in_graph(graph: &SemanticGraph, patch: &CausalPatch) -> Vec<String> {
    let mut out = BTreeSet::new();
    for op in &patch.mutates {
        let target_id = op.target_node_id();
        out.insert(target_id.to_string());
        if let GraphOp::AddNode { node } = op {
            if let Some(ref fp) = node.file_path {
                out.insert(fp.to_string());
                out.insert(format!("suite:{fp}"));
            }
            if node.kind == NodeKind::Asset {
                out.insert(node.name.clone());
                out.insert(format!("suite:{}", node.name));
            }
        }
        if let Some(node) = graph.get_node(target_id) {
            if let Some(ref fp) = node.file_path {
                out.insert(fp.to_string());
                out.insert(format!("suite:{fp}"));
            }
            if node.kind == NodeKind::Asset {
                out.insert(node.name.clone());
                out.insert(format!("suite:{}", node.name));
            }
        }
    }
    out.into_iter().collect()
}

fn cert_covers_patch_modules_in_graph(
    graph: &SemanticGraph,
    cert: &ShortLivedCert,
    patch: &CausalPatch,
) -> bool {
    let Some(scope) = cert.scope.as_ref() else {
        return true;
    };
    let allowed = |module: &str| allows_pattern(&scope.allowed_modules, module);
    for op in &patch.mutates {
        let in_scope = match op {
            GraphOp::AddNode { node } => allowed(&node.module),
            _ => graph
                .get_node(op.target_node_id())
                .is_some_and(|node| allowed(&node.module)),
        };
        if !in_scope
            || matches!(op, GraphOp::MoveNode { target_module, .. } if !allowed(target_module))
        {
            return false;
        }
    }
    true
}

fn authorize_pulled_patch(
    ws: &KetWorkspaceServer,
    graph: &SemanticGraph,
    patch: &CausalPatch,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
) -> Result<()> {
    authorize_pulled_patch_with_tracks(ws, &ws.tracks, graph, patch, keys, verified_certs)
}

fn authorize_pulled_patch_with_tracks(
    ws: &KetWorkspaceServer,
    tracks: &TrackManager,
    graph: &SemanticGraph,
    patch: &CausalPatch,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
) -> Result<()> {
    let default_track = ws.default_landing_track();
    let target_track = patch
        .authorization
        .as_ref()
        .map_or(default_track.as_str(), |a| a.target_track.as_str());
    let track_requires_approval = tracks
        .tracks
        .get(target_track)
        .is_some_and(|t| t.require_approval);
    let extra_protected = ws.tests.configured_spec_files();
    let touched = touched_targets_in_graph(graph, patch);

    let (author_policy, author_requires_approval) = if let Some(cert) =
        verified_certs.get(&patch.author)
    {
        if let Some(ref scope) = cert.scope {
            scope.check_goal(patch)?;
            if !allows_pattern(&scope.allowed_tracks, target_track) {
                return Err(format!(
                    "Synced patch '{}' targets track '{target_track}' outside author certificate scope",
                    patch.id
                ));
            }
            if !cert_covers_patch_modules_in_graph(graph, cert, patch) {
                return Err(format!(
                    "Synced patch '{}' mutates module outside author certificate scope",
                    patch.id
                ));
            }
        }
        let pol = policy_from_sync_cert(cert, ws.policies.get(&patch.author));
        let req_app = ws.access.require_approval.contains(&patch.author)
            || cert.scope.as_ref().is_some_and(|s| s.require_approval);
        (pol, req_app)
    } else if let Some(pol) = ws.policies.get(&patch.author) {
        (
            pol.clone(),
            ws.access.require_approval.contains(&patch.author),
        )
    } else {
        (
            CapabilityPolicy::default(),
            ws.access.require_approval.contains(&patch.author),
        )
    };

    if (author_requires_approval || track_requires_approval) && !patch.co_signed {
        return Err(format!(
            "Synced patch '{}' requires independent co-signer approval",
            patch.id
        ));
    }
    let decision = authorize_patch_with_context(&author_policy, patch, &extra_protected, &touched);
    if decision != AuthDecision::Allowed {
        return Err(format!(
            "Capability policy rejected synced patch '{}': {decision:?}",
            patch.id
        ));
    }

    let needs_cosign = patch.co_signed
        || patch
            .authorization
            .as_ref()
            .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
    if needs_cosign {
        let auth = patch.authorization.as_ref().ok_or_else(|| {
            format!(
                "Synced co-signed patch '{}' missing LandingAuthorization envelope",
                patch.id
            )
        })?;
        let cosigner_id = auth
            .cosigner_id
            .as_deref()
            .ok_or_else(|| format!("Synced co-signed patch '{}' missing cosignerId", patch.id))?;
        let cosigner_kp = keys.get(cosigner_id).ok_or_else(|| {
            format!(
                "Synced patch '{}' co-signer '{cosigner_id}' is not trusted",
                patch.id
            )
        })?;
        if !verify_landing_approval(auth, cosigner_kp) {
            return Err(format!(
                "Invalid co-signature on synced patch '{}' by '{cosigner_id}'",
                patch.id
            ));
        }
        let cosigner_policy = if let Some(cert) = verified_certs.get(cosigner_id) {
            if !cert_covers_patch_modules_in_graph(graph, cert, patch) {
                return Err(format!(
                    "Co-signer '{cosigner_id}' certificate module scope does not cover synced patch '{}'",
                    patch.id
                ));
            }
            policy_from_sync_cert(cert, ws.policies.get(cosigner_id))
        } else {
            ws.policies.get(cosigner_id).cloned().unwrap_or_default()
        };
        authorize_cosigner_with_context(
            &author_policy,
            author_requires_approval,
            cosigner_id,
            &cosigner_policy,
            patch,
            target_track,
            track_requires_approval,
            &extra_protected,
            &touched,
        )
        .map_err(|reason| {
            format!(
                "Synced patch '{}' co-signer policy denied: {reason}",
                patch.id
            )
        })?;
    }
    Ok(())
}

fn resolve_reconciliation_signer(
    ws: &KetWorkspaceServer,
    orig: &CausalPatch,
    signing_mode: &SyncSigningMode,
) -> Result<(ActiveRemoteSigner, bool)> {
    match signing_mode {
        SyncSigningMode::Local => {
            if let Some(kp) = ws
                .keys
                .get(&orig.author)
                .filter(|kp| kp.private_key_b64.is_some())
            {
                return Ok((ActiveRemoteSigner::Local(kp.clone()), true));
            }
            if let Ok(local) = ws.local_signer() {
                let same_author = local.actor_id == orig.author;
                return Ok((ActiveRemoteSigner::Local(local), same_author));
            }
            Err(format!(
                "cannot reconcile diverged local patch '{}' without a local ML-DSA-87 signing key",
                orig.id
            ))
        }
        SyncSigningMode::ExternalOnly(ext) => {
            let ext_signer = ext.as_ref().ok_or_else(|| {
                format!(
                    "cannot reconcile diverged local patch '{}' without a client-side ML-DSA-87 signing key",
                    orig.id
                )
            })?;
            let same_author = ext_signer.public_key().actor_id == orig.author;
            Ok((
                ActiveRemoteSigner::External(Arc::clone(ext_signer)),
                same_author,
            ))
        }
    }
}

fn diverged_patch_commutes_with_remote(repo: &KetRepo, probe: &CausalPatch) -> bool {
    let cur_fid = repo.frontier_id();
    for op in &probe.mutates {
        match op {
            GraphOp::MutateBody { node_id, .. }
            | GraphOp::ChangeContract { node_id, .. }
            | GraphOp::ResolveSuperposition { node_id, .. }
            | GraphOp::RemoveNode { node_id } => {
                if repo
                    .dag
                    .concurrent_body_writer(node_id, probe, &cur_fid)
                    .is_some()
                {
                    return false;
                }
            }
            GraphOp::RenameSymbol { node_id, .. } => {
                if repo
                    .dag
                    .concurrent_name_writer(node_id, probe, &cur_fid)
                    .is_some()
                {
                    return false;
                }
            }
            GraphOp::MoveNode { node_id, .. } | GraphOp::SetProjection { node_id, .. } => {
                if repo
                    .dag
                    .concurrent_module_writer(node_id, probe, &cur_fid)
                    .is_some()
                {
                    return false;
                }
            }
            GraphOp::AddNode { node } => {
                if repo.graph.get_node(&node.id).is_some() {
                    return false;
                }
                if repo
                    .graph
                    .nodes
                    .values()
                    .any(|n| n.module == node.module && n.name == node.name)
                {
                    return false;
                }
            }
        }
    }
    let res = apply_patch_set(&repo.graph, std::slice::from_ref(probe));
    res.structural_conflicts.is_empty()
        && res.superpositions.is_empty()
        && res.causal_conflicts.is_empty()
}

#[allow(clippy::too_many_arguments)]
fn build_reconciled_patch(
    ws: &mut KetWorkspaceServer,
    orig: &CausalPatch,
    signer: &ActiveRemoteSigner,
    same_author: bool,
    base_frontier: String,
    parents: Vec<String>,
    remote_snapshot: &VerifiedRemoteSnapshot,
) -> Result<CausalPatch> {
    let signer_actor_id = signer.actor_id();
    let new_id = ws.allocate_next_patch_id(signer_actor_id);
    let intent = if same_author {
        orig.intent.clone()
    } else {
        format!(
            "Reconcile {} (originally by {}): {}",
            orig.id, orig.author, orig.intent
        )
    };
    let default_track = ws.default_landing_track();
    let target_track = orig
        .authorization
        .as_ref()
        .map_or_else(|| default_track.clone(), |a| a.target_track.clone());
    let principal = if same_author {
        orig.principal.clone().or_else(|| {
            Some(Principal {
                actor_id: signer_actor_id.to_owned(),
                actor_type: if ws.human_actors.contains(signer_actor_id) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            })
        })
    } else {
        Some(Principal {
            actor_id: signer_actor_id.to_owned(),
            actor_type: if ws.human_actors.contains(signer_actor_id) {
                ActorType::Human
            } else {
                ActorType::Agent
            },
            delegated_by: "ket-operator".to_string(),
            session_id: None,
        })
    };

    let mut patch = CausalPatch {
        metadata: orig.metadata.clone(),
        id: new_id,
        author: signer_actor_id.to_owned(),
        intent,
        goal_id: orig.goal_id.clone(),
        base_frontier,
        parents,
        assumes: orig.assumes.clone(),
        mutates: orig.mutates.clone(),
        witnesses: orig.witnesses.clone(),
        principal,
        signature: None,
        read_deps: orig.read_deps.clone(),
        removed_witnesses: orig.removed_witnesses.clone(),
        co_signed: false,
        authorization: None,
    };
    patch.authorization = Some(LandingAuthorization {
        version: 1,
        patch_digest_sha512: patch_digest_sha512(&patch)?,
        workspace_id: ws.workspace_id(),
        target_track,
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    });
    signer.sign_reconciled_patch(&mut patch, &orig.id, remote_snapshot)?;
    Ok(patch)
}

#[allow(clippy::too_many_arguments)]
fn authorize_pulled_v2_entry_with_tracks(
    ws: &KetWorkspaceServer,
    tracks: &TrackManager,
    graph: &SemanticGraph,
    entry: &AuditLogEntry,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    combined_crls: &[SignedCrl],
    excised: &BTreeSet<String>,
) -> Result<()> {
    let Some(envelope) = entry.envelope() else {
        return Ok(());
    };
    let header = &envelope.header;
    if is_actor_revoked_for_pull(ws, combined_crls, &header.author) {
        return Err(format!(
            "Incoming change set '{}' author '{}' is revoked",
            envelope.change_set_id, header.author
        ));
    }
    if let Some(ref principal) = header.principal {
        if is_actor_revoked_for_pull(ws, combined_crls, &principal.actor_id)
            || (!principal.delegated_by.is_empty()
                && is_actor_revoked_for_pull(ws, combined_crls, &principal.delegated_by))
        {
            return Err(format!(
                "Incoming change set '{}' principal or delegator is revoked",
                envelope.change_set_id
            ));
        }
    }
    for cosig in &envelope.cosignatures {
        if is_actor_revoked_for_pull(ws, combined_crls, &cosig.payload.cosigner_id) {
            return Err(format!(
                "Incoming change set '{}' co-signer '{}' is revoked",
                envelope.change_set_id, cosig.payload.cosigner_id
            ));
        }
    }

    let target_track = header.authorization_context.target_track.as_str();
    let track_requires_approval = tracks
        .tracks
        .get(target_track)
        .is_some_and(|t| t.require_approval);
    let extra_protected = ws.tests.configured_spec_files();

    let (author_policy, author_requires_approval) =
        if let Some(cert) = verified_certs.get(&header.author) {
            let pol = policy_from_sync_cert(cert, ws.policies.get(&header.author));
            let req_app = ws.access.require_approval.contains(&header.author)
                || cert.scope.as_ref().is_some_and(|s| s.require_approval);
            (pol, req_app)
        } else if let Some(pol) = ws.policies.get(&header.author) {
            (
                pol.clone(),
                ws.access.require_approval.contains(&header.author),
            )
        } else {
            (
                CapabilityPolicy::default(),
                ws.access.require_approval.contains(&header.author),
            )
        };

    let patches = entry.causal_patches();
    let mut needs_independent_cosign =
        header.application_constraints.requires_independent_cosign
            || author_requires_approval
            || track_requires_approval;

    for patch in &patches {
        if excised.contains(&patch.id) {
            continue;
        }
        if patch.co_signed {
            needs_independent_cosign = true;
        }
        if let Some(cert) = verified_certs.get(&header.author) {
            if let Some(ref scope) = cert.scope {
                scope.check_goal(patch)?;
                if !allows_pattern(&scope.allowed_tracks, target_track) {
                    return Err(format!(
                        "Synced change-set patch '{}' targets track '{target_track}' outside author certificate scope",
                        patch.id
                    ));
                }
                if !cert_covers_patch_modules_in_graph(graph, cert, patch) {
                    return Err(format!(
                        "Synced change-set patch '{}' mutates module outside author certificate scope",
                        patch.id
                    ));
                }
            }
        }
        let touched = touched_targets_in_graph(graph, patch);
        let decision =
            authorize_patch_with_context(&author_policy, patch, &extra_protected, &touched);
        if decision != AuthDecision::Allowed {
            return Err(format!(
                "Capability policy rejected synced change-set patch '{}': {decision:?}",
                patch.id
            ));
        }
    }

    if needs_independent_cosign {
        if envelope.cosignatures.is_empty() {
            return Err(format!(
                "Synced change set '{}' requires an independent co-signer",
                envelope.change_set_id
            ));
        }
        let mut any_cosigner_authorized = false;
        for cosig in &envelope.cosignatures {
            let cid = &cosig.payload.cosigner_id;
            if cid == &header.author {
                return Err(format!(
                    "SELF_COSIGN_FORBIDDEN: change set '{}' co-signer equals author",
                    envelope.change_set_id
                ));
            }
            if let (Some(ak), Some(ck)) = (keys.get(&header.author), keys.get(cid)) {
                if ak.public_key_b64 == ck.public_key_b64 {
                    return Err(format!(
                        "COSIGNER_KEY_ALIAS_FORBIDDEN: change set '{}' co-signer shares author public key",
                        envelope.change_set_id
                    ));
                }
            }
            let cosigner_policy = if let Some(cert) = verified_certs.get(cid) {
                policy_from_sync_cert(cert, ws.policies.get(cid))
            } else {
                ws.policies.get(cid).cloned().unwrap_or_default()
            };
            let mut covers_all = true;
            for patch in &patches {
                if excised.contains(&patch.id) {
                    continue;
                }
                if let Some(cert) = verified_certs.get(cid) {
                    if !cert_covers_patch_modules_in_graph(graph, cert, patch) {
                        covers_all = false;
                        break;
                    }
                }
                let touched = touched_targets_in_graph(graph, patch);
                if authorize_cosigner_with_context(
                    &author_policy,
                    author_requires_approval,
                    cid,
                    &cosigner_policy,
                    patch,
                    target_track,
                    track_requires_approval,
                    &extra_protected,
                    &touched,
                )
                .is_err()
                {
                    covers_all = false;
                    break;
                }
            }
            if covers_all {
                any_cosigner_authorized = true;
                break;
            }
        }
        if !any_cosigner_authorized {
            return Err(format!(
                "Synced change set '{}' co-signer policy denied",
                envelope.change_set_id
            ));
        }
    }
    Ok(())
}

fn is_actor_revoked_for_reconcile(
    ws: &KetWorkspaceServer,
    combined_crls: &[SignedCrl],
    full_excised_actors: &BTreeSet<&str>,
    actor: &str,
    now: u64,
) -> bool {
    is_actor_revoked_for_pull(ws, combined_crls, actor)
        || full_excised_actors.contains(actor)
        || combined_crls.iter().any(|crl| {
            crl.entries
                .iter()
                .any(|e| e.actor_id.as_deref() == Some(actor) && now >= e.revoked_at)
        })
}

fn is_cert_id_revoked(ws: &KetWorkspaceServer, crls: &[SignedCrl], cert_id: &str) -> bool {
    ws.revoked_cert_ids.iter().any(|r| r == cert_id)
        || crls
            .iter()
            .any(|crl| crl.entries.iter().any(|e| e.cert_id == cert_id))
}

#[allow(clippy::too_many_arguments)]
fn verify_referenced_cert_for_reconcile(
    ws: &KetWorkspaceServer,
    cert_id: &str,
    expected_actor: &str,
    combined_issued_certs: &BTreeMap<String, ShortLivedCert>,
    all_certs_slice: &[ShortLivedCert],
    combined_crls: &[SignedCrl],
    now: u64,
    out_certs: &mut BTreeMap<String, ShortLivedCert>,
) -> Result<()> {
    if is_cert_id_revoked(ws, combined_crls, cert_id) {
        return Err(format!(
            "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: certificate '{cert_id}' for '{expected_actor}' is revoked"
        ));
    }
    let cert = combined_issued_certs.get(cert_id).ok_or_else(|| {
        format!(
            "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: certificate '{cert_id}' referenced by '{expected_actor}' is not available"
        )
    })?;
    if cert.actor_id != expected_actor {
        return Err(format!(
            "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: certificate '{cert_id}' subject '{}' disagrees with '{expected_actor}'",
            cert.actor_id
        ));
    }
    if now < cert.not_before || now > cert.not_after {
        return Err(format!(
            "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: certificate '{cert_id}' for '{expected_actor}' is expired or not yet valid"
        ));
    }
    if !ws.trusted_cas.is_empty() {
        verify_cert_chain_with_crl(
            &ws.trusted_cas,
            &ws.revoked_cert_ids,
            combined_crls,
            now,
            cert,
            all_certs_slice,
        )
        .map_err(|e| format!("MIXED_RECONCILIATION_AUTHORIZATION_DENIED: {e}"))?;
    }
    out_certs.insert(expected_actor.to_owned(), cert.clone());
    Ok(())
}

fn validate_v2_entry_certs_for_reconcile(
    ws: &KetWorkspaceServer,
    entry: &AuditLogEntry,
    base_verified_certs: &BTreeMap<String, ShortLivedCert>,
    combined_issued_certs: &BTreeMap<String, ShortLivedCert>,
    combined_crls: &[SignedCrl],
    now: u64,
) -> Result<BTreeMap<String, ShortLivedCert>> {
    let mut effective_certs = base_verified_certs.clone();
    let Some(envelope) = entry.envelope() else {
        return Ok(effective_certs);
    };
    let all_certs: Vec<ShortLivedCert> = combined_issued_certs.values().cloned().collect();
    if let Some(cid) = envelope.header.authorization_context.cert_id.as_deref() {
        verify_referenced_cert_for_reconcile(
            ws,
            cid,
            &envelope.header.author,
            combined_issued_certs,
            &all_certs,
            combined_crls,
            now,
            &mut effective_certs,
        )?;
    }
    for cosig in &envelope.cosignatures {
        if let Some(cid) = cosig.payload.cosigner_cert_id.as_deref() {
            verify_referenced_cert_for_reconcile(
                ws,
                cid,
                &cosig.payload.cosigner_id,
                combined_issued_certs,
                &all_certs,
                combined_crls,
                now,
                &mut effective_certs,
            )?;
        }
    }
    Ok(effective_certs)
}

#[allow(clippy::too_many_arguments)]
fn check_reconciled_entry_conflicts_and_deps(
    entry: &AuditLogEntry,
    patches: &[CausalPatch],
    repo: &KetRepo,
    verified_excised: &BTreeSet<String>,
    remote_diverged_patch_ids: &BTreeSet<String>,
    remote_diverged_written_nodes: &BTreeMap<String, String>,
    remote_diverged_read_deps: &BTreeMap<String, String>,
) -> Result<()> {
    let entry_label = entry.change_set_id().map_or_else(
        || {
            patches
                .first()
                .map_or_else(|| "<empty>".to_owned(), |p| p.id.clone())
        },
        str::to_owned,
    );

    let intra_ids: BTreeSet<&str> = patches.iter().map(|p| p.id.as_str()).collect();
    let mut seen_intra_ids: BTreeSet<&str> = BTreeSet::new();
    let mut seen_intra_added_nodes: BTreeSet<&str> = BTreeSet::new();

    for patch in patches {
        for op in &patch.mutates {
            ket_core::validate_graph_op_paths(op, None)?;
            if let Some(br) = op.blob_ref() {
                br.validate()?;
            }
        }
        for parent in &patch.parents {
            if verified_excised.contains(parent) {
                return Err(format!(
                    "MIXED_RECONCILIATION_DEPENDENCY_ERROR: diverged entry '{entry_label}' patch '{}' depends on excised parent '{parent}'",
                    patch.id
                ));
            }
            if !repo.dag.parents_by_patch.contains_key(parent)
                && !seen_intra_ids.contains(parent.as_str())
            {
                let kind = if intra_ids.contains(parent.as_str()) {
                    "non-topological intra-change-set parent"
                } else {
                    "missing causal parent"
                };
                return Err(format!(
                    "MIXED_RECONCILIATION_DEPENDENCY_ERROR: diverged entry '{entry_label}' patch '{}' references {kind} '{parent}'",
                    patch.id
                ));
            }
        }

        for dep_node in &patch.read_deps {
            if let Some(remote_pid) = remote_diverged_written_nodes.get(dep_node) {
                return Err(format!(
                    "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' read_dep '{dep_node}' was concurrently modified by remote patch '{remote_pid}'",
                    patch.id
                ));
            }
            if repo.graph.get_node(dep_node).is_none()
                && !seen_intra_added_nodes.contains(dep_node.as_str())
            {
                return Err(format!(
                    "MIXED_RECONCILIATION_DEPENDENCY_ERROR: diverged entry '{entry_label}' patch '{}' read_dep node '{dep_node}' is missing in post-remote graph",
                    patch.id
                ));
            }
        }

        for op in &patch.mutates {
            let target_id = op.target_node_id();
            if let Some(remote_reader_pid) = remote_diverged_read_deps.get(target_id) {
                return Err(format!(
                    "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' mutates node '{target_id}' relied on by remote patch '{remote_reader_pid}' read_deps",
                    patch.id
                ));
            }
            match op {
                GraphOp::MutateBody { node_id, .. }
                | GraphOp::ChangeContract { node_id, .. }
                | GraphOp::ResolveSuperposition { node_id, .. }
                | GraphOp::RemoveNode { node_id } => {
                    if let Some(head) = repo.dag.last_body_writer_by_node.get(node_id) {
                        if remote_diverged_patch_ids.contains(&head.id) {
                            return Err(format!(
                                "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' collides with concurrent remote body/contract/removal patch '{}' on node '{node_id}'",
                                patch.id, head.id
                            ));
                        }
                    }
                    if matches!(op, GraphOp::RemoveNode { .. }) {
                        if let Some(remote_pid) = remote_diverged_written_nodes.get(node_id) {
                            return Err(format!(
                                "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' removes node '{node_id}' concurrently modified by remote patch '{remote_pid}'",
                                patch.id
                            ));
                        }
                    }
                }
                GraphOp::RenameSymbol { node_id, .. } => {
                    if let Some(head) = repo.dag.last_name_writer_by_node.get(node_id) {
                        if remote_diverged_patch_ids.contains(&head.id) {
                            return Err(format!(
                                "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' collides with concurrent remote rename/removal patch '{}' on node '{node_id}'",
                                patch.id, head.id
                            ));
                        }
                    }
                }
                GraphOp::MoveNode { node_id, .. } | GraphOp::SetProjection { node_id, .. } => {
                    if let Some(head) = repo.dag.last_module_writer_by_node.get(node_id) {
                        if remote_diverged_patch_ids.contains(&head.id) {
                            return Err(format!(
                                "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' collides with concurrent remote move/projection patch '{}' on node '{node_id}'",
                                patch.id, head.id
                            ));
                        }
                    }
                }
                GraphOp::AddNode { node } => {
                    if repo.graph.get_node(&node.id).is_some()
                        || seen_intra_added_nodes.contains(node.id.as_str())
                    {
                        return Err(format!(
                            "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' adds duplicate node ID '{}'",
                            patch.id, node.id
                        ));
                    }
                    if repo
                        .graph
                        .nodes
                        .values()
                        .any(|n| n.module == node.module && n.name == node.name)
                    {
                        return Err(format!(
                            "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' patch '{}' adds duplicate symbol '{}::{}'",
                            patch.id, node.module, node.name
                        ));
                    }
                    seen_intra_added_nodes.insert(node.id.as_str());
                }
            }
        }
        seen_intra_ids.insert(patch.id.as_str());
    }

    let dry = apply_patch_set(&repo.graph, patches);
    if !dry.superpositions.is_empty()
        || !dry.structural_conflicts.is_empty()
        || !dry.causal_conflicts.is_empty()
    {
        return Err(format!(
            "MIXED_RECONCILIATION_CONFLICT: diverged entry '{entry_label}' failed atomic conflict check ({} superposition(s), {} structural conflict(s), {} causal conflict(s))",
            dry.superpositions.len(),
            dry.structural_conflicts.len(),
            dry.causal_conflicts.len()
        ));
    }
    if let Some(envelope) = entry.envelope() {
        for inv in &envelope.header.application_constraints.persistent_invariants {
            for target_node in &inv.target_nodes {
                if dry.graph.get_node(target_node).is_none() {
                    return Err(format!(
                        "MIXED_RECONCILIATION_CONFLICT: diverged change set '{entry_label}' persistent invariant '{}' target node '{target_node}' is absent in reconciled graph",
                        inv.id
                    ));
                }
            }
        }
    }
    Ok(())
}

fn rechained_local_entry(
    local_entry: AuditLogEntry,
    new_index: usize,
    prev_hash: String,
) -> Result<AuditLogEntry> {
    match local_entry {
        AuditLogEntry::V1(orig) => {
            let entry_hash = PatchLogStore::compute_entry_hash(&prev_hash, &orig.patch)?;
            Ok(AuditLogEntry::V1(LogEntry {
                index: new_index,
                prev_hash,
                patch: orig.patch,
                entry_hash,
            }))
        }
        AuditLogEntry::V2(orig) => {
            let body = LogEntryV2Body {
                envelope: orig.envelope,
                index: new_index,
                members: orig.members,
            };
            let entry_hash = log_entry_v2_hash(&prev_hash, &body).map_err(|e| e.to_string())?;
            Ok(AuditLogEntry::V2(LogEntryV2 {
                schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
                index: new_index,
                prev_hash,
                entry_hash,
                envelope: body.envelope,
                members: body.members,
            }))
        }
        AuditLogEntry::V2Shredded(s) => Err(format!(
            "MIXED_RECONCILIATION_UNSUPPORTED: cannot reconcile diverged local crypto-shredded change set '{}' without full member payloads",
            s.envelope.change_set_id
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_diverged_mixed_entries(
    ws: &KetWorkspaceServer,
    expected_repo: &RepositoryBinding,
    effective_format_activation: Option<&FormatActivationRecord>,
    local_diverged: Vec<AuditLogEntry>,
    entries: &mut Vec<AuditLogEntry>,
    unique_patches: &mut BTreeSet<String>,
    unique_change_sets: &mut BTreeSet<String>,
    repo: &mut KetRepo,
    candidate_tracks: &mut TrackManager,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    combined_issued_certs: &BTreeMap<String, ShortLivedCert>,
    combined_crls: &[SignedCrl],
    verified_excised: &BTreeSet<String>,
    excision_records: &[ExcisionSyncRecord],
    remote_diverged_patches: &[CausalPatch],
) -> Result<usize> {
    let remote_diverged_patch_ids: BTreeSet<String> = remote_diverged_patches
        .iter()
        .map(|p| p.id.clone())
        .collect();
    let mut remote_diverged_written_nodes: BTreeMap<String, String> = BTreeMap::new();
    let mut remote_diverged_read_deps: BTreeMap<String, String> = BTreeMap::new();
    let mut remote_diverged_held_assumptions: Vec<(String, ket_core::Assumption)> = Vec::new();
    for rp in remote_diverged_patches {
        for op in &rp.mutates {
            remote_diverged_written_nodes
                .entry(op.target_node_id().to_string())
                .or_insert_with(|| rp.id.clone());
        }
        for dep in &rp.read_deps {
            remote_diverged_read_deps
                .entry(dep.clone())
                .or_insert_with(|| rp.id.clone());
        }
        for assumption in &rp.assumes {
            if repo.graph.check_assumption(assumption).is_ok() {
                remote_diverged_held_assumptions.push((rp.id.clone(), assumption.clone()));
            }
        }
    }
    let pre_reconcile_stale_consumers: BTreeSet<String> = repo
        .graph
        .collect_stale_assumption_conflicts(&repo.tip_patch_ids_at(&repo.frontier_id()))
        .into_iter()
        .map(|c| c.patch_id)
        .collect();

    let full_excised_actors: BTreeSet<&str> = excision_records
        .iter()
        .filter(|rec| !rec.is_selected_scope() && rec.goal_id.is_none())
        .map(|rec| rec.excised_actor.as_str())
        .collect();

    let default_landing = ws.default_landing_track();
    let now = unix_now();
    let mut reconciled_count = 0usize;

    for local_entry in local_diverged {
        for pid in local_entry.patch_ids() {
            if ws.excised_patch_ids.contains(&pid) {
                return Err(format!(
                    "MIXED_RECONCILIATION_UNSUPPORTED: cannot reconcile locally excised diverged patch '{pid}'"
                ));
            }
        }

        match &local_entry {
            AuditLogEntry::V2Shredded(s) => {
                return Err(format!(
                    "MIXED_RECONCILIATION_UNSUPPORTED: cannot reconcile diverged local crypto-shredded change set '{}' without full member payloads",
                    s.envelope.change_set_id
                ));
            }
            AuditLogEntry::V2(v2) => {
                if unique_change_sets.contains(&v2.envelope.change_set_id) {
                    let exact_dup = entries.iter().any(|existing| {
                        matches!(
                            existing,
                            AuditLogEntry::V2(ev2)
                                if ev2.envelope == v2.envelope && ev2.members == v2.members
                        )
                    });
                    if exact_dup {
                        continue;
                    }
                    return Err(format!(
                        "DUPLICATE_CHANGE_SET_ID: diverged local change set '{}' collides with a different remote entry",
                        v2.envelope.change_set_id
                    ));
                }
                for m in &v2.members {
                    if unique_patches.contains(&m.patch_id) {
                        return Err(format!(
                            "DUPLICATE_PATCH_ID: diverged local member patch '{}' already exists in remote history",
                            m.patch_id
                        ));
                    }
                }
            }
            AuditLogEntry::V1(v1) => {
                if unique_patches.contains(&v1.patch.id) {
                    let exact_dup = entries.iter().any(|existing| {
                        matches!(existing, AuditLogEntry::V1(ev1) if ev1.patch == v1.patch)
                    });
                    if exact_dup {
                        continue;
                    }
                    return Err(format!(
                        "DUPLICATE_PATCH_ID: diverged local patch '{}' collides with a different remote entry",
                        v1.patch.id
                    ));
                }
            }
        }

        let new_index = entries.len();
        let prev_hash = mixed_log_tip_hash(entries);
        if let Some(act) = effective_format_activation {
            verify_downgrade_guard(
                act.payload.activation_log_index,
                act.payload.min_write_protocol_version,
                new_index as u64,
                local_entry.protocol_version(),
            )
            .map_err(|e| {
                format!(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: diverged local v{} entry cannot be reconciled after format activation at index {}: {e}",
                    local_entry.protocol_version(),
                    act.payload.activation_log_index
                )
            })?;
        }

        let rechained = rechained_local_entry(local_entry, new_index, prev_hash)?;
        let patches = rechained.causal_patches();
        if patches.is_empty() {
            return Err("MIXED_RECONCILIATION_UNSUPPORTED: empty diverged audit entry".into());
        }

        let entry_verified_certs = validate_v2_entry_certs_for_reconcile(
            ws,
            &rechained,
            verified_certs,
            combined_issued_certs,
            combined_crls,
            now,
        )?;

        match &rechained {
            AuditLogEntry::V1(v1) => {
                let p = &v1.patch;
                let principal_actor = p.principal.as_ref().map(|pr| pr.actor_id.as_str());
                let delegator = p
                    .principal
                    .as_ref()
                    .map(|pr| pr.delegated_by.as_str())
                    .filter(|s| !s.is_empty());
                let cosigner = p.authorization.as_ref().and_then(|a| a.cosigner_id.as_deref());
                if is_actor_revoked_for_reconcile(
                    ws,
                    combined_crls,
                    &full_excised_actors,
                    &p.author,
                    now,
                ) || principal_actor.is_some_and(|a| {
                    is_actor_revoked_for_reconcile(ws, combined_crls, &full_excised_actors, a, now)
                }) || delegator.is_some_and(|d| {
                    is_actor_revoked_for_reconcile(ws, combined_crls, &full_excised_actors, d, now)
                }) || cosigner.is_some_and(|c| {
                    is_actor_revoked_for_reconcile(ws, combined_crls, &full_excised_actors, c, now)
                }) {
                    return Err(format!(
                        "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: diverged local patch '{}' author or co-signer is revoked or excised",
                        p.id
                    ));
                }
                let target_track = p
                    .authorization
                    .as_ref()
                    .map_or(default_landing.as_str(), |a| a.target_track.as_str());
                if !candidate_tracks.tracks.contains_key(target_track) {
                    return Err(format!(
                        "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: diverged local patch '{}' targets unknown track '{target_track}'",
                        p.id
                    ));
                }
                authorize_pulled_patch_with_tracks(
                    ws,
                    candidate_tracks,
                    &repo.graph,
                    p,
                    keys,
                    &entry_verified_certs,
                )
                .map_err(|e| format!("MIXED_RECONCILIATION_AUTHORIZATION_DENIED: {e}"))?;
                if let Err(violations) = ket_core::validate_patch_info_flow(&repo.graph, p, None) {
                    return Err(format!(
                        "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: {}",
                        ket_core::format_info_flow_violations(&violations)
                    ));
                }
            }
            AuditLogEntry::V2(v2) => {
                let env = &v2.envelope;
                let principal_actor = env.header.principal.as_ref().map(|pr| pr.actor_id.as_str());
                let delegator = env
                    .header
                    .principal
                    .as_ref()
                    .map(|pr| pr.delegated_by.as_str())
                    .filter(|s| !s.is_empty());
                if is_actor_revoked_for_reconcile(
                    ws,
                    combined_crls,
                    &full_excised_actors,
                    &env.header.author,
                    now,
                ) || principal_actor.is_some_and(|a| {
                    is_actor_revoked_for_reconcile(ws, combined_crls, &full_excised_actors, a, now)
                }) || delegator.is_some_and(|d| {
                    is_actor_revoked_for_reconcile(ws, combined_crls, &full_excised_actors, d, now)
                }) || env.cosignatures.iter().any(|c| {
                    is_actor_revoked_for_reconcile(
                        ws,
                        combined_crls,
                        &full_excised_actors,
                        &c.payload.cosigner_id,
                        now,
                    )
                }) {
                    return Err(format!(
                        "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: diverged change set '{}' involves a revoked or excised actor",
                        env.change_set_id
                    ));
                }
                let target_track = env.header.authorization_context.target_track.as_str();
                if !candidate_tracks.tracks.contains_key(target_track) {
                    return Err(format!(
                        "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: diverged change set '{}' targets unknown track '{target_track}'",
                        env.change_set_id
                    ));
                }
                authorize_pulled_v2_entry_with_tracks(
                    ws,
                    candidate_tracks,
                    &repo.graph,
                    &rechained,
                    keys,
                    &entry_verified_certs,
                    combined_crls,
                    verified_excised,
                )
                .map_err(|e| format!("MIXED_RECONCILIATION_AUTHORIZATION_DENIED: {e}"))?;
                let mut flow_graph = repo.graph.clone();
                for member_patch in &patches {
                    if let Err(violations) =
                        ket_core::validate_patch_info_flow(&flow_graph, member_patch, None)
                    {
                        return Err(format!(
                            "MIXED_RECONCILIATION_AUTHORIZATION_DENIED: {}",
                            ket_core::format_info_flow_violations(&violations)
                        ));
                    }
                    let step = apply_patch_set(&flow_graph, std::slice::from_ref(member_patch));
                    if step.structural_conflicts.is_empty()
                        && step.superpositions.is_empty()
                        && step.causal_conflicts.is_empty()
                    {
                        flow_graph = step.graph;
                    }
                }
            }
            AuditLogEntry::V2Shredded(_) => unreachable!(),
        }

        check_reconciled_entry_conflicts_and_deps(
            &rechained,
            &patches,
            repo,
            verified_excised,
            &remote_diverged_patch_ids,
            &remote_diverged_written_nodes,
            &remote_diverged_read_deps,
        )?;

        ket_lang::replay_frontier_batch_on_repo(&ws.registry, repo, &patches)
            .map_err(|e| format!("MIXED_RECONCILIATION_CONFLICT: {e}"))?;

        for (remote_pid, assumption) in &remote_diverged_held_assumptions {
            if let Err((reason, _, _)) = repo.graph.check_assumption(assumption) {
                return Err(format!(
                    "MIXED_RECONCILIATION_CONFLICT: diverged local entry invalidated remote patch '{remote_pid}' assumption: {reason}"
                ));
            }
        }
        let tip_ids = repo.tip_patch_ids_at(&repo.frontier_id());
        let new_stale: Vec<_> = repo
            .graph
            .collect_stale_assumption_conflicts(&tip_ids)
            .into_iter()
            .filter(|c| !pre_reconcile_stale_consumers.contains(&c.patch_id))
            .collect();
        if !new_stale.is_empty() {
            return Err(format!(
                "MIXED_RECONCILIATION_CONFLICT: diverged local entry introduced {} stale consumer assumption conflict(s): {}",
                new_stale.len(),
                new_stale[0].reason
            ));
        }

        let target_track = rechained
            .envelope()
            .map(|env| env.header.authorization_context.target_track.as_str())
            .or_else(|| {
                patches
                    .first()
                    .and_then(|p| p.authorization.as_ref().map(|a| a.target_track.as_str()))
            })
            .unwrap_or(default_landing.as_str())
            .to_string();
        let relink_registry = &ws.registry;
        for patch in &patches {
            candidate_tracks.record_patch(patch.clone());
            candidate_tracks
                .land_in_track_with(&target_track, patch.clone(), |g, p| {
                    let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
                    relink_registry.relink_incremental(g, &touched).map(|_| ())
                })
                .map_err(|e| format!("MIXED_RECONCILIATION_CONFLICT: track '{target_track}' landing failed: {e}"))?;
        }

        if let Some(cs_id) = rechained.change_set_id() {
            unique_change_sets.insert(cs_id.to_string());
        }
        for pid in rechained.patch_ids() {
            unique_patches.insert(pid);
        }
        entries.push(rechained);
        reconciled_count += 1;
    }

    if reconciled_count > 0 {
        let full_integrity = verify_mixed_audit_log_integrity(
            entries,
            Some(expected_repo),
            Some(keys),
            Some(combined_issued_certs),
            effective_format_activation,
        );
        if !full_integrity.ok {
            return Err(format!(
                "MIXED_RECONCILIATION_INTEGRITY_FAILED: {}",
                full_integrity.errors.join("\n")
            ));
        }
        if let Some(ver) = ws.run_custom_verifier_if_configured(
            &repo.graph,
            &repo.registered_witnesses.iter().cloned().collect::<Vec<_>>(),
        ) {
            if !ver.ok {
                return Err(format!(
                    "MIXED_RECONCILIATION_VERIFICATION_FAILED: reconciled mixed history failed verification ({} type error(s), {} witness failure(s))",
                    ver.type_errors.len(),
                    ver.witness_results.iter().filter(|w| !w.passed).count()
                ));
            }
        }
    }

    Ok(reconciled_count)
}

#[allow(clippy::too_many_arguments)]
fn pull_mixed_from_store_locked(
    ws: &mut KetWorkspaceServer,
    store: &impl RemoteStore,
    remote_key: &str,
    remote_snapshot: &VerifiedRemoteSnapshot,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    let inventory = &remote_snapshot.inventory;
    let crl = remote_snapshot.crl.as_ref();
    let local_version = if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
        Some(2)
    } else {
        None
    };
    verify_format_activation_ratchet(
        local_version,
        ws.format_activation.as_ref(),
        inventory.version,
        inventory.format_activation.as_ref(),
    )?;

    let merged_releases = crate::releases::merge(&ws.releases, &inventory.releases)?;

    let genesis: FrontierCheckpoint = store.get_json(&inventory.genesis)?;
    let latest: FrontierCheckpoint = store.get_json(&inventory.latest)?;
    let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
    if genesis.frontier_id != "F0"
        || genesis.log_entry_count != 0
        || genesis.frontier_index != 0
        || latest.log_entry_count != inventory.audit.len()
        || latest.frontier_id != format!("F{}", latest.frontier_index)
        || latest.frontier_index > latest.log_entry_count
    {
        return Err("invalid or older remote checkpoint".into());
    }
    if inventory.excision_epoch < local_excision_epoch
        || !inventory.excision_records.starts_with(&ws.excision_records)
    {
        return Err("remote would roll back local signed excision history".into());
    }
    if (!ws.genesis_graph.nodes.is_empty() || ws.audit_entry_count() > 0)
        && ws.genesis_graph.merkle_root_hex() != genesis.merkle_root_hex
    {
        return Err("unrelated Ket histories".into());
    }

    let local_entries = ws.audit_entries()?;
    let local_len = local_entries.len();
    let remote_len = inventory.audit.len();
    let has_new_excision = inventory.excision_epoch > local_excision_epoch;

    let mut common_prefix_len = 0usize;
    for (local, remote_hash) in local_entries.iter().zip(inventory.audit.iter()) {
        if audit_entry_digest(local)? == *remote_hash {
            common_prefix_len += 1;
        } else {
            break;
        }
    }
    if common_prefix_len == remote_len && local_len > remote_len && !has_new_excision {
        return Err("invalid or older remote checkpoint".into());
    }
    let is_diverged = common_prefix_len < local_len;
    if is_diverged && reconcile_mode == MixedReconcileMode::FailClosed {
        return Err(
            "MIXED_HISTORY_DIVERGED: diverged mixed v1/v2 history reconciliation is not supported over implicit pull; push or reconcile explicitly (pass --reconcile)"
                .into(),
        );
    }

    let effective_format_activation: Option<FormatActivationRecord> =
        match (ws.format_activation.as_ref(), inventory.format_activation.as_ref()) {
            (Some(local_act), Some(remote_act)) => {
                if local_act != remote_act {
                    return Err(
                        "CONFLICTING_FORMAT_ACTIVATION: local and remote have conflicting FormatActivationRecords; cannot reconcile diverged mixed history"
                            .into(),
                    );
                }
                if is_diverged && (local_act.payload.activation_log_index as usize) > common_prefix_len {
                    return Err(
                        "CONFLICTING_FORMAT_ACTIVATION: FormatActivationRecord is anchored after the divergence point"
                            .into(),
                    );
                }
                Some(remote_act.clone())
            }
            (None, Some(remote_act)) => Some(remote_act.clone()),
            (Some(local_act), None) => Some(local_act.clone()),
            (None, None) => None,
        };

    let mut stats = Transfer {
        frontier: latest.frontier_id.clone(),
        ..Transfer::default()
    };

    let local_diverged: Vec<AuditLogEntry> = if is_diverged {
        local_entries[common_prefix_len..].to_vec()
    } else {
        Vec::new()
    };
    let mut entries: Vec<AuditLogEntry> = local_entries.into_iter().take(common_prefix_len).collect();
    let mut unique_patches = BTreeSet::new();
    let mut unique_change_sets = BTreeSet::new();
    for existing in &entries {
        if let Some(cs_id) = existing.change_set_id() {
            unique_change_sets.insert(cs_id.to_string());
        }
        for pid in existing.patch_ids() {
            unique_patches.insert(pid);
        }
    }

    let mut pulled_entry_blobs = Vec::new();
    for hash in &inventory.audit[common_prefix_len..] {
        let raw = store.get_bytes(hash, "json")?;
        let entry = parse_audit_log_object(&raw)?;
        if let Some(cs_id) = entry.change_set_id() {
            if !unique_change_sets.insert(cs_id.to_string()) {
                return Err(format!("duplicate remote changeSetId '{cs_id}'"));
            }
        }
        for patch in entry.causal_patches() {
            if patch
                .principal
                .as_ref()
                .is_some_and(|p| p.actor_id != patch.author)
            {
                return Err(format!(
                    "Incoming patch '{}' principal.actor_id disagrees with patch.author",
                    patch.id
                ));
            }
            for op in &patch.mutates {
                ket_core::validate_graph_op_paths(op, None)?;
                if let Some(br) = op.blob_ref() {
                    br.validate()?;
                    pulled_entry_blobs.push(br.clone());
                }
            }
            if !unique_patches.insert(patch.id.clone()) {
                return Err(format!("duplicate remote patch ID '{}'", patch.id));
            }
        }
        entries.push(entry);
        stats.new_entries += 1;
    }

    store.download_blob_refs(ws, &pulled_entry_blobs, &mut stats)?;

    let mut combined_crls = ws.signed_crls.clone();
    if let Some(c) = crl {
        combined_crls.push(c.clone());
    }

    let mut combined_issued_certs = ws.access.issued_certs.clone();
    for cert in verified_certs.values() {
        combined_issued_certs.insert(cert.cert_id.clone(), cert.clone());
    }
    for cert in &inventory.certs {
        combined_issued_certs
            .entry(cert.cert_id.clone())
            .or_insert_with(|| cert.clone());
    }

    let expected_repo = RepositoryBinding::from_genesis_root(genesis.merkle_root_hex.clone())
        .map_err(err)?;
    let integrity = verify_mixed_audit_log_integrity(
        &entries,
        Some(&expected_repo),
        Some(keys),
        Some(&combined_issued_certs),
        inventory.format_activation.as_ref(),
    );
    if !integrity.ok {
        return Err(integrity.errors.join("\n"));
    }

    if let Some(ref act) = inventory.format_activation {
        if is_actor_revoked_for_pull(ws, &combined_crls, &act.payload.authorized_by) {
            return Err("FormatActivationRecord signer is revoked".into());
        }
    }

    let initial = store
        .download_checkpoint(ws, &genesis, &mut stats)?
        .with_project_root(&ws.source_dir)
        .with_store_root(&ws.store_root);

    let verified_excised = verify_excision_sync_records_mixed(
        &initial,
        &entries,
        inventory.excision_epoch,
        &inventory.excision_records,
        keys,
        |signer_id| {
            if is_actor_revoked_for_pull(ws, &combined_crls, signer_id) {
                return false;
            }
            if let Some(cert) = verified_certs.get(signer_id) {
                policy_from_sync_cert(cert, ws.policies.get(signer_id)).can_excise_actors
            } else {
                ws.policies
                    .get(signer_id)
                    .is_some_and(|p| p.can_excise_actors)
            }
        },
    )?;

    if !inventory.goals.is_empty() {
        let catalog: BTreeMap<String, CausalPatch> = entries
            .iter()
            .flat_map(AuditLogEntry::causal_patches)
            .map(|p| (p.id.clone(), p))
            .collect();
        inventory.validate_goals(&catalog, &verified_excised, keys, &genesis.merkle_root_hex)?;
    }

    let mut goals_to_install = Vec::new();
    for (id, g) in &inventory.goals {
        if let Some(local) = ws.goals.get(id) {
            if g.succeeds(local) {
                goals_to_install.push(g.clone());
            } else if !(is_diverged && local.succeeds(g)) {
                return Err(format!("Divergent Goal {id}"));
            }
        } else {
            goals_to_install.push(g.clone());
        }
    }

    let mut candidate_tracks =
        TrackManager::from_config(initial.clone(), &ws.effective_tracks_config())?;
    if let Some(ref track_cfg) = inventory.tracks {
        track_cfg.validate()?;
        if !track_cfg.definitions.is_empty() {
            candidate_tracks.apply_config(track_cfg)?;
        }
    }

    for entry in &entries[common_prefix_len..] {
        match entry {
            AuditLogEntry::V1(v1) => {
                if verified_excised.contains(&v1.patch.id) {
                    continue;
                }
                let principal_actor = v1.patch.principal.as_ref().map(|p| p.actor_id.as_str());
                let delegator = v1
                    .patch
                    .principal
                    .as_ref()
                    .map(|p| p.delegated_by.as_str())
                    .filter(|s| !s.is_empty());
                let cosigner = v1
                    .patch
                    .authorization
                    .as_ref()
                    .and_then(|a| a.cosigner_id.as_deref());
                if is_actor_revoked_for_pull(ws, &combined_crls, &v1.patch.author)
                    || principal_actor
                        .is_some_and(|a| is_actor_revoked_for_pull(ws, &combined_crls, a))
                    || delegator.is_some_and(|d| is_actor_revoked_for_pull(ws, &combined_crls, d))
                    || cosigner.is_some_and(|c| is_actor_revoked_for_pull(ws, &combined_crls, c))
                {
                    return Err("Incoming patch signed or co-signed by a revoked actor".into());
                }
            }
            AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => {
                if let Some(env) = entry.envelope() {
                    if is_actor_revoked_for_pull(ws, &combined_crls, &env.header.author) {
                        return Err("Incoming change set authored by a revoked actor".into());
                    }
                    for cosig in &env.cosignatures {
                        if is_actor_revoked_for_pull(ws, &combined_crls, &cosig.payload.cosigner_id)
                        {
                            return Err("Incoming change set co-signed by a revoked actor".into());
                        }
                    }
                }
            }
        }
    }

    let graph = store.download_checkpoint(ws, &latest, &mut stats)?;
    let mut repo = KetRepo::new(initial.clone(), vec![]);

    let mut patch_stream: Vec<(usize, CausalPatch)> = Vec::new();
    for (entry_idx, entry) in entries.iter().enumerate() {
        for patch in entry.causal_patches() {
            if !verified_excised.contains(&patch.id) {
                patch_stream.push((entry_idx, patch));
            }
        }
    }
    let mut remote_diverged_patches: Vec<CausalPatch> = Vec::new();
    let mut patch_iter = patch_stream.into_iter();
    let mut authorized_v2_indices = BTreeSet::new();
    for index in 1..=latest.frontier_index {
        let id = format!("F{index}");
        let tips = inventory
            .frontier_tips
            .get(&id)
            .filter(|tips| !tips.is_empty())
            .ok_or_else(|| format!("missing remote frontier {id}"))?;
        if !is_diverged
            && !has_new_excision
            && index <= ws.repo.frontier_index
            && ws.repo.tip_patch_ids_at(&id) != *tips
        {
            return Err(format!("remote rewrites frontier {id}"));
        }
        let mut batch = Vec::with_capacity(tips.len());
        for patch_id in tips {
            let (entry_idx, patch) = patch_iter
                .next()
                .filter(|(_, p)| p.id == *patch_id)
                .ok_or_else(|| format!("inconsistent remote frontier {id}"))?;
            if entry_idx >= common_prefix_len {
                match &entries[entry_idx] {
                    AuditLogEntry::V1(_) => {
                        authorize_pulled_patch_with_tracks(
                            ws,
                            &candidate_tracks,
                            &repo.graph,
                            &patch,
                            keys,
                            verified_certs,
                        )?;
                    }
                    AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => {
                        if authorized_v2_indices.insert(entry_idx) {
                            authorize_pulled_v2_entry_with_tracks(
                                ws,
                                &candidate_tracks,
                                &repo.graph,
                                &entries[entry_idx],
                                keys,
                                verified_certs,
                                &combined_crls,
                                &verified_excised,
                            )?;
                        }
                    }
                }
                remote_diverged_patches.push(patch.clone());
            }
            batch.push(patch);
        }
        ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut repo, &batch)?;
    }
    if patch_iter.next().is_some() || graph != repo.graph {
        return Err("signed history does not reproduce checkpoint".into());
    }

    let remote_synced_frontier = repo.frontier_id();

    for entry in &entries {
        for patch in entry.causal_patches() {
            candidate_tracks.record_patch(patch);
        }
    }
    if inventory.track_heads.is_empty() {
        let default_landing = ws.default_landing_track();
        for entry in &entries {
            let entry_track = entry
                .envelope()
                .map(|env| env.header.authorization_context.target_track.as_str());
            for patch in entry.causal_patches() {
                if !verified_excised.contains(&patch.id) {
                    let target_track = entry_track
                        .or_else(|| patch.authorization.as_ref().map(|a| a.target_track.as_str()))
                        .filter(|name| candidate_tracks.tracks.contains_key(*name))
                        .unwrap_or(default_landing.as_str())
                        .to_string();
                    let relink_registry = &ws.registry;
                    candidate_tracks
                        .land_in_track_with(&target_track, patch, |g, p| {
                            let touched =
                                ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
                            relink_registry.relink_incremental(g, &touched).map(|_| ())
                        })?;
                }
            }
        }
    } else {
        let committed_ids: BTreeSet<String> = entries
            .iter()
            .flat_map(AuditLogEntry::patch_ids)
            .collect();
        for (track_name, head_ids) in &inventory.track_heads {
            if !candidate_tracks.tracks.contains_key(track_name) {
                return Err(format!(
                    "Synced track_heads references unknown track '{track_name}'"
                ));
            }
            for pid in head_ids {
                if !committed_ids.contains(pid) || verified_excised.contains(pid) {
                    return Err(format!(
                        "Synced track_heads for '{track_name}' references unknown or excised patch '{pid}'"
                    ));
                }
            }
            let relink_registry = &ws.registry;
            let _ = candidate_tracks.materialize_graph_with(head_ids, |g, p| {
                let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
                relink_registry.relink_incremental(g, &touched).map(|_| ())
            })?;
            if let Some(track_state) = candidate_tracks.tracks.get_mut(track_name) {
                if track_state.patch_ids != *head_ids {
                    track_state.patch_ids.clone_from(head_ids);
                    track_state.frontier_index = head_ids.len();
                }
            }
        }
    }
    if has_new_excision {
        candidate_tracks.excise_patches(&verified_excised);
    }

    if is_diverged {
        stats.reconciled_entries = reconcile_diverged_mixed_entries(
            ws,
            &expected_repo,
            effective_format_activation.as_ref(),
            local_diverged,
            &mut entries,
            &mut unique_patches,
            &mut unique_change_sets,
            &mut repo,
            &mut candidate_tracks,
            keys,
            verified_certs,
            &combined_issued_certs,
            &combined_crls,
            &verified_excised,
            &inventory.excision_records,
            &remote_diverged_patches,
        )?;
    }

    let tip_ids = repo.tip_patch_ids_at(&repo.frontier_id());
    repo.active_causal_conflicts = repo.graph.collect_stale_assumption_conflicts(&tip_ids);
    if ws.genesis_graph != initial {
        ws.object_store.write_checkpoint_locked(
            Some("genesis"),
            "F0",
            0,
            0,
            &initial,
            None,
            None,
        )?;
        ws.genesis_graph = initial;
    }
    for g in goals_to_install {
        ws.install_goal(g);
    }
    candidate_tracks.proposals = std::mem::take(&mut ws.tracks.proposals);
    if !candidate_tracks.proposals.is_empty() {
        candidate_tracks.refresh_all_proposals();
    }
    ws.tracks = candidate_tracks;
    if inventory
        .tracks
        .as_ref()
        .is_some_and(|cfg| !cfg.definitions.is_empty())
    {
        ws.tracks_config = Some(ws.tracks.to_config());
    }

    if has_new_excision {
        for rec in &inventory.excision_records[ws.excision_records.len()..] {
            let reason_label = rec
                .reason
                .as_deref()
                .map_or_else(
                    || format!("Synced excision of {}", rec.excised_actor),
                    |r| format!("Synced excision epoch {}: {r}", rec.epoch),
                );
            for pid in &rec.excised_patch_ids {
                ws.finality.excise_compromised(pid, &reason_label);
            }
            for qid in &rec.quarantined_dependent_ids {
                let q_reason = format!(
                    "Quarantined unsafe dependent from synced excision epoch {}",
                    rec.epoch
                );
                ws.finality.excise_compromised(qid, &q_reason);
                let author = entries
                    .iter()
                    .flat_map(AuditLogEntry::causal_patches)
                    .find(|p| p.id == *qid)
                    .map_or_else(String::new, |p| p.author);
                ws.restrictions.held.insert(qid.clone(), author.clone());
                if !ws.quarantined_patches.iter().any(|q| q.patch_id == *qid) {
                    ws.quarantined_patches.push(crate::workspace::QuarantinedPatch {
                        patch_id: qid.clone(),
                        author,
                        reason: q_reason,
                        quarantined_at: rec.timestamp,
                    });
                }
            }
        }
        ws.excised_patch_ids.clone_from(&verified_excised);
        ws.excision_records.clone_from(&inventory.excision_records);
    }
    for (id, cert) in verified_certs {
        ws.keys
            .keys
            .entry(id.clone())
            .or_insert_with(|| ActorKeyPair {
                actor_id: id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            });
    }
    ws.releases = merged_releases;
    ws.install_synced_mixed_history(entries, effective_format_activation, repo)?;
    ws.refresh_plugins()?;
    ws.record_remote_sync_anchor(
        remote_key,
        inventory.audit.clone(),
        inventory.excision_epoch,
        inventory.latest.clone(),
        Some(remote_synced_frontier),
        Some(unix_now()),
        Some(inventory.version),
        inventory.format_activation.clone(),
    );

    stats.frontier = ws.repo.frontier_id();
    stats.superpositions = ws.repo.active_superpositions.len();
    stats.conflicts = ws.repo.active_causal_conflicts.len();
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn pull_from_store_locked(
    ws: &mut KetWorkspaceServer,
    store: &impl RemoteStore,
    remote_key: &str,
    remote_snapshot: &VerifiedRemoteSnapshot,
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    signing_mode: &SyncSigningMode,
    reconcile_mode: MixedReconcileMode,
) -> Result<Transfer> {
    let inventory = &remote_snapshot.inventory;
    let crl = remote_snapshot.crl.as_ref();
    ws.check_remote_sync_anchor(remote_key, inventory)?;
    let local_version = if ws.has_v2_audit_entries() || ws.format_activation.is_some() {
        Some(2)
    } else {
        None
    };
    verify_format_activation_ratchet(
        local_version,
        ws.format_activation.as_ref(),
        inventory.version,
        inventory.format_activation.as_ref(),
    )?;
    if inventory.version == 2
        || inventory.format_activation.is_some()
        || ws.has_v2_audit_entries()
        || ws.format_activation.is_some()
    {
        return pull_mixed_from_store_locked(
            ws,
            store,
            remote_key,
            remote_snapshot,
            keys,
            verified_certs,
            reconcile_mode,
        );
    }
    let merged_releases = crate::releases::merge(&ws.releases, &inventory.releases)?;
    for (id, digest) in &inventory.required_plugins {
        if ws.auto_install_plugins && !ws.external_plugins.iter().any(|p| p.id == *id) {
            let manager = crate::plugins::Manager::open()?;
            let mut lock = crate::plugins::Lock::read(&ws.store_root)?;
            lock.add(manager.select(id, Some(digest))?);
            let pins = manager.resolve(&lock, crate::plugins::offline())?;
            let pin = pins
                .into_iter()
                .find(|pin| pin.id == *id)
                .ok_or("Missing language capability")?;
            lock.save(&ws.store_root)?;
            ws.invalidate_relinked_tip();
            crate::plugins::register(
                std::sync::Arc::get_mut(&mut ws.registry).ok_or("Plugin registry in use")?,
                &ws.store_root,
                std::slice::from_ref(&pin),
                false,
            )?;
            ws.invalidate_discovered_witnesses_cache();
            ws.external_plugins.push(pin);
        }
        let pin = ws.external_plugins.iter()
            .find(|pin| pin.id == *id && pin.expected_sha512 == *digest)
            .ok_or_else(|| format!("Required plugin {id:?} (SHA-512 {digest:?}) missing. Install locally and pass --plugin-pin FILE to ket clone"))?;
        ket_lang::verify_external_plugin_digest(pin)?;
    }
    let genesis: FrontierCheckpoint = store.get_json(&inventory.genesis)?;
    let latest: FrontierCheckpoint = store.get_json(&inventory.latest)?;
    let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
    if genesis.frontier_id != "F0"
        || genesis.log_entry_count != 0
        || genesis.frontier_index != 0
        || latest.log_entry_count != inventory.audit.len()
        || latest.frontier_id != format!("F{}", latest.frontier_index)
        || latest.frontier_index > latest.log_entry_count
    {
        return Err("invalid or older remote checkpoint".into());
    }
    if inventory.excision_epoch < local_excision_epoch
        || !inventory.excision_records.starts_with(&ws.excision_records)
    {
        return Err("remote would roll back local signed excision history".into());
    }
    if (!ws.genesis_graph.nodes.is_empty() || !ws.log.entries.is_empty())
        && ws.genesis_graph.merkle_root_hex() != genesis.merkle_root_hex
    {
        return Err("unrelated Ket histories".into());
    }

    let local_len = ws.log.entries.len();
    let remote_len = inventory.audit.len();
    let has_new_excision = inventory.excision_epoch > local_excision_epoch;

    let mut common_prefix_len = 0usize;
    for (local, remote_hash) in ws.log.entries.iter().zip(inventory.audit.iter()) {
        if digest(&encode(local)?) == *remote_hash {
            common_prefix_len += 1;
        } else {
            break;
        }
    }

    let mut combined_crls = ws.signed_crls.clone();
    if let Some(c) = crl {
        combined_crls.push(c.clone());
    }
    let validate_releases = |history: &crate::range::History<'_>| -> Result<()> {
        for (_, label, proof) in crate::releases::additions(&ws.releases, &merged_releases) {
            let actor = &proof.issuer;
            let authorized = verified_certs.get(actor).map_or_else(
                || {
                    ws.policies.get(actor).map_or_else(
                        || ws.keys.get(actor).is_some() && !ws.release_trust_roots.is_empty(),
                        |p| p.can_manage_policy,
                    )
                },
                |cert| policy_from_sync_cert(cert, ws.policies.get(actor)).can_manage_policy,
            );
            if !authorized || is_actor_revoked_for_pull(ws, &combined_crls, actor) {
                return Err("Unauthorized release issuer; enroll the issuer or clone with --release-root PUBLIC_KEY".into());
            }
            if !matches!(
                proof.trust(&ws.release_trust_roots),
                Some(
                    ket_crypto::ReleaseTrustRootStatus::Active
                        | ket_crypto::ReleaseTrustRootStatus::Archived
                )
            ) {
                return Err(
                    "Untrusted release signer; supply an independent --release-root at clone"
                        .into(),
                );
            }
            let record = &merged_releases[label];
            record.validate(label, keys)?;
            history.verify_release(record)?;
        }
        Ok(())
    };
    if common_prefix_len == remote_len && local_len > remote_len && !has_new_excision {
        if merged_releases != ws.releases {
            let mut history = ws.history()?;
            history.entries = &history.entries[..remote_len];
            validate_releases(&history)?;
            ws.releases = merged_releases;
            return Ok(Transfer {
                frontier: ws.repo.frontier_id(),
                ..Transfer::default()
            });
        }
        return Err("invalid or older remote checkpoint".into());
    }

    let is_diverged = common_prefix_len < local_len;
    let local_diverged: Vec<CausalPatch> = if is_diverged {
        ws.log
            .entries
            .iter()
            .skip(common_prefix_len)
            .filter(|e| !ws.excised_patch_ids.contains(&e.patch.id))
            .map(|e| e.patch.clone())
            .collect()
    } else {
        Vec::new()
    };

    if is_diverged {
        for orig in &local_diverged {
            resolve_reconciliation_signer(ws, orig, signing_mode)?;
        }
    }

    let mut stats = Transfer {
        frontier: latest.frontier_id.clone(),
        ..Transfer::default()
    };
    let prefix_entries: Vec<LogEntry> = ws
        .log
        .entries
        .iter()
        .take(common_prefix_len)
        .cloned()
        .collect();
    let mut log = PatchLogStore::from_entries(ws.log.path.clone(), prefix_entries);
    let mut unique = BTreeSet::new();
    for entry in &log.entries {
        if !unique.insert(entry.patch.id.clone()) {
            return Err("duplicate remote patch ID".into());
        }
    }
    for hash in &inventory.audit[common_prefix_len..] {
        let entry: LogEntry = store.get_json(hash)?;
        if entry
            .patch
            .principal
            .as_ref()
            .is_some_and(|p| p.actor_id != entry.patch.author)
        {
            return Err(format!(
                "Incoming patch '{}' principal.actor_id disagrees with patch.author",
                entry.patch.id
            ));
        }
        if entry.patch.co_signed && entry.patch.authorization.is_none() {
            return Err(format!(
                "Incoming patch '{}' sets co_signed without LandingAuthorization",
                entry.patch.id
            ));
        }
        for op in &entry.patch.mutates {
            ket_core::validate_graph_op_paths(op, None)?;
            if let Some(br) = op.blob_ref() {
                br.validate()?;
            }
        }
        if !unique.insert(entry.patch.id.clone()) {
            return Err("duplicate remote patch ID".into());
        }
        log.entries.push(entry);
        stats.new_entries += 1;
    }

    let mut pulled_entry_blobs = Vec::new();
    for entry in &log.entries[common_prefix_len..] {
        for op in &entry.patch.mutates {
            if let Some(br) = op.blob_ref() {
                pulled_entry_blobs.push(br.clone());
            }
        }
    }
    store.download_blob_refs(ws, &pulled_entry_blobs, &mut stats)?;

    let report = log.verify_integrity(Some(keys));
    if !report.ok {
        return Err(report.errors.join("\n"));
    }
    let initial = store
        .download_checkpoint(ws, &genesis, &mut stats)?
        .with_project_root(&ws.source_dir)
        .with_store_root(&ws.store_root);
    let verified_excised = verify_excision_sync_records(
        &initial,
        log.entries.try_as_slice()?,
        inventory.excision_epoch,
        &inventory.excision_records,
        keys,
        |signer_id| {
            if is_actor_revoked_for_pull(ws, &combined_crls, signer_id) {
                return false;
            }
            if let Some(cert) = verified_certs.get(signer_id) {
                policy_from_sync_cert(cert, ws.policies.get(signer_id)).can_excise_actors
            } else {
                ws.policies
                    .get(signer_id)
                    .is_some_and(|p| p.can_excise_actors)
            }
        },
    )?;
    if !inventory.goals.is_empty() {
        let catalog = log
            .entries
            .iter()
            .map(|e| (e.patch.id.clone(), e.patch.clone()))
            .collect();
        inventory.validate_goals(&catalog, &verified_excised, keys, &genesis.merkle_root_hex)?;
    }
    for entry in &log.entries[common_prefix_len..] {
        if verified_excised.contains(&entry.patch.id) {
            continue;
        }
        let principal_actor = entry.patch.principal.as_ref().map(|p| p.actor_id.as_str());
        let delegator = entry
            .patch
            .principal
            .as_ref()
            .map(|p| p.delegated_by.as_str())
            .filter(|s| !s.is_empty());
        let cosigner = entry
            .patch
            .authorization
            .as_ref()
            .and_then(|a| a.cosigner_id.as_deref());
        if is_actor_revoked_for_pull(ws, &combined_crls, &entry.patch.author)
            || principal_actor.is_some_and(|a| is_actor_revoked_for_pull(ws, &combined_crls, a))
            || delegator.is_some_and(|d| is_actor_revoked_for_pull(ws, &combined_crls, d))
            || cosigner.is_some_and(|c| is_actor_revoked_for_pull(ws, &combined_crls, c))
        {
            return Err("Incoming patch signed or co-signed by a revoked actor".into());
        }
    }
    let history = crate::range::History {
        registry: &ws.registry,
        tracks: &ws.tracks,
        genesis: &initial,
        entries: log.entries.try_as_slice()?,
        tips: &inventory.frontier_tips,
        latest: latest.frontier_index,
        excised: &verified_excised,
    };
    validate_releases(&history)?;
    if is_diverged {
        for record in ws.releases.values() {
            history.verify_release(record)?;
        }
    }
    let graph = store.download_checkpoint(ws, &latest, &mut stats)?;
    let mut repo = KetRepo::new(initial.clone(), vec![]);
    let mut common_frontier_id = "F0".to_string();
    let mut entries = log
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !verified_excised.contains(&e.patch.id));
    for index in 1..=latest.frontier_index {
        let id = format!("F{index}");
        let tips = inventory
            .frontier_tips
            .get(&id)
            .filter(|tips| !tips.is_empty())
            .ok_or_else(|| format!("missing remote frontier {id}"))?;
        if !is_diverged
            && !has_new_excision
            && index <= ws.repo.frontier_index
            && ws.repo.tip_patch_ids_at(&id) != *tips
        {
            return Err(format!("remote rewrites frontier {id}"));
        }
        let mut batch = Vec::with_capacity(tips.len());
        let mut all_in_common_prefix = true;
        for patch_id in tips {
            let (entry_idx, entry) = entries
                .next()
                .filter(|(_, e)| e.patch.id == *patch_id)
                .ok_or_else(|| format!("inconsistent remote frontier {id}"))?;
            if entry_idx >= common_prefix_len {
                all_in_common_prefix = false;
                authorize_pulled_patch(ws, &repo.graph, &entry.patch, keys, verified_certs)?;
            }
            batch.push(entry.patch.clone());
        }
        ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut repo, &batch)?;
        if all_in_common_prefix {
            common_frontier_id = id;
        }
    }
    if entries.next().is_some() || graph != repo.graph {
        return Err("signed history does not reproduce checkpoint".into());
    }
    let tip_ids = repo.tip_patch_ids_at(&repo.frontier_id());
    repo.active_causal_conflicts = repo.graph.collect_stale_assumption_conflicts(&tip_ids);
    if ws.genesis_graph != initial {
        ws.object_store.write_checkpoint_locked(
            Some("genesis"),
            "F0",
            0,
            0,
            &initial,
            None,
            None,
        )?;
        ws.tracks.base_graph = initial.clone();
        ws.genesis_graph = initial;
    }
    for (id, g) in &inventory.goals {
        if ws.goals.get(id).is_some_and(|local| !g.succeeds(local)) {
            return Err(format!("Divergent Goal {id}"));
        }
        ws.install_goal(g.clone());
    }
    if let Some(ref track_cfg) = inventory.tracks {
        track_cfg.validate()?;
        if !track_cfg.definitions.is_empty() {
            ws.tracks.apply_config(track_cfg)?;
            ws.tracks_config = Some(ws.tracks.to_config());
        }
    }
    if is_diverged {
        for orig in &local_diverged {
            ws.finality.records.remove(&orig.id);
        }
        let active_cfg = ws.effective_tracks_config();
        let proposals = std::mem::take(&mut ws.tracks.proposals);
        ws.tracks = TrackManager::from_config(ws.genesis_graph.clone(), &active_cfg)?;
        ws.tracks.proposals = proposals;
        for entry in &log.entries {
            ws.tracks.record_patch(entry.patch.clone());
        }
    } else {
        for entry in &log.entries[common_prefix_len..] {
            ws.tracks.record_patch(entry.patch.clone());
        }
    }
    if inventory.track_heads.is_empty() {
        let default_landing = ws.default_landing_track();
        let entries_to_land = if is_diverged {
            &log.entries[..]
        } else {
            &log.entries[common_prefix_len..]
        };
        for entry in entries_to_land {
            if !verified_excised.contains(&entry.patch.id) {
                let target_track = entry
                    .patch
                    .authorization
                    .as_ref()
                    .map(|a| a.target_track.as_str())
                    .filter(|name| ws.tracks.tracks.contains_key(*name))
                    .unwrap_or(default_landing.as_str())
                    .to_string();
                if !has_new_excision {
                    ws.protect_transition(
                        &target_track,
                        std::slice::from_ref(&entry.patch.id),
                        None,
                    )?;
                }
                let relink_registry = &ws.registry;
                ws.tracks.land_in_track_with(
                    &target_track,
                    entry.patch.clone(),
                    |graph, patch| {
                        let touched =
                            ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                        relink_registry
                            .relink_incremental(graph, &touched)
                            .map(|_| ())
                    },
                )?;
            }
        }
    } else {
        let committed_ids: BTreeSet<&str> =
            log.entries.iter().map(|e| e.patch.id.as_str()).collect();
        for (track_name, head_ids) in &inventory.track_heads {
            if !ws.tracks.tracks.contains_key(track_name) {
                return Err(format!(
                    "Synced track_heads references unknown track '{track_name}'"
                ));
            }
            for pid in head_ids {
                if !committed_ids.contains(pid.as_str()) || verified_excised.contains(pid) {
                    return Err(format!(
                        "Synced track_heads for '{track_name}' references unknown or excised patch '{pid}'"
                    ));
                }
            }
            if !has_new_excision {
                let old = &ws.tracks.tracks[track_name].patch_ids;
                let incoming: Vec<_> = head_ids
                    .iter()
                    .filter(|id| !old.contains(id))
                    .cloned()
                    .collect();
                if !incoming.is_empty() {
                    ws.protect_transition(track_name, &incoming, None)?;
                }
            }
            ws.ensure_patch_catalog_hydrated()?;
            let relink_registry = &ws.registry;
            let _ = ws.tracks.materialize_graph_with(head_ids, |graph, patch| {
                let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                relink_registry
                    .relink_incremental(graph, &touched)
                    .map(|_| ())
            })?;
            if let Some(track_state) = ws.tracks.tracks.get_mut(track_name) {
                if track_state.patch_ids != *head_ids {
                    track_state.patch_ids.clone_from(head_ids);
                    track_state.frontier_index = head_ids.len();
                }
            }
        }
        if !ws.tracks.proposals.is_empty() {
            ws.tracks.refresh_all_proposals();
        }
    }
    if has_new_excision {
        for rec in &inventory.excision_records[ws.excision_records.len()..] {
            let reason_label = rec
                .reason
                .as_deref()
                .map_or_else(
                    || format!("Synced excision of {}", rec.excised_actor),
                    |r| format!("Synced excision epoch {}: {r}", rec.epoch),
                );
            for pid in &rec.excised_patch_ids {
                ws.finality.excise_compromised(pid, &reason_label);
            }
            for qid in &rec.quarantined_dependent_ids {
                let q_reason = format!(
                    "Quarantined unsafe dependent from synced excision epoch {}",
                    rec.epoch
                );
                ws.finality.excise_compromised(qid, &q_reason);
                let author = log
                    .entries
                    .iter()
                    .find(|e| e.patch.id == *qid)
                    .map_or_else(String::new, |e| e.patch.author.clone());
                ws.restrictions.held.insert(qid.clone(), author.clone());
                if !ws.quarantined_patches.iter().any(|q| q.patch_id == *qid) {
                    ws.quarantined_patches.push(crate::workspace::QuarantinedPatch {
                        patch_id: qid.clone(),
                        author,
                        reason: q_reason,
                        quarantined_at: rec.timestamp,
                    });
                }
            }
        }
        ws.excised_patch_ids.clone_from(&verified_excised);
        ws.excision_records.clone_from(&inventory.excision_records);
        ws.tracks.excise_patches(&ws.excised_patch_ids);
    }
    for (id, cert) in verified_certs {
        ws.keys
            .keys
            .entry(id.clone())
            .or_insert_with(|| ActorKeyPair {
                actor_id: id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            });
    }
    ws.releases = merged_releases;
    ws.install_synced_history(log, repo);
    ws.refresh_plugins()?;
    let synced_frontier = Some(ws.repo.frontier_id());
    ws.record_remote_sync_anchor(
        remote_key,
        inventory.audit.clone(),
        inventory.excision_epoch,
        inventory.latest.clone(),
        synced_frontier,
        Some(unix_now()),
        Some(inventory.version),
        inventory.format_activation.clone(),
    );

    if is_diverged {
        let common_tip_ids = ws.repo.causal_heads_at(&common_frontier_id);
        let mut rebased_id_map: BTreeMap<String, String> = BTreeMap::new();
        let mut blocked_local_ids: BTreeSet<String> = BTreeSet::new();

        for orig in local_diverged {
            let (signer, same_author) = resolve_reconciliation_signer(ws, &orig, signing_mode)?;
            if !same_author {
                let signer_policy = ws
                    .policies
                    .get(signer.actor_id())
                    .cloned()
                    .unwrap_or_default();
                let extra_protected = ws.tests.configured_spec_files();
                let touched = touched_targets_in_graph(&ws.repo.graph, &orig);
                let decision =
                    authorize_patch_with_context(&signer_policy, &orig, &extra_protected, &touched);
                if decision != AuthDecision::Allowed {
                    return Err(format!(
                        "Local reconciliation signer '{}' lacks capability to rebase patch '{}': {decision:?}",
                        signer.actor_id(),
                        orig.id
                    ));
                }
            }

            let depends_on_blocked = orig.parents.iter().any(|p| blocked_local_ids.contains(p));
            let remapped_parents: Vec<String> = if orig.parents.is_empty() {
                common_tip_ids.clone()
            } else {
                orig.parents
                    .iter()
                    .map(|p| rebased_id_map.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect()
            };

            let mut probe = orig.clone();
            probe.base_frontier.clone_from(&common_frontier_id);
            probe.parents.clone_from(&remapped_parents);

            let commutes =
                !depends_on_blocked && diverged_patch_commutes_with_remote(&ws.repo, &probe);

            if commutes {
                let current_frontier = ws.repo.frontier_id();
                let current_tips = ws.repo.causal_heads_at(&current_frontier);
                let rebased = build_reconciled_patch(
                    ws,
                    &orig,
                    &signer,
                    same_author,
                    current_frontier,
                    current_tips,
                    remote_snapshot,
                )?;
                let new_id = rebased.id.clone();
                let solve_report = ws.solve_and_commit_rebased_patch(rebased)?;
                rebased_id_map.insert(orig.id.clone(), new_id.clone());
                if solve_report.advanced_patch_ids.contains(&new_id) {
                    stats.rebased_patches += 1;
                } else {
                    blocked_local_ids.insert(orig.id);
                }
            } else {
                let collision_parents = if remapped_parents
                    .iter()
                    .all(|p| ws.repo.dag.parents_by_patch.contains_key(p))
                {
                    remapped_parents
                } else {
                    common_tip_ids.clone()
                };
                let rebased = build_reconciled_patch(
                    ws,
                    &orig,
                    &signer,
                    same_author,
                    common_frontier_id.clone(),
                    collision_parents,
                    remote_snapshot,
                )?;
                let new_id = rebased.id.clone();
                ws.solve_and_commit_rebased_patch(rebased)?;
                rebased_id_map.insert(orig.id.clone(), new_id);
                blocked_local_ids.insert(orig.id);
            }
        }
    }

    stats.frontier = ws.repo.frontier_id();
    stats.superpositions = ws.repo.active_superpositions.len();
    stats.conflicts = ws.repo.active_causal_conflicts.len();
    Ok(stats)
}

/// Submit an offline bundle through the same authenticated transport as hosted sync.
pub fn submit_proposal(
    repo_url: &str,
    auth: &RemoteAuth,
    target: &str,
    bundle: &str,
) -> Result<serde_json::Value> {
    let config = remote_config(repo_url.into())?;
    let repo_url = config.url;
    if !is_http_remote(&repo_url) {
        return Err("Expected hosted repository URL".into());
    }
    let (_, repository) = repo_url
        .rsplit_once("/v1/repos/")
        .ok_or("Expected hosted repository URL")?;
    let url = format!("{repo_url}/intake/submit");
    let body = serde_json::to_vec(
        &serde_json::json!({"repository":repository,"target":target,"bundle":bundle}),
    )
    .map_err(err)?;
    let agent = build_remote_http_agent(
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    );
    let mut response = auth
        .apply_headers("POST", &url, &body, agent.post(&url))?
        .header("Content-Type", "application/json")
        .send(&body[..])
        .map_err(err)?;
    HttpStore::check_status(&mut response, "proposal submission")?;
    response.body_mut().read_json().map_err(err)
}

/// Transfer only opaque proposals using the pinned remote transport and authentication.
pub fn sync_private_lenses(
    repo_url: &str,
    auth: &RemoteAuth,
    update: Option<&crate::workspace::private_lens::PrivateLens>,
) -> Result<Vec<crate::workspace::private_lens::PrivateLens>> {
    validate_remote_http_url(repo_url, allow_insecure_http_from_env())?;
    let url = format!("{}/private-lenses", repo_url.trim_end_matches('/'));
    let agent = build_remote_http_agent(
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    );
    let mut response = if let Some(lens) = update {
        let body = serde_json::to_vec(lens).map_err(err)?;
        auth.apply_headers("POST", &url, &body, agent.post(&url))?
            .header("Content-Type", "application/json")
            .send(&body[..])
            .map_err(err)?
    } else {
        auth.apply_headers("GET", &url, &[], agent.get(&url))?
            .call()
            .map_err(err)?
    };
    HttpStore::check_status(&mut response, "private lens sync")?;
    response.body_mut().read_json().map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::McpProfile;
    use ket_crypto::{sign_crl, SignedCrl};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn direct_transfers_require_exact_configured_origin() {
        let origin = "https://objects.example";
        for url in [
            "https://objects.example.evil/x?x=1",
            "https://objects.example@evil/x?x=1",
            "http://objects.example/x?x=1",
            "https://objects.example/x",
        ] {
            assert!(
                super::HttpStore::approved_url(&serde_json::json!({"url":url}), origin).is_err()
            );
        }
        let valid = "https://objects.example/x?x=1";
        assert_eq!(
            super::HttpStore::approved_url(&serde_json::json!({"url":valid}), origin).unwrap(),
            valid
        );
    }

    #[test]
    fn validate_remote_http_url_enforces_https_for_non_loopback_unless_opted_in() {
        for ok_url in [
            "https://ket.example.com/v1/repos/acme/app",
            "https://10.0.0.5:4180/v1/ca/crl",
            "http://127.0.0.1:4180/v1/repos/acme/app",
            "http://127.0.0.1/v1/ca/crl",
            "http://localhost:4180/v1/repos/acme/app",
            "http://LOCALHOST/v1/ca/crl",
            "http://[::1]:4180/v1/ca/crl",
            "http://[::1]/v1/repos/acme/app",
        ] {
            assert!(
                validate_remote_http_url(ok_url, false).is_ok(),
                "expected allowed URL: {ok_url}"
            );
        }

        for blocked_url in [
            "http://ket.example.com/v1/repos/acme/app",
            "http://10.0.0.5:4180/v1/ca/crl",
            "http://0.0.0.0:4180/v1/repos/acme/app",
            "http://127.0.0.1.evil.com/v1/ca/crl",
            "http://localhost.evil.com/v1/ca/crl",
        ] {
            let err = validate_remote_http_url(blocked_url, false).unwrap_err();
            assert!(
                err.contains("https://") && err.contains(KET_ALLOW_INSECURE_HTTP_ENV),
                "unexpected error for {blocked_url}: {err}"
            );
            assert!(
                validate_remote_http_url(blocked_url, true).is_ok(),
                "expected explicit insecure opt-in to allow {blocked_url}"
            );
        }

        for always_invalid in [
            "",
            "ftp://127.0.0.1:4180/v1/ca/crl",
            "http://user:pass@127.0.0.1:4180/v1/ca/crl",
            "http://127.0.0.1:99999/v1/ca/crl",
            "http://[::1].evil.com/v1/ca/crl",
            "https://ket.example.com/v1/ca/crl\nX-Injected: 1",
        ] {
            assert!(
                validate_remote_http_url(always_invalid, true).is_err(),
                "expected malformed URL to be rejected: {always_invalid}"
            );
        }
    }

    #[test]
    fn remote_sync_provenance_and_crl_reject_non_loopback_http_accept_loopback_and_enforce_timeouts(
    ) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("m.py"), "def f():\n    return 1\n").unwrap();
        let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();

        let non_loopback = "http://remote.example.invalid:4180/v1/repos/acme/app";
        let auth = RemoteAuth::bearer("secret-token");

        let push_err = push_url(&ws, non_loopback, Some(&auth)).unwrap_err();
        assert!(push_err.contains("https://"), "{push_err}");

        let pull_err = pull_url(&mut ws, non_loopback, Some(&auth)).unwrap_err();
        assert!(pull_err.contains("https://"), "{pull_err}");

        let prov_err = fetch_provenance_url(non_loopback, Some(&auth)).unwrap_err();
        assert!(prov_err.contains("https://"), "{prov_err}");

        let crl_err = ws
            .sync_crl_from_url("http://ca.example.invalid:4180/v1/ca/crl")
            .unwrap_err();
        assert!(crl_err.contains("https://"), "{crl_err}");

        let ca = ActorKeyPair::generate("loopback-ca").unwrap();
        ws.add_trusted_ca(&ca);
        let now = unix_now();
        let crl = sign_crl(
            &ca,
            SignedCrl {
                version: 1,
                issuer_id: ca.actor_id.clone(),
                sequence: 1,
                issued_at: now.saturating_sub(60),
                next_update: now.saturating_add(3600),
                entries: vec![],
                issuer_signature: None,
            },
        )
        .unwrap();
        let crl_body = serde_json::to_vec(&crl).unwrap();

        let crl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let crl_port = crl_listener.local_addr().unwrap().port();
        let crl_srv = thread::spawn(move || {
            let (mut sock, _) = crl_listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                crl_body.len()
            );
            let _ = sock.write_all(header.as_bytes());
            let _ = sock.write_all(&crl_body);
        });
        let synced = ws
            .sync_crl_from_url(&format!("http://127.0.0.1:{crl_port}/v1/ca/crl"))
            .unwrap();
        assert_eq!(synced.sequence, 1);
        let _ = crl_srv.join();

        let stall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stall_stop_srv = std::sync::Arc::clone(&stall_stop);
        let stall_srv = thread::spawn(move || {
            stall_listener.set_nonblocking(true).unwrap();
            let mut held = Vec::new();
            while !stall_stop_srv.load(std::sync::atomic::Ordering::SeqCst) {
                match stall_listener.accept() {
                    Ok((sock, _)) => held.push(sock),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });

        let timeout = Duration::from_millis(150);
        let t0 = std::time::Instant::now();
        let crl_timeout_err = ws
            .sync_crl_from_url_with_timeouts(
                &format!("http://127.0.0.1:{stall_port}/v1/ca/crl"),
                timeout,
                timeout,
            )
            .unwrap_err();
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "CRL request did not time out promptly: {:?} ({crl_timeout_err})",
            t0.elapsed()
        );

        let t1 = std::time::Instant::now();
        let prov_timeout_err = fetch_provenance_url_with_timeouts(
            &format!("http://127.0.0.1:{stall_port}/v1/repos/acme/app"),
            Some(&auth),
            timeout,
            timeout,
        )
        .unwrap_err();
        assert!(
            t1.elapsed() < Duration::from_secs(3),
            "Provenance request did not time out promptly: {:?} ({prov_timeout_err})",
            t1.elapsed()
        );

        let t2 = std::time::Instant::now();
        let pull_timeout_err = pull_url_with_timeouts(
            &mut ws,
            &format!("http://127.0.0.1:{stall_port}/v1/repos/acme/app"),
            Some(&auth),
            timeout,
            timeout,
        )
        .unwrap_err();
        assert!(
            t2.elapsed() < Duration::from_secs(3),
            "Pull request did not time out promptly: {:?} ({pull_timeout_err})",
            t2.elapsed()
        );

        stall_stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = stall_srv.join();
    }

    #[test]
    fn remote_sync_trust_context_loads_readonly_and_fails_closed_on_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("repo");
        let ket_home = dir.path().join("ket-home");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("notes.txt"), "hello\n").unwrap();

        let _ = crate::workspace::init_ket_workspace_with_options(
            &src,
            Some("alice"),
            Some(&ket_home),
            &crate::workspace::InitKeyMode::Default,
            None,
        )
        .unwrap();
        let ws = KetWorkspaceServer::new_with_key_home(
            &src,
            None,
            crate::workspace::McpProfile::Full,
            Some(ket_home.clone()),
        )
        .unwrap();
        let expected_ws_id = ws.workspace_id();
        ws.persist_all().unwrap();
        drop(ws);

        let extra_bob = ActorKeyPair::generate("bob").unwrap();
        let err_priv = RemoteSyncTrustContext::load_readonly(
            &src,
            std::slice::from_ref(&extra_bob),
            &[],
        )
        .unwrap_err();
        assert!(
            err_priv.contains("private key material"),
            "must reject private key in extra_trusted_keys: {err_priv}"
        );

        let wrong_alice = ActorKeyPair::generate("alice").unwrap().public_only();
        let err_mismatch = RemoteSyncTrustContext::load_readonly(
            &src,
            &[wrong_alice],
            &[],
        )
        .unwrap_err();
        assert!(
            err_mismatch.contains("Trusted key mismatch"),
            "must reject conflicting public key for enrolled actor: {err_mismatch}"
        );

        let ctx = RemoteSyncTrustContext::load_readonly(
            &src,
            &[extra_bob.public_only()],
            &[],
        )
        .unwrap();
        assert_eq!(ctx.workspace_id, expected_ws_id);
        assert!(ctx.trusted_keys.contains_key("alice"));
        assert!(ctx.trusted_keys.contains_key("bob"));
        assert!(ctx.local_audit_entries.is_empty());

        let log_path = src.join(".ket/log.jsonl");
        fs::write(&log_path, "{invalid json\n").unwrap();
        let err_log = RemoteSyncTrustContext::load_readonly(&src, &[], &[]).unwrap_err();
        assert!(!err_log.is_empty());
        let _ = fs::remove_file(&log_path);

        let cfg_path = src.join(".ket/config.json");
        let mut cfg_val: serde_json::Value =
            serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        cfg_val["trustAnchorMac"] = serde_json::Value::String("0".repeat(128));
        fs::write(&cfg_path, serde_json::to_vec(&cfg_val).unwrap()).unwrap();
        let err_mac = RemoteSyncTrustContext::load_readonly_with_key_home(
            &src,
            Some(&ket_home),
            &[],
            &[],
        )
        .unwrap_err();
        assert!(
            err_mac.contains("Trust anchor authentication failed"),
            "tampered config.json trustAnchorMac must fail closed: {err_mac}"
        );
    }

    #[test]
    fn sync_push_request_digest_matches_canonical_http_body_and_detects_field_changes() {
        let ca = ActorKeyPair::generate("test-ca").unwrap();
        let signer = ActorKeyPair::generate("ci-bot").unwrap();
        let now = unix_now();
        let cert = ket_crypto::issue_signed_cert(
            &ca,
            "cert-push-digest-1",
            "ci-bot",
            &signer.public_key_b64,
            now.saturating_sub(10),
            now + 300,
            vec!["*".to_string()],
        )
        .unwrap();
        let chain_cert = ket_crypto::issue_signed_cert(
            &ca,
            "cert-push-chain-1",
            "delegator",
            &ca.public_key_b64,
            now.saturating_sub(10),
            now + 600,
            vec!["*".to_string()],
        )
        .unwrap();
        let inventory = SyncInventory {
            goals: BTreeMap::new(),
            releases: BTreeMap::new(),
            version: 1,
            genesis: "1".repeat(96),
            latest: "2".repeat(96),
            audit: vec!["3".repeat(96)],
            frontier_tips: BTreeMap::new(),
            public_keys: BTreeMap::from([(signer.actor_id.clone(), signer.public_key_b64.clone())]),
            certs: vec![cert.clone()],
            excision_epoch: 0,
            excision_records: Vec::new(),
            tracks: Some(TracksConfig::default()),
            track_heads: BTreeMap::new(),
            required_plugins: BTreeMap::new(),
            opaque_path_hashes: BTreeSet::new(),
            format_activation: None,
        };
        let manifest = inventory_manifest_digest(&inventory).unwrap();
        let req = SyncPushRequest {
            head: SyncHead {
                manifest,
                signer: signer.actor_id,
                signature: "sig-v1".to_string(),
            },
            inventory: inventory.clone(),
            signer_cert: Some(cert),
            signer_cert_chain: vec![chain_cert],
            actor_certs: inventory.certs,
        };
        let d = sync_push_request_digest(&req).unwrap();
        assert_eq!(d, digest(&encode(&req).unwrap()));
        assert_eq!(d.len(), 96);

        let mut changed_head = req.clone();
        changed_head.head.signature = "sig-v2".to_string();
        assert_ne!(sync_push_request_digest(&changed_head).unwrap(), d);

        let mut changed_inventory = req.clone();
        changed_inventory.inventory.latest = "4".repeat(96);
        assert_ne!(sync_push_request_digest(&changed_inventory).unwrap(), d);

        let mut changed_signer_cert = req.clone();
        changed_signer_cert.signer_cert = None;
        assert_ne!(sync_push_request_digest(&changed_signer_cert).unwrap(), d);

        let mut changed_chain = req.clone();
        changed_chain.signer_cert_chain.clear();
        assert_ne!(sync_push_request_digest(&changed_chain).unwrap(), d);

        let mut changed_actor_certs = req;
        changed_actor_certs.actor_certs.clear();
        assert_ne!(sync_push_request_digest(&changed_actor_certs).unwrap(), d);
    }
}
